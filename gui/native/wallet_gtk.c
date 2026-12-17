#define _POSIX_C_SOURCE 200809L
#include "wallet_gtk.h"
#include "wallet.h"
#include "wallet_fee_presets.h"
#include "wallet_byoe.h"
#include "wallet_catalog.h"
#include "wallet_crypto.h"
#include "wallet_encrypt.h"
#include "wallet_vault_save.h"
#include "vault_pair_gtk.h"
#include "wallet_vault_catalog.h"
#include "vault_cosign_gtk.h"
#include "wallet_document.h"
#include "wallet_file.h"

#include <fcntl.h>

#include <glib/gstdio.h>
#include "wallet_coin_edit.h"
#include "wallet_coin_label.h"
#include "wallet_qr.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

static const char wallet_session_key[] = "scruple-native-wallet-session";
static const char last_txid_key[] = "scruple-native-last-devnet-txid";
static const char wallet_bar_key[] = "scruple-native-wallet-bar";
static const char wallet_selection_label[] = "scruple-wallet-selection-label";
static const char wallet_actions_key[] = "scruple-selected-wallet-actions";
static const char wallet_encryption_key[] = "scruple-wallet-encryption-action";
static const char wallet_lock_action_key[] = "scruple-wallet-lock-action";
static XslRpcClient wallet_rpc;
static gboolean working;
static char *devnet_wallet, *wallets_directory, *startup_wallet_file;

void scruple_gui_wallet_rpc(const char *loopback, const char *cookie, const char *owned_directory)
{
    wallet_rpc = (XslRpcClient){loopback, cookie, 2500};
    g_clear_pointer(&devnet_wallet, g_free);
    g_clear_pointer(&wallets_directory, g_free);
    if (owned_directory) {
        char *path = g_build_filename(owned_directory, "wallet.json", NULL);
        devnet_wallet = g_canonicalize_filename(path, NULL);
        g_free(path);
        path = g_build_filename(owned_directory, "wallets", NULL);
        wallets_directory = g_canonicalize_filename(path, NULL);
        g_free(path);
    }
}

void scruple_gui_wallet_catalog_directory(const char *directory)
{
    g_clear_pointer(&wallets_directory, g_free);
    if (directory) wallets_directory = g_canonicalize_filename(directory, NULL);
}

void scruple_gui_wallet_drain(void)
{
    /* Don't cut a wallet writer off before its atomic file commit. The
     * managed node stays alive until the existing operation has drained. */
    while (working) g_main_context_iteration(NULL, TRUE);
    g_clear_pointer(&devnet_wallet, g_free);
    g_clear_pointer(&wallets_directory, g_free);
    g_clear_pointer(&startup_wallet_file, g_free);
}

static GtkWidget *dialog(GtkWindow *parent, const char *title, const char *action)
{
    return gtk_dialog_new_with_buttons(title, parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "_Cancel", GTK_RESPONSE_CANCEL,
        action, GTK_RESPONSE_ACCEPT, NULL);
}

static void notice(GtkWindow *parent, GtkMessageType type, const char *title, const char *detail)
{
    GtkWidget *d = gtk_message_dialog_new(parent, GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        type, GTK_BUTTONS_CLOSE, "%s", title);
    gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(d), "%s", detail);
    g_object_ref_sink(d);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
    g_object_unref(d);
}

/* Owned GTK-thread references. Workers only borrow the lock while their
 * operation holds a reference; final release always runs on GTK's thread. */
typedef struct {
    grefcount refs;
    char *path;
    XslWalletLock lock;
    gboolean encrypted;
} WalletSession;

static WalletSession *session_ref(WalletSession *session)
{
    if (session) g_ref_count_inc(&session->refs);
    return session;
}

static void session_unref(gpointer ptr)
{
    WalletSession *session = ptr;
    if (!session || !g_ref_count_dec(&session->refs)) return;
    xsl_wallet_lock_release(&session->lock);
    g_free(session->path);
    g_free(session);
}

static WalletSession *selected_wallet(GtkWindow *parent)
{
    return g_object_get_data(G_OBJECT(parent), wallet_session_key);
}

static const char *selected_path(GtkWindow *parent)
{
    WalletSession *session = selected_wallet(parent);
    return session ? session->path : NULL;
}

static WalletSession *lock_wallet(GtkWindow *parent, const char *path)
{
    WalletSession *old = selected_wallet(parent);
    if (old && !strcmp(old->path, path)) {
        if (xsl_wallet_lock_matches(&old->lock, path)) return session_ref(old);
        notice(parent, GTK_MESSAGE_ERROR, "Wallet lock no longer valid",
               "Close this wallet before reopening it.");
        return NULL;
    }
    WalletSession *session = g_new0(WalletSession, 1);
    XslWalletLockStatus status = xsl_wallet_lock_acquire(path, &session->lock);
    if (status != XSL_WALLET_LOCK_OK) {
        g_free(session);
        notice(parent, GTK_MESSAGE_ERROR, "Wallet not opened",
            status == XSL_WALLET_LOCK_BUSY ? "Another process already has this wallet open."
                                          : "Could not acquire a private wallet lock in this directory.");
        return NULL;
    }
    g_ref_count_init(&session->refs);
    session->path = g_strdup(path);
    return session;
}

static void release_selection(GtkWidget *window, gpointer unused)
{
    (void)unused;
    g_object_set_data(G_OBJECT(window), wallet_session_key, NULL);
}


static char *choose(GtkWindow *parent, gboolean create)
{
    GtkWidget *d = gtk_file_chooser_dialog_new(create ? "Create wallet file" : "Open wallet file",
        parent, create ? GTK_FILE_CHOOSER_ACTION_SAVE : GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL, create ? "_Create" : "_Open", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(d), TRUE);
    if (devnet_wallet) {
        char *directory = g_path_get_dirname(devnet_wallet);
        gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(d), directory);
        g_free(directory);
    }
    if (create) gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(d), "wallet.json");
    g_object_ref_sink(d);
    char *path = gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT ?
        gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d)) : NULL;
    gtk_widget_destroy(d);
    g_object_unref(d);
    return path;
}

static GtkWidget *secret_input(GtkWidget *box, const char *hint)
{
    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(entry), FALSE);
    gtk_entry_set_input_purpose(GTK_ENTRY(entry), GTK_INPUT_PURPOSE_PASSWORD);
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), hint);
    gtk_entry_set_max_length(GTK_ENTRY(entry), 1024);
    gtk_box_pack_start(GTK_BOX(box), entry, FALSE, FALSE, 4);
    return entry;
}

/* Returns a copied passphrase, an empty string for explicit unencrypted use,
 * or NULL for cancel. Neither the phrase nor the passphrase crosses IPC. */
static char *ask_passphrase(GtkWindow *parent, const char *title, gboolean create,
                            char **recovery)
{
    GtkWidget *d = dialog(parent, title, create ? "_Save wallet" : "_Continue");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    GtkWidget *label = gtk_label_new(create ?
        "Encrypt this wallet with a passphrase, or explicitly save it unencrypted." :
        "Enter the wallet passphrase. Leave blank only if the wallet is unencrypted.");
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
    GtkWidget *phrase = recovery ? secret_input(box, "Space-separated BIP-39 words") : NULL;
    if (phrase) g_object_ref(phrase);
    GtkWidget *p = secret_input(box, "Passphrase");
    GtkWidget *again = create ? secret_input(box, "Confirm passphrase") : NULL;
    GtkWidget *plain = create ? gtk_check_button_new_with_label("Save unencrypted (private file)") : NULL;
    if (plain) gtk_box_pack_start(GTK_BOX(box), plain, FALSE, FALSE, 4);
    g_object_ref(p);
    if (again) g_object_ref(again);
    gtk_widget_show_all(d);
    char *copy = NULL;
    while (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        const char *text = gtk_entry_get_text(GTK_ENTRY(p));
        if ((!phrase || *gtk_entry_get_text(GTK_ENTRY(phrase))) &&
            (!create || (*text && !gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(plain)) &&
                         !strcmp(text, gtk_entry_get_text(GTK_ENTRY(again)))) ||
            (!*text && !*gtk_entry_get_text(GTK_ENTRY(again)) &&
             gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(plain))))) {
            copy = g_strdup(text);
            if (recovery) *recovery = g_strdup(gtk_entry_get_text(GTK_ENTRY(phrase)));
            break;
        }
        notice(GTK_WINDOW(d), GTK_MESSAGE_WARNING, "Check your passphrase",
               recovery ? "Enter the recovery words and matching passphrases, or explicitly choose unencrypted."
                        : "Enter matching passphrases, or clear both fields and choose unencrypted.");
        if (!gtk_widget_get_visible(d)) break;
    }
    if (phrase) {
        gtk_entry_set_text(GTK_ENTRY(phrase), "");
        g_object_unref(phrase);
    }
    gtk_entry_set_text(GTK_ENTRY(p), "");
    g_object_unref(p);
    if (again) {
        gtk_entry_set_text(GTK_ENTRY(again), "");
        g_object_unref(again);
    }
    gtk_widget_destroy(d);
    g_object_unref(d);
    return copy;
}

static void forget_passphrase(char *text)
{
    if (!text) return;
    xsl_wallet_crypto_wipe(text, strlen(text));
    g_free(text);
}

static int receive_network(void)
{
    /* The managed child was spawned on devnet by this application. Attached
     * instances may be any network; never assume mainnet when offline. */
    if (devnet_wallet) return XSL_DEVNET;
    XslRpcAnswer answer = {0};
    if (xsl_rpc_client_read(&wallet_rpc, XSL_RPC_READ_INFO, 0, NULL, 0, &answer) != XSL_RPC_CALL_OK)
        return -1;
    const char *const fields[] = {"network"};
    const char *const names[] = {"mainnet", "testnet", "devnet"};
    XslJsonView value[1];
    char network[16];
    size_t length;
    int found = -1;
    if (xsl_json_fields(answer.result, fields, value, 1) &&
        xsl_json_utf8(value[0], network, sizeof network, &length))
        for (size_t i = 0; i < G_N_ELEMENTS(names); ++i)
            if (strlen(names[i]) == length && !memcmp(names[i], network, length)) found = (int)i;
    xsl_rpc_answer_free(&answer);
    return found;
}

static GdkPixbuf *receive_pixels(const ScrupleReceiveCode *code)
{
    enum { BORDER = SCRUPLE_RECEIVE_QR_BORDER, SCALE = 6 };
    int size = ((int)code->side + 2 * BORDER) * SCALE;
    GdkPixbuf *image = gdk_pixbuf_new(GDK_COLORSPACE_RGB, FALSE, 8, size, size);
    if (!image) return NULL;
    gdk_pixbuf_fill(image, 0xffffffff);
    int stride = gdk_pixbuf_get_rowstride(image);
    guchar *pixels = gdk_pixbuf_get_pixels(image);
    for (unsigned y = 0; y < code->side; ++y)
        for (unsigned x = 0; x < code->side; ++x)
            if (code->modules[y * code->side + x])
                for (unsigned row = 0; row < SCALE; ++row)
                    memset(pixels + ((BORDER + y) * SCALE + row) * stride +
                           3 * (BORDER + x) * SCALE, 0, 3 * SCALE);
    return image;
}

static void copy_address(GtkButton *button, GtkLabel *address)
{
    gtk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(button), GDK_SELECTION_CLIPBOARD),
                           gtk_label_get_text(address), -1);
    gtk_button_set_label(button, "Address copied");
}

typedef struct {
    GtkImage *qr;
    GtkLabel *address;
    GtkButton *copy;
    const char *text[2];
    GdkPixbuf *pixels[2];
} ReceiveView;

static void receive_format(GtkToggleButton *button, ReceiveView *view)
{
    int legacy = gtk_toggle_button_get_active(button);
    gtk_image_set_from_pixbuf(view->qr, view->pixels[legacy]);
    gtk_label_set_text(view->address, view->text[legacy]);
    gtk_button_set_label(view->copy, "Copy address");
}

static void show_address_on_network(GtkWindow *parent, const char *title,
                                    const XslWalletReceive *receive, int network)
{
    ScrupleReceiveCode normal, legacy;
    ReceiveView view = {0};
    gboolean usable = network >= 0 &&
        scruple_receive_code((XslNetwork)network, receive->address, 0, &normal) &&
        scruple_receive_code((XslNetwork)network, receive->address, 1, &legacy);
    GtkWidget *d = dialog(parent, title, "_Done");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    const char *const notes[] = {"Mainnet receive address", "Testnet receive address", "Devnet receive address"};
    const char *status = !receive->address[0] ? "No receive address yet." : network < 0 ?
        "Connect to a local node to verify the receive network." : "Unable to format this receive address.";
    GtkWidget *label = gtk_label_new(usable ? notes[network] : status);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
    if (usable) {
        view.pixels[0] = receive_pixels(&normal);
        view.pixels[1] = receive_pixels(&legacy);
        view.text[0] = normal.address;
        view.text[1] = legacy.address;
        GtkWidget *image = gtk_image_new_from_pixbuf(view.pixels[0]);
        gtk_box_pack_start(GTK_BOX(box), image, FALSE, FALSE, 6);
        label = gtk_label_new(normal.address);
        gtk_label_set_selectable(GTK_LABEL(label), TRUE);
        gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
        gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
        GtkWidget *copy = gtk_button_new_with_label("Copy address");
        gtk_box_pack_start(GTK_BOX(box), copy, FALSE, FALSE, 4);
        GtkWidget *format = gtk_check_button_new_with_label("Show official legacy format (no network checksum)");
        gtk_box_pack_start(GTK_BOX(box), format, FALSE, FALSE, 4);
        view.qr = GTK_IMAGE(image);
        view.address = GTK_LABEL(label);
        view.copy = GTK_BUTTON(copy);
        g_signal_connect(copy, "clicked", G_CALLBACK(copy_address), label);
        g_signal_connect(format, "toggled", G_CALLBACK(receive_format), &view);
    }
    gtk_widget_show_all(d);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
    g_object_unref(d);
    g_clear_object(&view.pixels[0]);
    g_clear_object(&view.pixels[1]);
}

static void show_address(GtkWindow *parent, const char *title, const XslWalletReceive *receive)
{
    show_address_on_network(parent, title, receive, receive_network());
}

static void display_backup(GtkWindow *parent, char phrase[static XSL_BIP39_PHRASE_MAX])
{
    GtkWidget *d = dialog(parent, "Back up your recovery words offline", "_Hide recovery words");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    GtkWidget *label = gtk_label_new("Write these words in order, offline. Anyone with them can spend your funds.");
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
    label = gtk_label_new(phrase);
    xsl_wallet_crypto_wipe(phrase, XSL_BIP39_PHRASE_MAX);
    g_object_ref_sink(label);
    gtk_label_set_selectable(GTK_LABEL(label), FALSE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 48);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 8);
    gtk_widget_show_all(d);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_label_set_text(GTK_LABEL(label), "");
    g_object_unref(label);
    gtk_widget_destroy(d);
    g_object_unref(d);
}

typedef struct {
    GtkLabel *label;
    const char *secret;
} LegacySeedDisplay;

static void toggle_legacy_seed(GtkToggleButton *toggle, gpointer data)
{
    LegacySeedDisplay *view = data;
    gboolean visible = gtk_toggle_button_get_active(toggle);
    gtk_label_set_text(view->label, visible ? view->secret : "");
    gtk_button_set_label(GTK_BUTTON(toggle), visible ? "Hide legacy HD seed" : "Show legacy HD seed");
}

static void display_legacy_backup(GtkWindow *parent, const char *path, ScrupleWalletBackup *backup)
{
    GtkWidget *d = dialog(parent, "Back up legacy wallet offline", "_Done");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    const gboolean hd = backup->kind == SCRUPLE_BACKUP_LEGACY_HD;
    GtkWidget *notice = gtk_label_new(hd
        ? "This wallet has a legacy HD seed, but no saved recovery words. The original words cannot be reconstructed."
        : "This is a legacy non-HD wallet. It has no deterministic recovery phrase or HD seed.");
    gtk_label_set_line_wrap(GTK_LABEL(notice), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(notice), 58);
    gtk_box_pack_start(GTK_BOX(box), notice, FALSE, FALSE, 4);
    GtkWidget *advice = gtk_label_new("Back up this wallet file manually to offline storage. "
                                     "Keep any unencrypted copy private.");
    gtk_label_set_line_wrap(GTK_LABEL(advice), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(advice), 58);
    gtk_box_pack_start(GTK_BOX(box), advice, FALSE, FALSE, 4);
    char *name = g_filename_display_name(path);
    char *file = g_strdup_printf("Wallet file: %s", name);
    g_free(name);
    GtkWidget *location = gtk_label_new(file);
    g_free(file);
    gtk_label_set_line_wrap(GTK_LABEL(location), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(location), 58);
    gtk_box_pack_start(GTK_BOX(box), location, FALSE, FALSE, 4);
    GtkWidget *toggle = NULL, *seed = NULL;
    gulong handler = 0;
    LegacySeedDisplay view = {NULL, backup->seed_hex};
    if (hd) {
        GtkWidget *warning = gtk_label_new("Anyone with this seed can spend your funds. "
                                          "Reveal it only if your screen is private.");
        gtk_label_set_line_wrap(GTK_LABEL(warning), TRUE);
        gtk_label_set_max_width_chars(GTK_LABEL(warning), 58);
        gtk_box_pack_start(GTK_BOX(box), warning, FALSE, FALSE, 4);
        toggle = gtk_toggle_button_new_with_label("Show legacy HD seed");
        seed = gtk_label_new("");
        gtk_widget_set_name(seed, "wallet-legacy-hd-secret");
        gtk_label_set_selectable(GTK_LABEL(seed), FALSE);
        gtk_label_set_line_wrap(GTK_LABEL(seed), TRUE);
        gtk_label_set_line_wrap_mode(GTK_LABEL(seed), PANGO_WRAP_CHAR);
        gtk_label_set_max_width_chars(GTK_LABEL(seed), 58);
        g_object_ref_sink(toggle);
        g_object_ref_sink(seed);
        gtk_box_pack_start(GTK_BOX(box), toggle, FALSE, FALSE, 4);
        gtk_box_pack_start(GTK_BOX(box), seed, FALSE, FALSE, 4);
        view.label = GTK_LABEL(seed);
        handler = g_signal_connect(toggle, "toggled", G_CALLBACK(toggle_legacy_seed), &view);
    }
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    gtk_widget_show_all(d);
    gtk_dialog_run(GTK_DIALOG(d));
    if (toggle) {
        g_signal_handler_disconnect(toggle, handler);
        gtk_label_set_text(GTK_LABEL(seed), "");
        g_object_unref(seed);
        g_object_unref(toggle);
    }
    xsl_wallet_crypto_wipe(backup, sizeof *backup);
    gtk_widget_destroy(d);
    g_object_unref(d);
}

static void show_wallet_selection(GtkWindow *parent, WalletSession *session)
{
    GObject *owner = G_OBJECT(parent);
    const char *path = session ? session->path : NULL;
    GtkLabel *label = g_object_get_data(owner, wallet_selection_label);
    if (path) {
        char *name = g_filename_display_basename(path);
        char *description = g_strdup_printf("Selected wallet: %s (%s)", name,
                                             session->encrypted ? "encrypted" : "unencrypted");
        gtk_label_set_text(label, description);
        g_free(description);
        g_free(name);
    } else gtk_label_set_text(label, "No wallet selected");
    GPtrArray *actions = g_object_get_data(owner, wallet_actions_key);
    for (guint i = 0; i < actions->len; ++i)
        gtk_widget_set_sensitive(g_ptr_array_index(actions, i), path != NULL);
    GtkWidget *encrypt = g_object_get_data(owner, wallet_encryption_key);
    gtk_widget_set_sensitive(encrypt, session && !session->encrypted);
    GtkWidget *lock = g_object_get_data(owner, wallet_lock_action_key);
    gtk_widget_set_sensitive(lock, session && session->encrypted);
}

/* Commit the new selection only after successful open or creation. The
 * lease keeps the file exclusive but stores no passphrase or decrypted key. */
static void select_wallet(GtkWindow *parent, WalletSession *session, gboolean encrypted)
{
    GObject *owner = G_OBJECT(parent);
    if (session) session->encrypted = encrypted;
    if (selected_wallet(parent) != session)
        g_object_set_data_full(owner, wallet_session_key, session_ref(session), session_unref);
    g_object_set_data(owner, last_txid_key, NULL);
    show_wallet_selection(parent, session);
}

static void close_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    if (!working) select_wallet(parent, NULL, FALSE);
}

static void lock_selected_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    WalletSession *session = selected_wallet(parent);
    if (working || !session || !session->encrypted) return;
    char *name = g_filename_display_basename(session->path);
    select_wallet(parent, NULL, FALSE);
    char *description = g_strdup_printf("Locked wallet: %s", name);
    GtkLabel *label = g_object_get_data(G_OBJECT(parent), wallet_selection_label);
    gtk_label_set_text(label, description);
    g_free(description);
    g_free(name);
}

static void entropy_source(GtkComboBox *combo, GtkEntry *entry)
{
    static const char *const hints[] = {
        "Dice rolls: 1–6", "Coin flips: H/T or 1/0",
        "64 hexadecimal characters", "High-entropy text (not a password)"
    };
    int row = gtk_combo_box_get_active(combo);
    gtk_entry_set_text(entry, "");
    if (row >= 0 && (size_t)row < G_N_ELEMENTS(hints))
        gtk_entry_set_placeholder_text(entry, hints[row]);
}

static gboolean ask_custom_entropy(GtkWindow *parent, uint8_t output[static XSL_WALLET_ENTROPY_BYTES])
{
    GtkWidget *d = dialog(parent, "Custom wallet entropy", "_Use this entropy");
    g_object_ref_sink(d);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    GtkWidget *explain = gtk_label_new(
        "Use private dice rolls, coin flips, hex, or high-entropy text. "
        "Keep OS randomness on unless you need deterministic recovery words. "
        "Repeated or predictable input is not safe on its own.");
    gtk_label_set_line_wrap(GTK_LABEL(explain), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(explain), 60);
    gtk_box_pack_start(GTK_BOX(box), explain, FALSE, FALSE, 4);
    GtkWidget *combo = gtk_combo_box_text_new();
    const char *const sources[] = {"Dice rolls", "Coin flips", "Raw hex", "Freeform text"};
    for (size_t i = 0; i < G_N_ELEMENTS(sources); ++i)
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo), sources[i]);
    gtk_box_pack_start(GTK_BOX(box), combo, FALSE, FALSE, 4);
    GtkWidget *entry = secret_input(box, "Dice rolls: 1–6");
    gtk_entry_set_max_length(GTK_ENTRY(entry), SCRUPLE_BYOE_MAX_BYTES);
    GtkWidget *mix = gtk_check_button_new_with_label("Mix with OS randomness (recommended)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(mix), TRUE);
    gtk_box_pack_start(GTK_BOX(box), mix, FALSE, FALSE, 4);
    GtkWidget *hint = gtk_label_new(
        "Without OS randomness: at least 99 dice rolls or 256 coin flips; "
        "hex requires exactly 64 digits. Pure text must meet the official strength check.");
    gtk_label_set_line_wrap(GTK_LABEL(hint), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(hint), 60);
    gtk_box_pack_start(GTK_BOX(box), hint, FALSE, FALSE, 4);
    /* Hold objects through nested dialogs and parent destruction. */
    g_object_ref(entry);
    g_object_ref(combo);
    g_object_ref(mix);
    g_object_ref(hint);
    g_signal_connect(combo, "changed", G_CALLBACK(entropy_source), entry);
    gtk_combo_box_set_active(GTK_COMBO_BOX(combo), 0);
    gtk_widget_show_all(d);
    gboolean accepted = FALSE;
    while (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT &&
           gtk_widget_get_visible(GTK_WIDGET(parent))) {
        int row = gtk_combo_box_get_active(GTK_COMBO_BOX(combo));
        if (row < 0 || (size_t)row >= G_N_ELEMENTS(sources)) break;
        XslWalletEntropyStatus status = scruple_wallet_byoe((ScrupleByoeSource)row,
            gtk_entry_get_text(GTK_ENTRY(entry)), gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(mix)),
            output);
        if (status == XSL_WALLET_ENTROPY_OK) { accepted = TRUE; break; }
        const char *error = status == XSL_WALLET_ENTROPY_TOO_SHORT ?
            "Not enough input for deterministic mode. Add genuinely random input or enable OS randomness." :
            status == XSL_WALLET_ENTROPY_RANDOM_FAILURE ? "Could not obtain OS randomness. Nothing was saved." :
            "Invalid or oversized input for that entropy source. Nothing was saved.";
        gtk_label_set_text(GTK_LABEL(hint), error);
    }
    g_signal_handlers_disconnect_by_data(combo, entry);
    gtk_entry_set_text(GTK_ENTRY(entry), "");
    gtk_widget_destroy(d);
    g_object_unref(hint);
    g_object_unref(mix);
    g_object_unref(combo);
    g_object_unref(entry);
    g_object_unref(d);
    return accepted;
}

static void create_wallet_common(GtkWindow *parent, gboolean custom)
{
    if (working) return;
    char *path = choose(parent, TRUE);
    if (!path) return;
    char *pass = ask_passphrase(parent, "Create Scruple wallet", TRUE, NULL);
    if (!pass) { g_free(path); return; }
    uint8_t entropy[XSL_WALLET_ENTROPY_BYTES] = {0};
    if (custom && !ask_custom_entropy(parent, entropy)) {
        forget_passphrase(pass);
        g_free(path);
        return;
    }
    WalletSession *session = lock_wallet(parent, path);
    if (!session) {
        xsl_wallet_crypto_wipe(entropy, sizeof entropy);
        forget_passphrase(pass);
        g_free(path);
        return;
    }
    XslWalletReceive address;
    char phrase[XSL_BIP39_PHRASE_MAX] = {0};
    const gboolean encrypted = *pass != 0;
    XslWalletCreateResult result = custom ?
        scruple_gui_wallet_create_byoe_leased(path, encrypted ? pass : NULL,
                                             entropy, phrase, &address, &session->lock) :
        scruple_gui_wallet_create_leased(path, encrypted ? pass : NULL,
                                       phrase, &address, &session->lock);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    forget_passphrase(pass);
    if (result == XSL_WALLET_CREATE_OK) {
        select_wallet(parent, session, encrypted);
        display_backup(parent, phrase);
        if (gtk_widget_get_visible(GTK_WIDGET(parent)))
            show_address(parent, "Wallet created", &address);
    } else {
        notice(parent, GTK_MESSAGE_ERROR, "Wallet not created",
            result == XSL_WALLET_CREATE_EXISTS ? "That file already exists. Choose a new name."
                                               : "Check the wallet directory, permissions, and encryption backend.");
        xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    }
    session_unref(session);
    g_free(path);
}

static void create_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    create_wallet_common(parent, FALSE);
}

static void create_custom_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    create_wallet_common(parent, TRUE);
}

/* The catalog suggests candidates only; every route uses the same private
 * file validation and session acquisition before accepting a wallet. */
static void open_wallet_path(GtkWindow *parent, const char *path, gboolean prompt, gboolean show_result)
{
    char *pass = prompt ? ask_passphrase(parent, "Open Scruple wallet", FALSE, NULL) : NULL;
    if ((prompt && !pass) || !gtk_widget_get_visible(GTK_WIDGET(parent))) {
        forget_passphrase(pass);
        return;
    }
    WalletSession *session = lock_wallet(parent, path);
    if (!session) { forget_passphrase(pass); return; }
    XslWalletReceive address;
    int encrypted;
    XslWalletViewResult result = scruple_gui_wallet_open(path, pass && *pass ? pass : NULL,
                                                         &address, &encrypted);
    forget_passphrase(pass);
    if (result == XSL_WALLET_VIEW_OK && xsl_wallet_lock_matches(&session->lock, path)) {
        select_wallet(parent, session, encrypted);
        if (show_result)
            show_address(parent, encrypted ? "Encrypted wallet opened" : "Unencrypted wallet opened", &address);
    } else notice(parent, GTK_MESSAGE_ERROR, "Wallet not opened",
                  "Check the passphrase and select a private Scruple wallet file (permissions 0600).");
    session_unref(session);
}

typedef struct {
    GtkWindow *parent;
    char *file, *name;
} StartupWallet;

static void startup_wallet_free(gpointer data)
{
    StartupWallet *startup = data;
    g_object_unref(startup->parent);
    g_free(startup->file);
    g_free(startup->name);
    g_free(startup);
}

static gboolean startup_wallet(gpointer data)
{
    StartupWallet *startup = data;
    GtkWindow *parent = startup->parent;
    if (working || selected_wallet(parent) || !gtk_widget_get_visible(GTK_WIDGET(parent)))
        return G_SOURCE_REMOVE;
    if (startup->file) {
        size_t charged;
        int encrypted;
        struct stat identity;
        XslWalletViewResult result = xsl_wallet_document_probe(AT_FDCWD, startup->file,
            XSL_WALLET_FILE_MAX, &charged, &encrypted, &identity);
        if (result == XSL_WALLET_VIEW_OK)
            open_wallet_path(parent, startup->file, encrypted, FALSE);
        else if (result != XSL_WALLET_VIEW_MISSING)
            notice(parent, GTK_MESSAGE_ERROR, "Startup wallet not opened",
                   "Choose an existing private Scruple wallet file.");
    } else if (wallets_directory) {
        ScrupleWalletCatalog catalog;
        if (scruple_wallet_catalog(wallets_directory, NULL, &catalog)) {
            for (size_t i = 0; i < catalog.count; ++i) {
                ScrupleWalletEntry *entry = catalog.rows + i;
                if (!strcmp(entry->name, startup->name)) {
                    open_wallet_path(parent, entry->path, entry->encrypted, FALSE);
                    break;
                }
            }
            scruple_wallet_catalog_free(&catalog);
        }
    }
    return G_SOURCE_REMOVE;
}

void scruple_gui_wallet_startup(GtkWindow *parent, const char *file, const char *name)
{
    if ((!file || !*file) && (!name || !*name)) return;
    StartupWallet *startup = g_new0(StartupWallet, 1);
    startup->parent = g_object_ref(parent);
    if (file && *file) {
        startup->file = g_canonicalize_filename(file, NULL);
        g_free(startup_wallet_file);
        startup_wallet_file = g_strdup(startup->file);
    } else startup->name = g_strdup(name);
    g_idle_add_full(G_PRIORITY_DEFAULT_IDLE, startup_wallet, startup, startup_wallet_free);
}

static void open_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    if (working) return;
    char *path = choose(parent, FALSE);
    if (path) open_wallet_path(parent, path, TRUE, TRUE);
    g_free(path);
}

typedef struct {
    char *directory, *explicit_wallet;
    ScrupleWalletCatalog catalog;
} CatalogJob;

static void catalog_free(gpointer data)
{
    CatalogJob *job = data;
    scruple_wallet_catalog_free(&job->catalog);
    g_free(job->directory);
    g_free(job->explicit_wallet);
    g_free(job);
}

static void run_catalog(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    CatalogJob *job = data;
    g_task_return_boolean(task, scruple_wallet_catalog(job->directory, job->explicit_wallet,
                                                        &job->catalog));
}

typedef struct {
    GtkDialog *dialog;
    GtkLabel *path;
    const ScrupleWalletCatalog *catalog;
    int selected;
} CatalogPicker;

static void catalog_choice(GtkComboBox *combo, CatalogPicker *picker)
{
    int row = gtk_combo_box_get_active(combo);
    gboolean valid = row >= 0 && (size_t)row < picker->catalog->count;
    gtk_dialog_set_response_sensitive(picker->dialog, GTK_RESPONSE_ACCEPT,
                                      valid && row != picker->selected);
    char *path = valid ? g_filename_display_name(picker->catalog->rows[row].path) : NULL;
    gtk_label_set_text(picker->path, path ? path : "");
    g_free(path);
}

static void show_catalog(GtkWindow *parent, const ScrupleWalletCatalog *catalog)
{
    GtkWidget *d = dialog(parent, "Discovered wallets", "_Open selected wallet");
    g_object_ref_sink(d);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT, FALSE);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    const char *detail = !catalog->count ? "No private wallet files found. Use Open wallet to choose a file." :
        catalog->limited ? "Only part of the directory could be listed. Use Open wallet for other files." :
        "Choose a wallet. No wallet is opened or changed until you confirm.";
    GtkWidget *label = gtk_label_new(detail);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
    GtkWidget *list = gtk_combo_box_text_new();
    /* Keep the combo alive even if a parent close destroys the dialog during
     * the nested GTK loop, and never reuse a row after the dialog closes. */
    gtk_box_pack_start(GTK_BOX(box), list, FALSE, FALSE, 4);
    g_object_ref(list);
    GtkWidget *file = gtk_label_new("");
    gtk_label_set_line_wrap(GTK_LABEL(file), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(file), 60);
    gtk_box_pack_start(GTK_BOX(box), file, FALSE, FALSE, 4);
    CatalogPicker picker = {GTK_DIALOG(d), GTK_LABEL(file), catalog, -1};
    for (size_t i = 0; i < catalog->count; ++i) {
        const ScrupleWalletEntry *entry = &catalog->rows[i];
        gboolean selected = !g_strcmp0(entry->path, selected_path(parent));
        if (selected) picker.selected = (int)i;
        char *name = g_filename_display_name(entry->name);
        char *text = g_strdup_printf("%s [%s]%s", name,
            entry->encrypted ? "encrypted" : "unencrypted", selected ? " · selected" : "");
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(list), text);
        g_free(text);
        g_free(name);
    }
    g_signal_connect(list, "changed", G_CALLBACK(catalog_choice), &picker);
    if (picker.selected >= 0) gtk_combo_box_set_active(GTK_COMBO_BOX(list), picker.selected);
    gtk_widget_set_sensitive(list, catalog->count != 0);
    gtk_widget_show_all(d);
    int row = gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT ?
        gtk_combo_box_get_active(GTK_COMBO_BOX(list)) : -1;
    g_signal_handlers_disconnect_by_data(list, &picker);
    gtk_widget_destroy(d);
    g_object_unref(list);
    g_object_unref(d);
    if (row >= 0 && row != picker.selected && (size_t)row < catalog->count &&
        gtk_widget_get_visible(GTK_WIDGET(parent))) {
        const ScrupleWalletEntry *picked = &catalog->rows[row];
        open_wallet_path(parent, picked->path, picked->encrypted, TRUE);
    }
}

static void finish_catalog(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    CatalogJob *job = g_task_get_task_data(G_TASK(result));
    GtkWindow *parent = GTK_WINDOW(source);
    working = FALSE;
    if (!gtk_widget_get_visible(GTK_WIDGET(parent))) return;
    if (g_task_propagate_boolean(G_TASK(result), NULL)) show_catalog(parent, &job->catalog);
    else notice(parent, GTK_MESSAGE_ERROR, "Wallet directory unavailable",
                "Check the directory permissions or choose a file with Open wallet.");
    if (gtk_widget_get_visible(GTK_WIDGET(parent)) && !working)
        gtk_widget_set_sensitive(g_object_get_data(source, wallet_bar_key), TRUE);
}

static void browse_wallets(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    if (working) return;
    CatalogJob *job = g_new0(CatalogJob, 1);
    job->directory = g_strdup(wallets_directory);
    job->explicit_wallet = g_strdup(startup_wallet_file ? startup_wallet_file :
                                    devnet_wallet ? devnet_wallet : selected_path(parent));
    gtk_widget_set_sensitive(g_object_get_data(G_OBJECT(parent), wallet_bar_key), FALSE);
    working = TRUE;
    GTask *task = g_task_new(parent, NULL, finish_catalog, NULL);
    g_task_set_task_data(task, job, catalog_free);
    g_task_run_in_thread(task, run_catalog);
    g_object_unref(task);
}

static void receive_address(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    if (working) return;
    WalletSession *session = session_ref(selected_wallet(parent));
    if (!session) {
        notice(parent, GTK_MESSAGE_INFO, "Open a wallet first", "Choose Create wallet or Open wallet.");
        return;
    }
    char *pass = ask_passphrase(parent, "Generate a new receive address", FALSE, NULL);
    if (pass && session == selected_wallet(parent)) {
        XslWalletReceive address;
        XslWalletAppendResult result = scruple_gui_wallet_receive_leased(session->path,
            *pass ? pass : NULL, &address, &session->lock);
        forget_passphrase(pass);
        if (result == XSL_WALLET_APPEND_OK) show_address(parent, "New receive address saved", &address);
        else notice(parent, GTK_MESSAGE_ERROR, "Receive address not generated",
                    "Check the passphrase and wallet lock, then try again.");
    } else forget_passphrase(pass);
    session_unref(session);
}

typedef enum { RESCAN, RECOVER, BALANCE, PAYMENT_PREVIEW, PAYMENT_REVIEW, PAYMENT_CONFIRM, PAYMENT_STATUS, NEXT_RECEIVE, HISTORY, RESERVATIONS, BACKUP, COINS, COIN_FREEZE, COIN_LABEL, ENCRYPT } WalletAction;

typedef struct {
    char *path, *password, *phrase, *confirmation;
    WalletSession *session;
    WalletAction action;
    gboolean encrypted;
    XslWalletCreateResult creation;
    XslRescanResult scan;
    XslRescanSummary summary;
    XslWalletBalanceResult balance_status;
    XslWalletBalance balance;
    XslWalletCoinPage coins;
    XslWalletCoinRow coin;
    XslCoinFreeze freeze_status;
    char coin_tip[65];
    char *coin_label;
    XslUtxo *preview_coins;
    size_t preview_count;
    uint64_t coin_height;
    int freeze;
    char *recipient, *amount;
    uint64_t fee_rate;
    XslPreviewStatus preview_status;
    ScruplePaymentPreview preview;
    XslDevnetReview *review;
    XslDevnetReviewInfo review_info;
    XslDevnetSendStatus send_status;
    XslDevnetSendReceipt receipt;
    char txid[65];
    XslPendingStatus observation_status;
    XslPendingObservation observation;
    int receive_net;
    ScrupleNextReceive next_receive;
    ScrupleReceiveStatus receive_status;
    ScrupleWalletHistory history;
    ScrupleHistoryCursor history_cursor;
    ScrupleHistoryStatus history_status;
    ScrupleReservationStatus reservation_status;
    ScrupleReservations reservations;
    XslWalletViewResult backup_status;
    XslWalletEncryptResult encrypt_status;
    struct stat encryption_identity;
    ScrupleWalletBackup backup;
} WalletScan;

static const char *scan_passphrase(void *ctx)
{
    return *(const char *const *)ctx;
}

static void run_scan(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    WalletScan *op = data;
    const char *pass = *op->password ? op->password : NULL;
    if (op->phrase) {
        op->encrypted = pass != NULL;
        op->creation = scruple_gui_wallet_recover_leased(op->path, op->phrase, pass, &op->session->lock);
        forget_passphrase(op->phrase);
        op->phrase = NULL;
    }
    if (op->action == PAYMENT_PREVIEW) {
        if (op->preview_count) {
            const XslReviewedCoins reviewed = {op->preview_coins, op->preview_count,
                                                op->coin_height, op->coin_tip};
            op->preview_status = scruple_gui_wallet_selected_preview(op->path, pass, &wallet_rpc,
                op->recipient, op->amount, op->fee_rate, &reviewed, &op->preview);
        } else op->preview_status = scruple_gui_wallet_payment_preview(op->path, pass, &wallet_rpc,
            op->recipient, op->amount, op->fee_rate, &op->preview);
    } else if (op->action == PAYMENT_REVIEW) {
        if (!op->amount) {
            const XslReviewedCoins reviewed = {op->preview_coins, op->preview_count,
                                               op->coin_height, op->coin_tip};
            op->send_status = scruple_gui_wallet_sweep_review(op->path, pass, &wallet_rpc,
                op->recipient, op->fee_rate, op->preview_count ? &reviewed : NULL, &op->review, &op->review_info);
        } else if (op->preview_count) {
            const XslReviewedCoins reviewed = {op->preview_coins, op->preview_count,
                                                op->coin_height, op->coin_tip};
            op->send_status = scruple_gui_wallet_selected_review(op->path, pass, &wallet_rpc,
                op->recipient, op->amount, op->fee_rate, &reviewed, &op->review, &op->review_info);
        } else op->send_status = scruple_gui_wallet_review(op->path, pass, &wallet_rpc,
            op->recipient, op->amount, op->fee_rate, &op->review, &op->review_info);
    } else if (op->action == PAYMENT_CONFIRM)
        op->send_status = scruple_gui_wallet_confirm_leased(op->review, pass, &op->receipt, &op->session->lock);
    else if (op->action == PAYMENT_STATUS)
        op->observation_status = scruple_gui_wallet_observe(op->path, pass, &wallet_rpc,
            op->txid, &op->observation);
    else if (op->action == NEXT_RECEIVE) {
        op->receive_net = receive_network();
        op->receive_status = op->receive_net < 0 ? SCRUPLE_RECEIVE_UNAVAILABLE :
            scruple_gui_wallet_next_receive(op->path, pass, &wallet_rpc,
                (XslNetwork)op->receive_net, &op->next_receive);
    } else if (op->action == HISTORY) {
        op->receive_net = receive_network();
        XslRpcClient history_rpc = wallet_rpc;
        history_rpc.timeout_ms = 8000;
        op->history_status = op->receive_net < 0 ? SCRUPLE_HISTORY_RPC :
            scruple_gui_wallet_history_page(op->path, pass, &history_rpc, (XslNetwork)op->receive_net,
                                            op->history_cursor, &op->history);
    } else if (op->action == RESERVATIONS) {
        op->reservation_status = scruple_gui_wallet_reservations(op->path, pass, &op->reservations);
    } else if (op->action == BACKUP) {
        op->backup_status = xsl_wallet_lock_matches(&op->session->lock, op->path) ?
            scruple_gui_wallet_backup_read(op->path, pass, &op->backup) : XSL_WALLET_VIEW_IO;
    } else if (op->action == ENCRYPT) {
        op->encrypt_status = xsl_wallet_encrypt_leased(op->path, pass, op->confirmation,
            &op->encryption_identity, &op->session->lock);
        forget_passphrase(op->confirmation);
        op->confirmation = NULL;
    } else if (op->action == COINS)
        op->balance_status = scruple_gui_wallet_coins(op->path, pass, &wallet_rpc, &op->coins);
    else if (op->action == COIN_FREEZE) {
        op->freeze_status = xsl_wallet_freeze_leased(op->path, scan_passphrase, &pass, &wallet_rpc,
            &op->session->lock, op->coin_tip, op->coin_height, &op->coin, op->freeze);
    } else if (op->action == COIN_LABEL) {
        op->freeze_status = xsl_wallet_coin_label_leased(op->path, scan_passphrase, &pass, &wallet_rpc,
            &op->session->lock, op->coin_tip, op->coin_height, &op->coin, op->coin_label);
    } else if (op->action == BALANCE)
        op->balance_status = scruple_gui_wallet_balance(op->path, pass, &wallet_rpc, &op->balance);
    else if (op->creation == XSL_WALLET_CREATE_OK)
        op->scan = scruple_gui_wallet_rescan_leased(op->path, pass, &wallet_rpc, &op->summary, &op->session->lock);
    forget_passphrase(op->password);
    op->password = NULL;
    g_task_return_boolean(task, TRUE);
}

static void queue_wallet_action(GtkWindow *parent, WalletScan *op);

enum { COIN_FROZEN = 6, COIN_INDEX, COIN_LABEL_OVERSIZED, COIN_QUOTE_ELIGIBLE };

static size_t coin_selection(GtkTreeSelection *selection, guint *indexes, gboolean *quote,
                             gboolean *frozen, gboolean *label_oversized)
{
    GtkTreeModel *model;
    GList *paths = gtk_tree_selection_get_selected_rows(selection, &model);
    size_t count = 0;
    *quote = paths != NULL;
    for (GList *p = paths; p; p = p->next) {
        GtkTreeIter row;
        gboolean eligible;
        guint index;
        if (!gtk_tree_model_get_iter(model, &row, p->data) || count == XSL_REVIEWED_COIN_MAX) {
            *quote = FALSE;
            count = 0;
            break;
        }
        gtk_tree_model_get(model, &row, COIN_INDEX, &index, COIN_QUOTE_ELIGIBLE, &eligible,
                           COIN_FROZEN, frozen, COIN_LABEL_OVERSIZED, label_oversized, -1);
        if (!eligible) *quote = FALSE;
        if (indexes) indexes[count] = index;
        ++count;
    }
    g_list_free_full(paths, (GDestroyNotify)gtk_tree_path_free);
    return count;
}

static void select_coin(GtkTreeSelection *selection, GtkDialog *d)
{
    gboolean eligible, frozen = FALSE, label_oversized = TRUE;
    size_t count = coin_selection(selection, NULL, &eligible, &frozen, &label_oversized);
    GtkWidget *action = gtk_dialog_get_widget_for_response(d, GTK_RESPONSE_APPLY);
    gtk_widget_set_sensitive(action, count == 1);
    if (count == 1)
        gtk_button_set_label(GTK_BUTTON(action), frozen ? "_Unfreeze selected coin" : "_Freeze selected coin");
    gtk_dialog_set_response_sensitive(d, GTK_RESPONSE_YES, count == 1 && !label_oversized);
    gtk_dialog_set_response_sensitive(d, GTK_RESPONSE_OK, eligible);
    if (gtk_dialog_get_widget_for_response(d, GTK_RESPONSE_REJECT))
        gtk_dialog_set_response_sensitive(d, GTK_RESPONSE_REJECT, eligible);
}

static void payment_form(GtkWindow *, gboolean review, const WalletScan *snapshot,
                         const XslUtxo *, size_t count);

static void review_coin(GtkWindow *parent, const WalletScan *snapshot, const XslWalletCoinRow *coin,
                         gboolean editing_label)
{
    if (!snapshot->session || snapshot->session != selected_wallet(parent) ||
        !gtk_widget_get_visible(GTK_WIDGET(parent)) || (editing_label && coin->label_too_long)) return;
    const int freeze = !coin->frozen;
    GtkWidget *d = dialog(parent, editing_label ? "Edit coin label" :
                           freeze ? "Confirm coin freeze" : "Confirm coin unfreeze",
                           editing_label ? "_Save label" : freeze ? "_Freeze coin" : "_Unfreeze coin");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    char *text = g_strdup_printf(
        "%s %" PRIu64 ":%" PRIu32 ":%" PRIu32 " at local height %" PRIu64
        "?\n\n%s It does not send a transaction or change any pending reservation.",
        editing_label ? "Label coin" : freeze ? "Freeze" : "Unfreeze", coin->point.height, coin->point.tx_index,
        coin->point.out_index, snapshot->coins.height,
        editing_label ? "Leave the label blank to remove it." : "This changes only the selected wallet's freeze setting.");
    GtkWidget *label = gtk_label_new(text);
    g_free(text);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 60);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 6);
    GtkWidget *name = NULL;
    if (editing_label) {
        name = gtk_entry_new();
        gtk_entry_set_placeholder_text(GTK_ENTRY(name), "Coin label");
        gtk_entry_set_max_length(GTK_ENTRY(name), XSL_WALLET_COIN_LABEL_BYTES - 1);
        gtk_entry_set_text(GTK_ENTRY(name), coin->label);
        gtk_box_pack_start(GTK_BOX(box), name, FALSE, FALSE, 4);
        g_object_ref(name);
    }
    GtkWidget *password = secret_input(box, "Wallet passphrase (blank if unencrypted)");
    g_object_ref(password);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    gtk_widget_show_all(d);
    char *pass = NULL, *draft = NULL;
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT &&
        gtk_widget_get_visible(GTK_WIDGET(parent))) {
        pass = g_strdup(gtk_entry_get_text(GTK_ENTRY(password)));
        if (name) draft = g_strdup(gtk_entry_get_text(GTK_ENTRY(name)));
    }
    if (name) g_object_unref(name);
    gtk_entry_set_text(GTK_ENTRY(password), "");
    g_object_unref(password);
    gtk_widget_destroy(d);
    g_object_unref(d);
    if (pass && !working && snapshot->session == selected_wallet(parent)) {
        WalletScan *op = g_new0(WalletScan, 1);
        *op = (WalletScan){.action = editing_label ? COIN_LABEL : COIN_FREEZE,
            .path = g_strdup(snapshot->path), .session = session_ref(snapshot->session), .password = pass,
            .coin = *coin, .coin_height = snapshot->coins.height, .freeze = freeze, .coin_label = draft};
        memcpy(op->coin_tip, snapshot->coins.tip, sizeof op->coin_tip);
        queue_wallet_action(parent, op);
    } else {
        forget_passphrase(pass);
        g_free(draft);
    }
}

static void show_coin_change(GtkWindow *parent, const WalletScan *op)
{
    gboolean label = op->action == COIN_LABEL;
    switch (op->freeze_status) {
    case XSL_COIN_FREEZE_OK:
        notice(parent, GTK_MESSAGE_INFO, label ? "Coin label saved" : op->freeze ? "Coin frozen" : "Coin unfrozen",
               "Only wallet metadata changed. Reopen Coins to refresh the list.");
        break;
    case XSL_COIN_FREEZE_UNCHANGED:
        notice(parent, GTK_MESSAGE_INFO, label ? "Coin label unchanged" : "Coin unchanged",
               label ? "It already has that label." : "It already has that freeze state.");
        break;
    case XSL_COIN_FREEZE_UNCERTAIN:
        notice(parent, GTK_MESSAGE_WARNING, "Coin state not confirmed",
               "The wallet write may have happened. Reopen Coins and check before trying again.");
        break;
    default:
        notice(parent, GTK_MESSAGE_WARNING, label ? "Coin label unchanged" : "Coin unchanged",
               op->freeze_status == XSL_COIN_FREEZE_STALE
                 ? "The coin, label or chain tip changed. Reopen Coins to review it again."
                 : label && op->freeze_status == XSL_COIN_FREEZE_INVALID
                     ? "Use a label of at most 127 UTF-8 bytes after trimming."
                     : "Check the wallet, passphrase and authenticated local node.");
        break;
    }
}

static void show_coins(GtkWindow *parent, const WalletScan *op)
{
    if (op->balance_status != XSL_WALLET_BALANCE_OK) {
        notice(parent, GTK_MESSAGE_WARNING, "Coins unavailable",
            op->balance_status == XSL_WALLET_BALANCE_STALE ?
            "The chain tip changed. Reopen Coins to try again." :
            "Check the wallet passphrase and authenticated local node.");
        return;
    }
    const XslWalletCoinPage *page = &op->coins;
    GtkWidget *d = dialog(parent, "Coins", "_Done");
    g_object_ref_sink(d);
    gtk_dialog_add_button(GTK_DIALOG(d), "_Freeze selected coin", GTK_RESPONSE_APPLY);
    gtk_dialog_add_button(GTK_DIALOG(d), "Edit coin _label", GTK_RESPONSE_YES);
    gtk_dialog_add_button(GTK_DIALOG(d), "_Preview with selected coins", GTK_RESPONSE_OK);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(d), GTK_RESPONSE_OK, FALSE);
    if (devnet_wallet && !strcmp(devnet_wallet, op->path)) {
        gtk_dialog_add_button(GTK_DIALOG(d), "_Review selected devnet payment", GTK_RESPONSE_REJECT);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(d), GTK_RESPONSE_REJECT, FALSE);
    }
    gtk_dialog_set_response_sensitive(GTK_DIALOG(d), GTK_RESPONSE_APPLY, FALSE);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(d), GTK_RESPONSE_YES, FALSE);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT);
    gtk_window_set_default_size(GTK_WINDOW(d), 880, 420);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    char summary[160];
    g_snprintf(summary, sizeof summary,
        page->count ? "%zu of %zu confirmed wallet outputs at height %" PRIu64 ". Select coins to preview a payment, or select one to edit it." :
                      "No confirmed wallet outputs (%zu of %zu) at height %" PRIu64 ".",
        page->count, page->total, page->height);
    GtkWidget *label = gtk_label_new(summary);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 6);

    static const char *const titles[] = {"Outpoint", "State", "Amount (XSL)",
                                         "Confirmations", "Label", "Creating transaction"};
    GtkListStore *store = gtk_list_store_new(10, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                            G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                            G_TYPE_BOOLEAN, G_TYPE_UINT, G_TYPE_BOOLEAN, G_TYPE_BOOLEAN);
    const uint64_t unit = UINT64_C(100000000);
    for (size_t i = 0; i < page->count; ++i) {
        const XslWalletCoinRow *c = &page->rows[i];
        char point[48], amount[32], conf[24], txid[65];
        g_snprintf(point, sizeof point, "%" PRIu64 ":%" PRIu32 ":%" PRIu32,
                   c->point.height, c->point.tx_index, c->point.out_index);
        g_snprintf(amount, sizeof amount, "%" PRIu64 ".%08" PRIu64, c->amount / unit, c->amount % unit);
        g_snprintf(conf, sizeof conf, "%" PRIu64, c->confirmations);
        static const char hex[] = "0123456789abcdef";
        for (size_t b = 0; b < sizeof c->creating_txid; ++b) {
            txid[b * 2] = hex[c->creating_txid[b] >> 4];
            txid[b * 2 + 1] = hex[c->creating_txid[b] & 15];
        }
        txid[64] = 0;
        char *state = c->selectable ? g_strdup("Spendable") :
            g_strdup_printf("%s%s%s", c->mature ? "" : "Immature",
                c->frozen ? (c->mature ? "Frozen" : " · Frozen") : "",
                c->pending ? (c->mature && !c->frozen ? "Pending" : " · Pending") : "");
        char *name = c->label_too_long ? g_strdup("Label too long to display") :
                     g_utf8_make_valid(c->label, -1);
        GtkTreeIter row;
        gtk_list_store_insert_with_values(store, &row, -1, 0, point, 1, state, 2, amount,
                                         3, conf, 4, name, 5, txid, COIN_FROZEN, (gboolean)c->frozen,
                                         COIN_INDEX, (guint)i, COIN_LABEL_OVERSIZED, (gboolean)c->label_too_long,
                                         COIN_QUOTE_ELIGIBLE, c->selectable && c->address_version == 1 && c->amount != 0, -1);
        g_free(name);
        g_free(state);
    }
    GtkWidget *table = gtk_tree_view_new_with_model(GTK_TREE_MODEL(store));
    g_object_unref(store);
    for (size_t i = 0; i < G_N_ELEMENTS(titles); ++i) {
        GtkCellRenderer *cell = gtk_cell_renderer_text_new();
        GtkTreeViewColumn *column = gtk_tree_view_column_new_with_attributes(titles[i], cell,
                                                                            "text", (int)i, NULL);
        gtk_tree_view_column_set_resizable(column, TRUE);
        gtk_tree_view_append_column(GTK_TREE_VIEW(table), column);
    }
    GtkTreeSelection *selection = gtk_tree_view_get_selection(GTK_TREE_VIEW(table));
    gtk_tree_selection_set_mode(selection, GTK_SELECTION_MULTIPLE);
    g_signal_connect(selection, "changed", G_CALLBACK(select_coin), d);
    g_object_ref(selection);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(scroll), table);
    gtk_box_pack_start(GTK_BOX(box), scroll, TRUE, TRUE, 6);
    gtk_widget_show_all(d);
    guint indexes[XSL_REVIEWED_COIN_MAX];
    gint response = gtk_dialog_run(GTK_DIALOG(d));
    gboolean eligible, frozen, oversized;
    size_t count = coin_selection(selection, indexes, &eligible, &frozen, &oversized);
    g_object_unref(selection);
    gtk_widget_destroy(d);
    g_object_unref(d);
    if ((response == GTK_RESPONSE_APPLY || response == GTK_RESPONSE_YES) && count == 1 && indexes[0] < page->count)
        review_coin(parent, op, &page->rows[indexes[0]], response == GTK_RESPONSE_YES);
    else if ((response == GTK_RESPONSE_OK || response == GTK_RESPONSE_REJECT) && eligible && count) {
        XslUtxo coins[XSL_REVIEWED_COIN_MAX];
        for (size_t i = 0; i < count; ++i) {
            if (indexes[i] >= page->count) return;
            const XslWalletCoinRow *row = &page->rows[indexes[i]];
            coins[i] = (XslUtxo){.point = row->point, .coinbase = row->coinbase,
                .output = {.amount = row->amount, .address_version = row->address_version}};
            memcpy(coins[i].output.address_hash, row->address_hash, sizeof row->address_hash);
            memcpy(coins[i].output.creating_txid, row->creating_txid, sizeof row->creating_txid);
        }
        payment_form(parent, response == GTK_RESPONSE_REJECT, op, coins, count);
    }
}

static void show_balance(GtkWindow *parent, const WalletScan *op)
{
    if (op->balance_status != XSL_WALLET_BALANCE_OK) {
        const char *message = op->balance_status == XSL_WALLET_BALANCE_STALE ?
            "The local chain changed while reading. Refresh the balance." :
            "Check the wallet file, passphrase, and local node connection.";
        notice(parent, GTK_MESSAGE_WARNING, "Balance unavailable", message);
        return;
    }
    const XslWalletBalance *b = &op->balance;
    const uint64_t unit = UINT64_C(100000000);
    char *detail = g_strdup_printf(
        "Spendable: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Immature rewards: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Frozen mature coins: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Reserved locally: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "\n%zu active outputs at local height %" PRIu64
        ". Unconfirmed incoming funds and other mempool activity are not included.",
        b->spendable / unit, b->spendable % unit, b->immature / unit, b->immature % unit,
        b->frozen / unit, b->frozen % unit, b->pending / unit, b->pending % unit,
        b->output_count, b->height);
    notice(parent, GTK_MESSAGE_INFO, "Wallet balance", detail);
    g_free(detail);
}

static void show_payment_preview(GtkWindow *parent, const WalletScan *op)
{
    if (op->preview_status != XSL_PREVIEW_OK) {
        const char *message = "Check the wallet file, passphrase, and local node connection.";
        if (op->preview_status == XSL_PREVIEW_INVALID)
            message = "Use a checksummed Scruple address and a positive decimal XSL amount with up to eight places, or choose Send Max.";
        else if (op->preview_status == XSL_PREVIEW_CHAIN)
            message = op->preview_count ? "The network or chain tip changed. Reopen Coins and select again." :
                "The destination does not match the node network, or the chain changed. Check the network and try again.";
        else if (op->preview_status == XSL_PREVIEW_QUOTE && op->preview.selection == XSL_WALLET_QUOTE_INSUFFICIENT)
            message = "Not enough mature, unfrozen and unreserved coins for this estimate.";
        notice(parent, GTK_MESSAGE_WARNING, "Payment preview unavailable", message);
        return;
    }
    static const char *const names[] = {"mainnet", "testnet", "devnet"};
    const ScruplePaymentPreview *p = &op->preview;
    const XslWalletQuote *q = &p->quote;
    const uint64_t unit = UINT64_C(100000000);
    char *detail = g_strdup_printf(
        "Network: %s · local height %" PRIu64 "\nRecipient: %s\n"
        "Amount: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Fee: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Change: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "%zu inputs, %zu outputs, %zu bytes.\n\n"
        "Target fee rate: %" PRIu64 " gr/B. Nothing was signed, reserved, or sent.",
        names[p->network], p->height, op->recipient, q->send / unit, q->send % unit,
        q->fee / unit, q->fee % unit, q->change / unit, q->change % unit,
        q->inputs, q->outputs, q->bytes, op->fee_rate);
    notice(parent, GTK_MESSAGE_INFO, op->preview_count ? "Selected-coin preview only" : "Payment preview only", detail);
    g_free(detail);
}

static void attest(GtkToggleButton *toggle, GtkDialog *d)
{
    gtk_dialog_set_response_sensitive(d, GTK_RESPONSE_ACCEPT,
                                      gtk_toggle_button_get_active(toggle));
}

/* The worker returns the exact backend review, never a reconstructed quote.
 * Cancel frees it. Confirm moves it to exactly one new worker. */
static void show_review(GtkWindow *parent, WalletScan *op)
{
    if (op->send_status != XSL_DEVNET_SEND_OK) {
        const char *detail = "Check the private wallet, passphrase, and managed node.";
        if (op->send_status == XSL_DEVNET_SEND_INVALID)
            detail = "Use a checksummed devnet address and enter at least 0.00005000 XSL, with up to eight decimal places.";
        else if (op->send_status == XSL_DEVNET_SEND_COIN)
            detail = "Not enough mature, unfrozen and unreserved coins, or the payment exceeds transaction limits.";
        notice(parent, GTK_MESSAGE_WARNING, "No payment to review", detail);
        return;
    }
    GtkWidget *d = dialog(parent, "Confirm private devnet payment", "_Sign and submit on private devnet");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    const XslDevnetReviewInfo *info = &op->review_info;
    const XslWalletQuote *q = &info->quote;
    const uint64_t unit = UINT64_C(100000000);
    uint64_t total = q->send + q->fee;
    char *detail = g_strdup_printf(
        "Private devnet only. This cannot spend mainnet funds.\n"
        "%sVerify the full recipient before signing:\n%s\n\n"
        "Amount: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Fee: %" PRIu64 ".%08" PRIu64 " XSL (%" PRIu64 " grains)\n"
        "Change: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "Total debited: %" PRIu64 ".%08" PRIu64 " XSL\n"
        "%zu inputs, %zu outputs, %zu bytes · height %" PRIu64 ".\n"
        "Target fee rate: %" PRIu64 " gr/B. This quote expires two minutes after preparation.%s",
        op->amount ? "" : "Send Max: one recipient receives the reviewed inputs minus the fee. No change returns.\n",
        info->recipient, q->send / unit, q->send % unit, q->fee / unit, q->fee % unit, q->fee,
        q->change / unit, q->change % unit, total / unit, total % unit,
        q->inputs, q->outputs, q->bytes, info->height, op->fee_rate,
        q->fee > q->send / 20 || q->fee > UINT64_C(1000000)
            ? "\nHigh fee: more than 5% of the amount or above 0.01 XSL." : "");
    GtkWidget *label = gtk_label_new(detail);
    g_free(detail);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 70);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 8);
    if (op->preview_count) {
        GString *selected = g_string_new("Exact selected inputs (height:transaction:output):");
        for (size_t i = 0; i < op->preview_count; ++i) {
            XslOutPoint point = op->preview_coins[i].point;
            g_string_append_printf(selected, "\n%" PRIu64 ":%" PRIu32 ":%" PRIu32,
                                   point.height, point.tx_index, point.out_index);
        }
        GtkWidget *points = gtk_label_new(selected->str);
        g_string_free(selected, TRUE);
        gtk_label_set_selectable(GTK_LABEL(points), TRUE);
        gtk_label_set_xalign(GTK_LABEL(points), 0);
        GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
        gtk_widget_set_size_request(scroll, -1, 88);
        gtk_container_add(GTK_CONTAINER(scroll), points);
        gtk_box_pack_start(GTK_BOX(box), scroll, FALSE, TRUE, 4);
    }
    GtkWidget *verified = gtk_check_button_new_with_label("I verified the recipient, amount and fee");
    gtk_box_pack_start(GTK_BOX(box), verified, FALSE, FALSE, 4);
    GtkWidget *password = secret_input(box, "Re-enter wallet passphrase (blank if unencrypted)");
    g_object_ref(password);
    g_object_ref(verified);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(d), GTK_RESPONSE_ACCEPT, FALSE);
    g_signal_connect(verified, "toggled", G_CALLBACK(attest), d);
    gtk_widget_show_all(d);
    char *pass = NULL;
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT &&
        gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(verified)) &&
        gtk_widget_get_visible(GTK_WIDGET(parent)))
        pass = g_strdup(gtk_entry_get_text(GTK_ENTRY(password)));
    gtk_entry_set_text(GTK_ENTRY(password), "");
    g_object_unref(password);
    g_object_unref(verified);
    gtk_widget_destroy(d);
    g_object_unref(d);
    if (pass && selected_wallet(parent) == op->session) {
        WalletScan *confirmation = g_new0(WalletScan, 1);
        *confirmation = (WalletScan){.action = PAYMENT_CONFIRM, .password = pass, .review = op->review,
                                    .session = session_ref(op->session)};
        op->review = NULL;
        queue_wallet_action(parent, confirmation);
    } else forget_passphrase(pass);
}

static void show_submission(GtkWindow *parent, const WalletScan *op)
{
    const XslDevnetSendStatus status = op->send_status;
    const char *title = "Payment not submitted";
    const char *detail = "Check the passphrase and managed private devnet. Start a new review after checking.";
    if (status == XSL_DEVNET_SEND_REVIEW_CHANGED)
        detail = "The wallet or chain changed, or the review expired. Start a new review.";
    else if (status == XSL_DEVNET_SEND_OK) {
        title = "Private devnet accepted payment";
        detail = "Accepted by the node, not yet confirmed in a block.";
    } else if (status == XSL_DEVNET_SEND_RETAINED) {
        title = "Payment acceptance not verified";
        detail = "The selected inputs remain reserved. Check the transaction ID before retrying.";
    } else if (status == XSL_DEVNET_SEND_SYNC) {
        title = "Payment not submitted";
        detail = "Wallet reservation durability could not be verified. Inspect the wallet before trying again.";
    }
    if (op->receipt.txid[0])
        g_object_set_data_full(G_OBJECT(parent), last_txid_key, g_strdup(op->receipt.txid), g_free);
    char *message = op->receipt.txid[0] ? g_strdup_printf("%s\n\nTransaction: %s", detail, op->receipt.txid) : NULL;
    notice(parent, status == XSL_DEVNET_SEND_OK ? GTK_MESSAGE_INFO : GTK_MESSAGE_WARNING,
           title, message ? message : detail);
    g_free(message);
}

static void show_observation(GtkWindow *parent, const WalletScan *op)
{
    const char *title = "Payment status unknown";
    const char *detail = "The node has not verified this saved payment. Inputs were not released and nothing was resent.";
    char *confirmed = NULL;
    switch (op->observation_status) {
    case XSL_PENDING_STATUS_MEMPOOL:
        title = "Payment in local mempool";
        detail = "The node has the exact saved payment. It is not confirmed.";
        break;
    case XSL_PENDING_STATUS_CONFIRMED:
        title = "Payment confirmed locally";
        confirmed = g_strdup_printf("The exact saved payment appears at active height %" PRIu64 ".\nBlock: %s",
                                    op->observation.height, op->observation.block_hash);
        detail = confirmed;
        break;
    case XSL_PENDING_STATUS_STALE:
        detail = "The local chain changed during the check. Check again; no wallet changes were made.";
        break;
    case XSL_PENDING_STATUS_LOCAL_MISSING:
        detail = "This wallet has no saved signed payment for that transaction ID.";
        break;
    case XSL_PENDING_STATUS_BAD_WALLET:
        detail = "Check the private wallet file and passphrase.";
        break;
    case XSL_PENDING_STATUS_BAD_REQUEST:
        detail = "Enter a 64-character hexadecimal transaction ID.";
        break;
    case XSL_PENDING_STATUS_WRONG_NETWORK:
    case XSL_PENDING_STATUS_RPC:
        detail = "The private devnet could not be reached or verified.";
        break;
    case XSL_PENDING_STATUS_MISMATCH:
        detail = "The node's transaction does not match this wallet's saved payment. Inputs were not released.";
        break;
    case XSL_PENDING_STATUS_UNKNOWN:
        break;
    }
    notice(parent, GTK_MESSAGE_INFO, title, detail);
    g_free(confirmed);
}

static void show_next_receive(GtkWindow *parent, const WalletScan *op)
{
    if (op->receive_status == SCRUPLE_RECEIVE_OK) {
        char *title = op->next_receive.indexed ?
            g_strdup_printf("Next unused receive address · HD #%u", (unsigned)op->next_receive.key.index) :
            g_strdup("Next unused receive address · legacy key");
        show_address_on_network(parent, title, &op->next_receive.key, op->receive_net);
        g_free(title);
        return;
    }
    const char *title = "Receive address unavailable";
    const char *detail = "Check the wallet file, passphrase and local node.";
    if (op->receive_status == SCRUPLE_RECEIVE_FALLBACK || op->receive_status == SCRUPLE_RECEIVE_EMPTY) {
        title = "No unused receive address available";
        detail = "Choose New receive address to derive a fresh one.";
    } else if (op->receive_status == SCRUPLE_RECEIVE_STALE)
        detail = "The chain changed while checking recent use. Try again.";
    notice(parent, GTK_MESSAGE_INFO, title, detail);
}

static GtkWidget *history_label(const char *text, gboolean selectable)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_selectable(GTK_LABEL(label), selectable);
    return label;
}

static void show_history(GtkWindow *parent, const WalletScan *op)
{
    if (op->history_status != SCRUPLE_HISTORY_OK) {
        const char *detail = "The local node could not provide a complete recent history. Check the wallet and local node.";
        if (op->history_status == SCRUPLE_HISTORY_LIMIT)
            detail = "The saved key set exceeds this view’s limit, or the page is out of range. No partial result is shown.";
        else if (op->history_status == SCRUPLE_HISTORY_STALE)
            detail = "The active chain or wallet key set changed. Reopen Wallet history to start a fresh view.";
        else if (op->history_status == SCRUPLE_HISTORY_WALLET)
            detail = "Check the private wallet file and passphrase.";
        notice(parent, GTK_MESSAGE_INFO, "Wallet history unavailable", detail);
        return;
    }
    const ScrupleWalletHistory *h = &op->history;
    static const char *const networks[] = {"mainnet", "testnet", "devnet"};
    static const char *const types[] = {"Mined", "Received", "Sent", "Self transfer"};
    const uint64_t unit = UINT64_C(100000000);
    enum { BROWSE = 1, OLDER, NEWER };
    const ScrupleHistoryCursor *at = &h->cursor;
    GtkWidget *d = dialog(parent, at->confirmed_only ? "Confirmed wallet history" : "Recent wallet history", "_Done");
    if (!at->confirmed_only) gtk_dialog_add_button(GTK_DIALOG(d), "_Browse confirmed", BROWSE);
    else {
        if (at->offset) gtk_dialog_add_button(GTK_DIALOG(d), "_Newer", NEWER);
        if (h->more && at->offset < SCRUPLE_HISTORY_MAX_OFFSET)
            gtk_dialog_add_button(GTK_DIALOG(d), "_Older", OLDER);
    }
    g_object_ref_sink(d);
    gtk_window_set_default_size(GTK_WINDOW(d), 660, 490);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    char *summary = at->confirmed_only ?
        g_strdup_printf("%s · local height %" PRIu64 " · confirmed page %" PRIu64 ". %s",
            networks[op->receive_net], h->height, at->offset / SCRUPLE_HISTORY_ROWS + 1,
            h->more && at->offset == SCRUPLE_HISTORY_MAX_OFFSET ? "Maximum browse depth reached." :
                "Pending transactions are excluded so the page order stays stable.") :
        g_strdup_printf("%s · local height %" PRIu64 ". %s", networks[op->receive_net], h->height,
            h->more ? "Showing the latest 20 entries. Browse confirmed for older transactions." :
                "Available local history for saved wallet keys. Pruned records and local-only reservations may not appear.");
    gtk_box_pack_start(GTK_BOX(box), history_label(summary, FALSE), FALSE, FALSE, 4);
    g_free(summary);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    GtkWidget *rows = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_container_set_border_width(GTK_CONTAINER(rows), 6);
    gtk_container_add(GTK_CONTAINER(scroll), rows);
    gtk_box_pack_start(GTK_BOX(box), scroll, TRUE, TRUE, 8);
    if (!h->count)
        gtk_box_pack_start(GTK_BOX(rows), history_label("No matching transactions in the local node's available history.", FALSE),
                           FALSE, FALSE, 6);
    for (size_t i = 0; i < h->count; ++i) {
        const ScrupleHistoryRow *r = &h->rows[i];
        GDateTime *time = !r->pending && r->timestamp <= INT64_MAX ?
            g_date_time_new_from_unix_local((gint64)r->timestamp) : NULL;
        char *date = time ? g_date_time_format(time, "%Y-%m-%d %H:%M %Z") : NULL;
        char *state = r->pending ? g_strdup("Pending in local mempool") :
            g_strdup_printf("%" PRIu64 " confirmations · block %" PRIu64 "%s%s",
                            r->confirmations, r->height, date ? " · " : "", date ? date : "");
        char *text = g_strdup_printf(
            "%s · %s%" PRIu64 ".%08" PRIu64 " XSL · Fee %" PRIu64 " grains\n%s\n%s",
            types[r->direction], r->negative ? "-" : "+", r->magnitude / unit,
            r->magnitude % unit, r->fee, state, r->txid);
        gtk_box_pack_start(GTK_BOX(rows), history_label(text, TRUE), FALSE, FALSE, 4);
        g_free(text);
        g_free(state);
        g_free(date);
        if (time) g_date_time_unref(time);
    }
    gtk_widget_show_all(d);
    int response = gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
    g_object_unref(d);
    if (!gtk_widget_get_visible(GTK_WIDGET(parent))) return;
    ScrupleHistoryCursor next;
    if (response == BROWSE && !at->confirmed_only) next = (ScrupleHistoryCursor){.confirmed_only = 1};
    else if (response == OLDER && at->confirmed_only && h->more && at->offset < SCRUPLE_HISTORY_MAX_OFFSET) {
        next = *at;
        next.offset += SCRUPLE_HISTORY_ROWS;
    } else if (response == NEWER && at->confirmed_only && at->offset >= SCRUPLE_HISTORY_ROWS) {
        next = *at;
        next.offset -= SCRUPLE_HISTORY_ROWS;
    } else return;
    char *pass = ask_passphrase(parent, "Read confirmed wallet history", FALSE, NULL);
    if (!pass) return;
    if (!gtk_widget_get_visible(GTK_WIDGET(parent))) { forget_passphrase(pass); return; }
    WalletScan *read = g_new0(WalletScan, 1);
    *read = (WalletScan){.path = g_strdup(op->path), .password = pass, .action = HISTORY, .history_cursor = next};
    queue_wallet_action(parent, read);
}

static void show_reservations(GtkWindow *parent, const WalletScan *op)
{
    if (op->reservation_status != SCRUPLE_RESERVATIONS_OK) {
        const char *detail = "Check the private wallet file and passphrase.";
        if (op->reservation_status == SCRUPLE_RESERVATIONS_INVALID)
            detail = "The saved reservations or transaction records are inconsistent. No changes were made.";
        else if (op->reservation_status == SCRUPLE_RESERVATIONS_LIMIT)
            detail = "This wallet has too many saved reservations to inspect safely here. No partial results are shown.";
        notice(parent, GTK_MESSAGE_WARNING, "Local reservations unavailable", detail);
        return;
    }
    const ScrupleReservations *r = &op->reservations;
    GtkWidget *d = dialog(parent, "Local input reservations", "_Done");
    g_object_ref_sink(d);
    gtk_window_set_default_size(GTK_WINDOW(d), 630, 385);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    char *summary = g_strdup_printf(
        "Reserved inputs in the wallet file: %zu. Linked to saved transactions: %zu. Unlinked: %zu.\n"
        "This local record does not prove a payment is pending or confirmed. Nothing was released or resent.",
        r->total, r->linked, r->total - r->linked);
    gtk_box_pack_start(GTK_BOX(box), history_label(summary, FALSE), FALSE, FALSE, 6);
    g_free(summary);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    GtkWidget *rows = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_container_add(GTK_CONTAINER(scroll), rows);
    gtk_box_pack_start(GTK_BOX(box), scroll, TRUE, TRUE, 8);
    if (!r->count)
        gtk_box_pack_start(GTK_BOX(rows), history_label("No saved transactions could be linked to reservations.", FALSE),
                           FALSE, FALSE, 6);
    else if (r->transactions > r->count)
        gtk_box_pack_start(GTK_BOX(rows), history_label("Showing the first 20 linked transactions by ID.", FALSE),
                           FALSE, FALSE, 6);
    for (size_t i = 0; i < r->count; ++i) {
        const ScrupleReservationRow *row = &r->rows[i];
        char *text = g_strdup_printf("Transaction %s\n%zu of %zu inputs are still reserved locally.",
                                     row->txid, row->held, row->inputs);
        gtk_box_pack_start(GTK_BOX(rows), history_label(text, TRUE), FALSE, FALSE, 4);
        g_free(text);
    }
    gtk_widget_show_all(d);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
    g_object_unref(d);
}

static void finish_scan(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    WalletScan *op = g_task_get_task_data(G_TASK(result));
    GtkWindow *parent = GTK_WINDOW(source);
    working = FALSE;
    if (gtk_widget_get_visible(GTK_WIDGET(parent))) {
        GtkWidget *toolbar = g_object_get_data(source, wallet_bar_key);
        if (op->action == PAYMENT_PREVIEW) show_payment_preview(parent, op);
        else if (op->action == PAYMENT_REVIEW) show_review(parent, op);
        else if (op->action == PAYMENT_CONFIRM) show_submission(parent, op);
        else if (op->action == PAYMENT_STATUS) show_observation(parent, op);
        else if (op->action == NEXT_RECEIVE) show_next_receive(parent, op);
        else if (op->action == HISTORY) show_history(parent, op);
        else if (op->action == RESERVATIONS) show_reservations(parent, op);
        else if (op->action == BALANCE) show_balance(parent, op);
        else if (op->action == COINS) show_coins(parent, op);
        else if (op->action == COIN_FREEZE || op->action == COIN_LABEL) show_coin_change(parent, op);
        else if (op->action == ENCRYPT && selected_wallet(parent) == op->session) {
            if (op->encrypt_status == XSL_WALLET_ENCRYPT_OK) {
                op->session->encrypted = TRUE;
                show_wallet_selection(parent, op->session);
                notice(parent, GTK_MESSAGE_INFO, "Wallet encrypted",
                       "The selected file is encrypted. Use the new passphrase next time you open it.");
            } else if (op->encrypt_status == XSL_WALLET_ENCRYPT_UNCERTAIN) {
                select_wallet(parent, NULL, FALSE);
                notice(parent, GTK_MESSAGE_WARNING, "Wallet encryption could not be confirmed",
                       "Reopen the wallet to verify its state. Do not repeat the operation before checking it.");
            } else notice(parent, GTK_MESSAGE_ERROR, "Wallet not encrypted",
                          "No encryption was confirmed. Check that this is the same private, unencrypted wallet.");
        }
        else if (op->action == BACKUP) {
            if (selected_wallet(parent) == op->session) {
                if (op->backup_status == XSL_WALLET_VIEW_OK) {
                    if (op->backup.kind == SCRUPLE_BACKUP_MNEMONIC) display_backup(parent, op->backup.mnemonic);
                    else display_legacy_backup(parent, op->path, &op->backup);
                } else notice(parent, GTK_MESSAGE_ERROR, "Recovery words not revealed",
                              "Check the passphrase and private wallet file. No wallet data was changed.");
            }
        }
        else if (op->creation != XSL_WALLET_CREATE_OK) {
            notice(parent, GTK_MESSAGE_ERROR, "Wallet was not recovered",
                   op->creation == XSL_WALLET_CREATE_INPUT ? "The BIP-39 words or checksum are invalid."
                   : op->creation == XSL_WALLET_CREATE_EXISTS ? "A wallet already exists at that path."
                   : "The new wallet could not be saved.");
        } else {
            if (op->action == RECOVER && xsl_wallet_lock_matches(&op->session->lock, op->path))
                select_wallet(parent, op->session, op->encrypted);
            if (op->scan == XSL_RESCAN_OK) {
                char *details = g_strdup_printf(
                    "%zu matching unspent outputs; %" PRIu64 ".%08" PRIu64 " XSL at the local node's current tip.",
                    op->summary.utxos, op->summary.balance / UINT64_C(100000000),
                    op->summary.balance % UINT64_C(100000000));
                notice(parent, GTK_MESSAGE_INFO, "Wallet scan complete", details);
                g_free(details);
            } else notice(parent, GTK_MESSAGE_WARNING, op->action == RECOVER ? "Wallet restored; scan did not finish" : "Scan did not finish",
                          "Check the local node, passphrase, and wallet lock, then choose Rescan wallet.");
        }
        if (!working && gtk_widget_get_visible(GTK_WIDGET(parent))) gtk_widget_set_sensitive(toolbar, TRUE);
    }
    xsl_wallet_review_free(op->review);
    g_free(op->path);
    g_free(op->recipient);
    g_free(op->amount);
    g_free(op->coin_label);
    g_free(op->preview_coins);
    xsl_wallet_crypto_wipe(&op->backup, sizeof op->backup);
    session_unref(op->session);
    g_free(op);
}

static void queue_wallet_action(GtkWindow *parent, WalletScan *op)
{
    GtkWidget *toolbar = g_object_get_data(G_OBJECT(parent), wallet_bar_key);
    gtk_widget_set_sensitive(toolbar, FALSE);
    working = TRUE;
    GTask *task = g_task_new(parent, NULL, finish_scan, NULL);
    g_task_set_task_data(task, op, NULL);
    g_task_run_in_thread(task, run_scan);
    g_object_unref(task);
}

typedef struct {
    WalletSession *session;
    struct stat revision;
    XslBackupRecord *record;
    char *pass;
    XslVaultSave result;
} VaultRestore;

static const char *restore_passphrase(void *data)
{
    const VaultRestore *op = data;
    return op->pass;
}

static void run_vault_restore(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    VaultRestore *op = data;
    op->result = xsl_wallet_save_restored_vault_leased(op->session->path, restore_passphrase, op,
        &op->session->lock, &op->revision, XSL_DEVNET, op->record);
    forget_passphrase(op->pass);
    op->pass = NULL;
    g_task_return_boolean(task, TRUE);
}

static void release_restore(gpointer data)
{
    VaultRestore *op = data;
    forget_passphrase(op->pass);
    xsl_multisig_backup_record_free(op->record);
    session_unref(op->session);
    g_free(op);
}

static void finish_vault_restore(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    GtkWindow *parent = GTK_WINDOW(source);
    VaultRestore *op = g_task_get_task_data(G_TASK(result));
    (void)g_task_propagate_boolean(G_TASK(result), NULL);
    GtkWidget *toolbar = g_object_get_data(source, wallet_bar_key);
    if (toolbar && gtk_widget_get_visible(GTK_WIDGET(parent))) {
        GtkMessageType type = GTK_MESSAGE_WARNING;
        const char *title = "Vault was not saved", *detail = "Could not save the vault to this private wallet.";
        switch (op->result) {
        case XSL_VAULT_SAVE_OK:
            type = GTK_MESSAGE_INFO; title = "Restored vault saved";
            detail = "Public vault metadata was saved. No keys were imported, and no funds were moved."; break;
        case XSL_VAULT_SAVE_UNCHANGED:
            type = GTK_MESSAGE_INFO; title = "Vault already saved";
            detail = "The wallet already contains this exact public vault. Nothing was written."; break;
        case XSL_VAULT_SAVE_UNCERTAIN:
            title = "Vault save could not be verified";
            detail = "Reopen the wallet and check the saved vault before trying again."; break;
        case XSL_VAULT_SAVE_STALE:
        case XSL_VAULT_SAVE_LOCK:
            detail = "The reviewed wallet changed or its lock was lost. Reopen it and review the backup again."; break;
        case XSL_VAULT_SAVE_AUTH:
            detail = "The passphrase did not unlock the reviewed wallet. Nothing was written."; break;
        default: break;
        }
        notice(parent, type, title, detail);
        if (gtk_widget_get_visible(GTK_WIDGET(parent))) gtk_widget_set_sensitive(toolbar, TRUE);
    }
    working = FALSE;
}

gboolean scruple_gui_wallet_restore_vault(GtkWindow *parent, GtkWindow *preview_window,
                                         XslBackupRecord *record)
{
    const XslBackupPreview *preview = xsl_multisig_backup_record_preview(record);
    WalletSession *session = selected_wallet(parent);
    if (!devnet_wallet || !preview || preview->network != XSL_DEVNET || working) return FALSE;
    if (!session || !xsl_wallet_lock_matches(&session->lock, session->path)) {
        notice(preview_window, GTK_MESSAGE_WARNING, "Open a wallet first",
               "The public backup was verified. Open a private devnet wallet before restoring it.");
        return FALSE;
    }
    GtkWidget *toolbar = g_object_get_data(G_OBJECT(parent), wallet_bar_key);
    struct stat revision;
    if (!toolbar || g_lstat(session->path, &revision) || !S_ISREG(revision.st_mode)) return FALSE;
    g_object_ref(parent);
    session_ref(session);
    working = TRUE;
    gtk_widget_set_sensitive(toolbar, FALSE);

    GtkWidget *review = dialog(preview_window, "Save restored vault", "_Save restored vault");
    g_object_ref_sink(review);
    gtk_dialog_set_default_response(GTK_DIALOG(review), GTK_RESPONSE_CANCEL);
    gchar *summary = g_strdup_printf("Wallet: %s\n\nDevnet vault: %s\nSecurity code: %s\n"
        "%u of %u cosigners · %u active addresses\n\nThis saves public metadata only. "
        "It replaces an existing entry for the same vault, if present. No keys or funds move.",
        session->path, preview->identity.address, preview->identity.security_code,
        (unsigned)preview->threshold, (unsigned)preview->cosigner_count, (unsigned)preview->active_count);
    GtkWidget *label = gtk_label_new(summary);
    g_free(summary);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 78);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(review));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_pack_start(GTK_BOX(box), label, TRUE, TRUE, 0);
    gtk_widget_show_all(review);
    gboolean accepted = gtk_dialog_run(GTK_DIALOG(review)) == GTK_RESPONSE_ACCEPT;
    gtk_widget_destroy(review);
    g_object_unref(review);
    char *pass = NULL;
    if (accepted && gtk_widget_get_visible(GTK_WIDGET(parent)) &&
        gtk_widget_get_visible(GTK_WIDGET(preview_window)) && selected_wallet(parent) == session)
        pass = session->encrypted ? ask_passphrase(preview_window, "Unlock wallet for vault restore", FALSE, NULL)
                                  : g_strdup("");
    gboolean launch = pass && gtk_widget_get_visible(GTK_WIDGET(parent)) &&
        gtk_widget_get_visible(GTK_WIDGET(preview_window)) && selected_wallet(parent) == session &&
        xsl_wallet_lock_matches(&session->lock, session->path);
    if (!launch) {
        forget_passphrase(pass);
        session_unref(session);
        if (gtk_widget_get_visible(GTK_WIDGET(parent))) gtk_widget_set_sensitive(toolbar, TRUE);
        working = FALSE;
        g_object_unref(parent);
        return FALSE;
    }
    VaultRestore *op = g_new0(VaultRestore, 1);
    *op = (VaultRestore){session, revision, record, pass, XSL_VAULT_SAVE_IO};
    GTask *task = g_task_new(parent, NULL, finish_vault_restore, NULL);
    g_task_set_task_data(task, op, release_restore);
    g_task_run_in_thread(task, run_vault_restore);
    g_object_unref(task);
    g_object_unref(parent);
    return TRUE;
}

static void encrypt_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    WalletSession *session = selected_wallet(parent);
    if (working || !session || session->encrypted) return;
    session_ref(session);
    struct stat identity;
    if (g_lstat(session->path, &identity) || !S_ISREG(identity.st_mode)) {
        notice(parent, GTK_MESSAGE_ERROR, "Wallet file unavailable",
               "Reopen the private file before encrypting it.");
        session_unref(session);
        return;
    }
    GtkWidget *d = dialog(parent, "Encrypt open wallet", "_Encrypt file");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    GtkWidget *label = gtk_label_new("Set a passphrase for the selected wallet file. "
                                    "Keep it safe: Scruple cannot recover it for you.");
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 5);
    GtkWidget *password = secret_input(box, "New wallet passphrase");
    GtkWidget *again = secret_input(box, "Confirm new wallet passphrase");
    gtk_widget_set_name(password, "wallet-encrypt-passphrase");
    gtk_widget_set_name(again, "wallet-encrypt-confirm");
    g_object_ref(password);
    g_object_ref(again);
    GtkWidget *error = gtk_label_new("");
    gtk_box_pack_start(GTK_BOX(box), error, FALSE, FALSE, 4);
    gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    gtk_widget_show_all(d);
    char *pass = NULL, *confirmation = NULL;
    while (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT &&
           gtk_widget_get_visible(GTK_WIDGET(parent))) {
        const char *a = gtk_entry_get_text(GTK_ENTRY(password));
        const char *b = gtk_entry_get_text(GTK_ENTRY(again));
        if (*a && !strcmp(a, b)) { pass = g_strdup(a); confirmation = g_strdup(b); break; }
        gtk_label_set_text(GTK_LABEL(error), "Enter two matching, non-empty passphrases.");
    }
    gtk_entry_set_text(GTK_ENTRY(password), "");
    gtk_entry_set_text(GTK_ENTRY(again), "");
    g_object_unref(password);
    g_object_unref(again);
    gtk_widget_destroy(d);
    g_object_unref(d);
    if (pass && !working && session == selected_wallet(parent)) {
        WalletScan *op = g_new0(WalletScan, 1);
        *op = (WalletScan){.action = ENCRYPT, .path = g_strdup(session->path),
            .session = session, .password = pass, .confirmation = confirmation,
            .encryption_identity = identity};
        queue_wallet_action(parent, op);
    } else {
        forget_passphrase(pass);
        forget_passphrase(confirmation);
        session_unref(session);
    }
}

static void start_scan(GtkWindow *parent, WalletAction action)
{
    const gboolean recovery = action == RECOVER;
    if (working) return;
    char *path = recovery ? choose(parent, TRUE) :
        g_strdup(selected_path(parent));
    if (!path) {
        if (!recovery) notice(parent, GTK_MESSAGE_INFO, "Open a wallet first",
                              "Choose Create wallet, Recover wallet or Open wallet.");
        return;
    }
    if (action == BACKUP) {
        GtkWidget *d = dialog(parent, "Reveal recovery words?", "_Continue privately");
        g_object_ref_sink(d);
        GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
        gtk_container_set_border_width(GTK_CONTAINER(box), 16);
        GtkWidget *warning = gtk_label_new("Make sure nobody can see your screen. These words give full access to your wallet.");
        gtk_label_set_line_wrap(GTK_LABEL(warning), TRUE);
        gtk_box_pack_start(GTK_BOX(box), warning, FALSE, FALSE, 8);
        gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
        gtk_widget_show_all(d);
        gboolean confirmed = gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT;
        gtk_widget_destroy(d);
        g_object_unref(d);
        if (!confirmed || !gtk_widget_get_visible(GTK_WIDGET(parent))) { g_free(path); return; }
    }
    char *words = NULL;
    char *pass = ask_passphrase(parent, recovery ? "Recover and rescan wallet" :
                                action == BALANCE ? "Read wallet balance" :
                                action == COINS ? "Read wallet coins" :
                                action == NEXT_RECEIVE ? "Find next unused receive address" :
                                action == HISTORY ? "Read recent wallet history" :
                                action == BACKUP ? "Unlock recovery words" :
                                action == RESERVATIONS ? "Read local input reservations" : "Rescan wallet",
                                recovery, recovery ? &words : NULL);
    if (!pass) { g_free(path); return; }
    WalletSession *session = NULL;
    if (recovery) session = lock_wallet(parent, path);
    else if ((action == RESCAN || action == COINS || action == BACKUP) && !g_strcmp0(path, selected_path(parent)))
        session = session_ref(selected_wallet(parent));
    if ((recovery || action == RESCAN || action == COINS || action == BACKUP) && !session) {
        forget_passphrase(pass);
        forget_passphrase(words);
        g_free(path);
        return;
    }
    WalletScan *op = g_new0(WalletScan, 1);
    *op = (WalletScan){.path = path, .password = pass, .phrase = words,
                       .action = action, .session = session};
    queue_wallet_action(parent, op);
}

static void recover_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, RECOVER);
}

static void rescan_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, RESCAN);
}

static void next_receive_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, NEXT_RECEIVE);
}

static void reservations_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, RESERVATIONS);
}

static void history_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, HISTORY);
}

static void backup_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, BACKUP);
}

static void coins_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, COINS);
}

static void balance_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    start_scan(parent, BALANCE);
}

static GtkWidget *preview_entry(GtkWidget *box, const char *label, int max)
{
    GtkWidget *caption = gtk_label_new(label);
    gtk_widget_set_halign(caption, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), caption, FALSE, FALSE, 2);
    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(entry), max);
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), label);
    gtk_box_pack_start(GTK_BOX(box), entry, FALSE, FALSE, 2);
    return entry;
}

typedef struct {
    XslRpcClient rpc;
    char *loopback, *cookie;
} FeeRequest;

static void fee_request_free(gpointer data)
{
    FeeRequest *request = data;
    g_free(request->loopback);
    g_free(request->cookie);
    g_free(request);
}

static void fetch_fee_presets(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    const FeeRequest *request = data;
    XslRpcAnswer answer = {0};
    ScrupleFeePresets *presets = g_new(ScrupleFeePresets, 1);
    gboolean valid = xsl_rpc_client_read(&request->rpc, XSL_RPC_READ_MEMPOOL, 0, NULL, 0, &answer)
        == XSL_RPC_CALL_OK && scruple_fee_presets(answer.result, presets);
    xsl_rpc_answer_free(&answer);
    if (!valid) g_clear_pointer(&presets, g_free);
    g_task_return_pointer(task, presets, g_free);
}

typedef struct {
    GtkWidget *caption, *buttons[3];
} FeeControls;

static void choose_fee_preset(GtkButton *button, GtkEntry *entry)
{
    unsigned rate = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "fee-rate"));
    if (!rate) return;
    char text[12];
    g_snprintf(text, sizeof text, "%u", rate);
    gtk_entry_set_text(entry, text);
}

static void fee_presets_ready(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    FeeControls *ui = data;
    ScrupleFeePresets *presets = g_task_propagate_pointer(G_TASK(result), NULL);
    if (presets) {
        static const char *const names[] = {"Economy", "Normal", "Priority"};
        unsigned rates[] = {presets->economy, presets->normal, presets->priority};
        char note[112];
        g_snprintf(note, sizeof note, "Fee presets: %" PRIu64 " local mempool transactions", presets->count);
        gtk_label_set_text(GTK_LABEL(ui->caption), note);
        for (size_t n = 0; n < G_N_ELEMENTS(rates); ++n) {
            char label[48];
            g_snprintf(label, sizeof label, "%s %u gr/B", names[n], rates[n]);
            g_object_set_data(G_OBJECT(ui->buttons[n]), "fee-rate", GUINT_TO_POINTER(rates[n]));
            gtk_button_set_label(GTK_BUTTON(ui->buttons[n]), label);
            gtk_widget_set_sensitive(ui->buttons[n], TRUE);
        }
    } else if (!g_cancellable_is_cancelled(g_task_get_cancellable(G_TASK(result)))) {
        gtk_label_set_text(GTK_LABEL(ui->caption), "Live fee presets unavailable. You can still set an exact rate.");
    }
    g_free(presets);
    for (size_t n = 0; n < G_N_ELEMENTS(ui->buttons); ++n) g_object_unref(ui->buttons[n]);
    g_object_unref(ui->caption);
    g_free(ui);
}

static GCancellable *start_fee_presets(GtkWidget *box, GtkWidget *entry)
{
    FeeControls *ui = g_new0(FeeControls, 1);
    ui->caption = gtk_label_new("Reading local fee presets…");
    gtk_box_pack_start(GTK_BOX(box), ui->caption, FALSE, FALSE, 4);
    g_object_ref(ui->caption);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 2);
    static const char *const labels[] = {"Economy", "Normal", "Priority"};
    for (size_t n = 0; n < G_N_ELEMENTS(labels); ++n) {
        ui->buttons[n] = gtk_button_new_with_label(labels[n]);
        gtk_widget_set_sensitive(ui->buttons[n], FALSE);
        gtk_box_pack_start(GTK_BOX(row), ui->buttons[n], TRUE, TRUE, 0);
        g_object_ref(ui->buttons[n]);
        g_signal_connect_object(ui->buttons[n], "clicked", G_CALLBACK(choose_fee_preset), entry, 0);
    }
    GCancellable *cancel = g_cancellable_new();
    GTask *task = g_task_new(NULL, cancel, fee_presets_ready, ui);
    FeeRequest *request = g_new(FeeRequest, 1);
    request->loopback = g_strdup(wallet_rpc.loopback);
    request->cookie = g_strdup(wallet_rpc.cookie_path);
    request->rpc = (XslRpcClient){request->loopback, request->cookie, wallet_rpc.timeout_ms};
    g_task_set_task_data(task, request, fee_request_free);
    g_task_run_in_thread(task, fetch_fee_presets);
    g_object_unref(task);
    return cancel;
}

/* Rust v0.0.7 accepts a trimmed, optionally plus-prefixed u64 and
 * clamps zero to the one-grain relay floor. Invalid text is not a quote:
 * require a correction so the estimate cannot silently use a different rate. */
static gboolean fee_whitespace(gunichar cp)
{
    return (cp >= 9 && cp <= 13) || cp == 32 || cp == 0x85 || cp == 0xa0 ||
        cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) || cp == 0x2028 ||
        cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000;
}

static gboolean parse_fee_rate(const char *s, uint64_t *rate)
{
    while (*s && fee_whitespace(g_utf8_get_char(s))) s = g_utf8_next_char(s);
    if (*s == '+') ++s;
    if (*s < '0' || *s > '9') return FALSE;
    uint64_t v = 0;
    do {
        unsigned digit = (unsigned)(*s++ - '0');
        if (v > (UINT64_MAX - digit) / 10) return FALSE;
        v = v * 10 + digit;
    } while (*s >= '0' && *s <= '9');
    while (*s && fee_whitespace(g_utf8_get_char(s))) s = g_utf8_next_char(s);
    if (*s) return FALSE;
    *rate = v ? v : 1;
    return TRUE;
}

static void sweep_toggled(GtkToggleButton *toggle, GtkWidget *amount)
{
    gtk_widget_set_sensitive(amount, !gtk_toggle_button_get_active(toggle));
}

static void payment_form(GtkWindow *parent, gboolean review, const WalletScan *snapshot,
                         const XslUtxo *coins, size_t count)
{
    if (working || (snapshot && (!count || count > XSL_REVIEWED_COIN_MAX ||
        snapshot->session != selected_wallet(parent) || !gtk_widget_get_visible(GTK_WIDGET(parent))))) return;
    char *path = g_strdup(selected_path(parent));
    if (!path) {
        notice(parent, GTK_MESSAGE_INFO, "Open a wallet first", "Choose Create wallet or Open wallet.");
        return;
    }
    if (review && (!devnet_wallet || strcmp(path, devnet_wallet))) {
        notice(parent, GTK_MESSAGE_INFO, "Open this session's devnet wallet",
            "For this test, create wallet.json in the default private devnet directory. Other wallets can only preview payments.");
        g_free(path);
        return;
    }
    GtkWidget *d = dialog(parent, review ?
                          (snapshot ? "Review with selected devnet coins" : "Review private devnet payment") :
                          snapshot ? "Preview with selected coins" : "Preview wallet payment",
                          review ? "_Prepare review only" : "_Preview only");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    if (snapshot) {
        char info[120];
        g_snprintf(info, sizeof info, "%zu selected inputs at local height %" PRIu64 ". %s",
                   count, snapshot->coins.height, review ? "Prepare review only. Private devnet." : "Preview only.");
        gtk_box_pack_start(GTK_BOX(box), gtk_label_new(info), FALSE, FALSE, 4);
        gtk_dialog_set_default_response(GTK_DIALOG(d), GTK_RESPONSE_CANCEL);
    }
    GtkWidget *recipient = preview_entry(box, "Recipient (network-specific address)", XSL_ADDRESS_TEXT_MAX - 1);
    GtkWidget *amount = preview_entry(box, "Amount (XSL)", 32);
    GtkWidget *fee = preview_entry(box, "Fee rate (grains per byte)", 0);
    gtk_entry_set_text(GTK_ENTRY(fee), "1");
    GCancellable *fee_request = start_fee_presets(box, fee);
    GtkWidget *fee_error = gtk_label_new("");
    gtk_box_pack_start(GTK_BOX(box), fee_error, FALSE, FALSE, 4);
    GtkWidget *max = gtk_check_button_new_with_label(review ?
        "Review Send Max on private devnet" : "Estimate Send Max instead of the entered amount");
    gtk_box_pack_start(GTK_BOX(box), max, FALSE, FALSE, 4);
    g_signal_connect(max, "toggled", G_CALLBACK(sweep_toggled), amount);
    GtkWidget *password = secret_input(box, "Wallet passphrase (blank if unencrypted)");
    g_object_ref(password);
    gtk_widget_show_all(d);
    WalletScan *op = NULL;
    uint64_t fee_rate = 0;
    int response;
    while ((response = gtk_dialog_run(GTK_DIALOG(d))) == GTK_RESPONSE_ACCEPT &&
           !parse_fee_rate(gtk_entry_get_text(GTK_ENTRY(fee)), &fee_rate)) {
        gtk_label_set_text(GTK_LABEL(fee_error), "Enter a whole-number fee rate between 0 and 18446744073709551615.");
        gtk_widget_grab_focus(fee);
    }
    g_cancellable_cancel(fee_request);
    g_object_unref(fee_request);
    if (response == GTK_RESPONSE_ACCEPT &&
        gtk_widget_get_visible(GTK_WIDGET(parent)) && !g_strcmp0(path, selected_path(parent)) &&
        (!snapshot || snapshot->session == selected_wallet(parent))) {
        op = g_new0(WalletScan, 1);
        *op = (WalletScan){.path = path, .password = g_strdup(gtk_entry_get_text(GTK_ENTRY(password))),
            .session = (review || snapshot) ? session_ref(selected_wallet(parent)) : NULL,
            .action = review ? PAYMENT_REVIEW : PAYMENT_PREVIEW, .recipient = g_strdup(gtk_entry_get_text(GTK_ENTRY(recipient))),
            .amount = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(max)) ? NULL :
                       g_strdup(gtk_entry_get_text(GTK_ENTRY(amount))), .fee_rate = fee_rate};
        if (snapshot) {
            op->preview_count = count;
            op->preview_coins = g_new(XslUtxo, count);
            memcpy(op->preview_coins, coins, count * sizeof *coins);
            op->coin_height = snapshot->coins.height;
            memcpy(op->coin_tip, snapshot->coins.tip, sizeof op->coin_tip);
        }
    }
    gtk_entry_set_text(GTK_ENTRY(password), "");
    g_object_unref(password);
    gtk_widget_destroy(d);
    g_object_unref(d);
    if (op) queue_wallet_action(parent, op);
    else g_free(path);
}

static void preview_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    payment_form(parent, FALSE, NULL, NULL, 0);
}

static void review_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    payment_form(parent, TRUE, NULL, NULL, 0);
}

static void observe_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    if (working) return;
    char *path = g_strdup(selected_path(parent));
    if (!path || !devnet_wallet || strcmp(path, devnet_wallet)) {
        notice(parent, GTK_MESSAGE_INFO, "Open this session's devnet wallet",
               "This check is for payments saved in the session's default private wallet.");
        g_free(path);
        return;
    }
    GtkWidget *d = dialog(parent, "Check private devnet payment", "_Check read-only");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    GtkWidget *txid = preview_entry(box, "Saved transaction ID", 64);
    const char *last = g_object_get_data(G_OBJECT(parent), last_txid_key);
    if (last) gtk_entry_set_text(GTK_ENTRY(txid), last);
    GtkWidget *password = secret_input(box, "Wallet passphrase (blank if unencrypted)");
    g_object_ref(password);
    gtk_widget_show_all(d);
    WalletScan *op = NULL;
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        op = g_new0(WalletScan, 1);
        *op = (WalletScan){.path = path, .password = g_strdup(gtk_entry_get_text(GTK_ENTRY(password))),
                           .action = PAYMENT_STATUS};
        g_strlcpy(op->txid, gtk_entry_get_text(GTK_ENTRY(txid)), sizeof op->txid);
    }
    gtk_entry_set_text(GTK_ENTRY(password), "");
    g_object_unref(password);
    gtk_widget_destroy(d);
    g_object_unref(d);
    if (op) queue_wallet_action(parent, op);
    else g_free(path);
}

enum { VAULT_PAGE_PREVIOUS = 1, VAULT_PAGE_NEXT = 2 };

typedef struct {
    GtkWidget *dialog, *rows, *status;
    WalletSession *session;
    char *passphrase;
    XslWalletVaultPage page;
    gboolean loaded, destroyed, busy, stale;
    GCancellable *operation_cancel;
} SavedVaultList;

typedef struct {
    SavedVaultList *ui;
    size_t from;
    XslWalletVaultPage page;
    struct stat expected;
    gboolean has_expected;
    XslWalletVaultPageStatus result;
} SavedVaultRead;

enum VaultAction { VAULT_COPY, VAULT_SAVE, VAULT_CHECK };

typedef struct {
    SavedVaultList *ui;
    enum VaultAction action;
    struct stat revision;
    XslHash id;
    char *destination, *endpoint, *cookie;
    int timeout_ms;
    XslWalletVaultReceive receive;
    unsigned char *json;
    size_t length;
    XslWalletVaultPageStatus result;
    XslWalletFileStatus file;
} SavedVaultOperation;

static void free_vault_operation(gpointer data)
{
    SavedVaultOperation *op = data;
    g_free(op->destination);
    g_free(op->endpoint);
    g_free(op->cookie);
    free(op->json);
    g_free(op);
}

static const char *operation_passphrase(void *data)
{
    return ((SavedVaultOperation *)data)->ui->passphrase;
}

static int operation_cancelled(void *data)
{
    return g_cancellable_is_cancelled(G_CANCELLABLE(data));
}

static void run_vault_operation(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    SavedVaultOperation *op = data;
    if (op->action == VAULT_CHECK) {
        XslRpcClient rpc = {op->endpoint, op->cookie, op->timeout_ms};
        op->result = xsl_wallet_vault_receive_leased(op->ui->session->path,
            operation_passphrase, op, &op->ui->session->lock, &rpc, XSL_DEVNET, op->id,
            &op->revision, operation_cancelled, cancel, &op->receive);
        g_task_return_boolean(task, TRUE);
        return;
    }
    op->result = xsl_wallet_vault_export_leased(op->ui->session->path,
        operation_passphrase, op, &op->ui->session->lock, XSL_DEVNET, op->id,
        &op->revision, operation_cancelled, cancel, &op->json, &op->length);
    if (op->result == XSL_VAULT_PAGE_OK && op->destination) {
        if (g_cancellable_is_cancelled(cancel)) op->result = XSL_VAULT_PAGE_CANCELLED;
        else op->file = xsl_wallet_file_create_atomic_0600(op->destination, op->json, op->length);
    }
    g_task_return_boolean(task, TRUE);
}

static void show_vault_page(SavedVaultList *ui);

static void vault_operation_complete(GObject *object, GAsyncResult *result, gpointer unused)
{
    (void)object;
    (void)unused;
    SavedVaultOperation *op = g_task_get_task_data(G_TASK(result));
    SavedVaultList *ui = op->ui;
    (void)g_task_propagate_boolean(G_TASK(result), NULL);
    g_clear_object(&ui->operation_cancel);
    ui->busy = working = FALSE;
    if (ui->destroyed) return;
    const char *message;
    gchar *checked = NULL;
    if (op->action == VAULT_CHECK && op->result == XSL_VAULT_PAGE_OK) {
        if (op->receive.legacy) message = "Legacy single-address vault; no rotating receive address.";
        else if (op->receive.address.exhausted) message = "No unseen receive address remains after the saved cursor.";
        else {
            checked = g_strdup_printf("Not seen by this node at height %" PRIu64
                " · Receive address #%u\n%s\nNo wallet index changed.",
                op->receive.height, (unsigned)op->receive.address.index,
                op->receive.address.identity.address);
            message = checked;
        }
    } else if (op->result == XSL_VAULT_PAGE_OK && !op->destination) {
        gtk_clipboard_set_text(gtk_widget_get_clipboard(ui->dialog, GDK_SELECTION_CLIPBOARD),
            (const gchar *)op->json, (gint)op->length);
        message = "Copied public vault backup JSON to clipboard. No keys or seed words copied.";
    } else if (op->result == XSL_VAULT_PAGE_OK && op->file == XSL_WALLET_FILE_OK) {
        message = "Saved new public vault backup file. No keys or seed words exported.";
    } else if (op->result == XSL_VAULT_PAGE_OK) {
        message = "Could not create that backup file. Choose an unused name in a private folder.";
    } else if (op->result == XSL_VAULT_PAGE_STALE || op->result == XSL_VAULT_PAGE_LOST_LEASE) {
        ui->stale = TRUE;
        message = "Wallet changed. Reopen the list before using this vault.";
    } else if (op->action == VAULT_CHECK) {
        message = op->result == XSL_VAULT_PAGE_TIP_CHANGED ?
            "The chain tip or pending activity changed. Check again." :
            "Could not verify this receive address against the node. No index changed.";
    } else {
        message = "Could not export the verified public vault. No wallet data changed.";
    }
    show_vault_page(ui);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), VAULT_PAGE_PREVIOUS,
        !ui->stale && ui->page.from > 0);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), VAULT_PAGE_NEXT,
        !ui->stale && ui->page.from + ui->page.count < ui->page.total);
    gtk_label_set_text(GTK_LABEL(ui->status), message);
    g_free(checked);
}

static void begin_vault_operation(GtkButton *button, gpointer data)
{
    SavedVaultList *ui = data;
    if (working || ui->busy || ui->stale || !ui->loaded) return;
    guint slot = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "scruple-vault-slot"));
    if (slot >= ui->page.count) return;
    const gchar *name = gtk_widget_get_name(GTK_WIDGET(button));
    enum VaultAction action = !strcmp(name, "saved-vault-save") ? VAULT_SAVE :
        !strcmp(name, "saved-vault-check") ? VAULT_CHECK : VAULT_COPY;
    if (action == VAULT_CHECK && (!wallet_rpc.loopback || !wallet_rpc.cookie_path)) return;
    SavedVaultOperation *op = g_new0(SavedVaultOperation, 1);
    op->ui = ui;
    op->action = action;
    if (action == VAULT_CHECK) {
        op->endpoint = g_strdup(wallet_rpc.loopback);
        op->cookie = g_strdup(wallet_rpc.cookie_path);
        op->timeout_ms = wallet_rpc.timeout_ms;
    }
    op->revision = ui->page.revision;
    memcpy(op->id, ui->page.rows[slot].policy.identity.hash, sizeof op->id);
    g_object_ref(ui->dialog);
    GtkWidget *dialog = ui->dialog;
    if (action == VAULT_SAVE) {
        GtkWidget *chooser = gtk_file_chooser_dialog_new("Save public vault backup",
            GTK_WINDOW(dialog), GTK_FILE_CHOOSER_ACTION_SAVE, "_Cancel", GTK_RESPONSE_CANCEL,
            "_Create backup", GTK_RESPONSE_ACCEPT, NULL);
        g_object_ref(chooser);
        gtk_window_set_destroy_with_parent(GTK_WINDOW(chooser), TRUE);
        gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(chooser), FALSE);
        gtk_file_chooser_set_local_only(GTK_FILE_CHOOSER(chooser), TRUE);
        gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(chooser), "vault-backup.scruple-vault.json");
        if (gtk_dialog_run(GTK_DIALOG(chooser)) == GTK_RESPONSE_ACCEPT)
            op->destination = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(chooser));
        gtk_widget_destroy(chooser);
        g_object_unref(chooser);
    }
    if (ui->destroyed || working || ui->busy || (action == VAULT_SAVE && !op->destination)) {
        free_vault_operation(op);
        g_object_unref(dialog);
        return;
    }
    working = ui->busy = TRUE;
    gtk_widget_set_sensitive(ui->rows, FALSE);
    gtk_label_set_text(GTK_LABEL(ui->status), action == VAULT_CHECK ?
        "Checking the node’s receive-address history…" : "Checking public vault backup…");
    gtk_dialog_set_response_sensitive(GTK_DIALOG(dialog), VAULT_PAGE_PREVIOUS, FALSE);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(dialog), VAULT_PAGE_NEXT, FALSE);
    ui->operation_cancel = g_cancellable_new();
    GTask *task = g_task_new(dialog, ui->operation_cancel, vault_operation_complete, NULL);
    g_task_set_task_data(task, op, free_vault_operation);
    g_task_run_in_thread(task, run_vault_operation);
    g_object_unref(task);
    g_object_unref(dialog);
}

static void release_vault_list(gpointer data)
{
    SavedVaultList *ui = data;
    g_clear_object(&ui->operation_cancel);
    forget_passphrase(ui->passphrase);
    session_unref(ui->session);
    g_free(ui);
}

static const char *list_passphrase(void *opaque)
{
    const SavedVaultRead *op = opaque;
    return op->ui->passphrase;
}

static void read_saved_vaults(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    SavedVaultRead *op = data;
    op->result = xsl_wallet_saved_vaults_leased(op->ui->session->path, list_passphrase, op,
        &op->ui->session->lock, XSL_DEVNET, op->from, op->has_expected ? &op->expected : NULL,
        &op->page);
    g_task_return_boolean(task, TRUE);
}

static GtkWidget *vault_label(const char *text, gboolean copyable)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 75);
    gtk_label_set_selectable(GTK_LABEL(label), copyable);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    return label;
}

typedef struct {
    const SavedVaultList *list;
    struct stat revision;
    XslHash id;
} SelectedCosignVault;

static const char *selected_cosign_passphrase(void *context)
{
    return ((const SelectedCosignVault *)context)->list->passphrase;
}

static XslWalletVaultPageStatus match_selected_vault(void *context,
    const XslCosignInspection *review, GCancellable *cancel, XslWalletSavedVaultReview *result)
{
    const SelectedCosignVault *selected = context;
    const WalletSession *session = selected->list->session;
    return xsl_wallet_cosign_vault_review_leased(session->path, selected_cosign_passphrase,
        context, &session->lock, selected->id, &selected->revision, review,
        operation_cancelled, cancel, result);
}

static const char *approval_passphrase(void *opaque) { return opaque; }

static XslWalletVaultPageStatus sign_selected_vault(void *context, const char *password,
    const XslRpcPin *pin, const XslCosignRequest *request, const XslCosignInspection *review,
    size_t index, const uint8_t *stored_public_key, GCancellable *cancel,
    char **code, size_t *length, size_t *added)
{
    const SelectedCosignVault *selected = context;
    const WalletSession *session = selected->list->session;
    if (stored_public_key)
        return xsl_wallet_cosign_sign_stored_leased(session->path,approval_passphrase,(void *)password,
            &session->lock,&selected->revision,selected->id,pin,request,review,index,stored_public_key,
            operation_cancelled,cancel,code,length,added);
    return xsl_wallet_cosign_sign_hd_leased(session->path,approval_passphrase,(void *)password,
        &session->lock,&selected->revision,selected->id,pin,request,review,index,
        operation_cancelled,cancel,code,length,added);
}

static void release_selected_cosign_vault(gpointer context)
{
    g_free(context);
    working = FALSE;
}

static void review_selected_vault(GtkButton *button, SavedVaultList *ui)
{
    if (working || ui->busy || ui->destroyed || ui->stale || !ui->loaded ||
        !wallet_rpc.loopback || !wallet_rpc.cookie_path) return;
    guint slot = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "scruple-vault-slot"));
    if (slot >= ui->page.count) return;
    const XslSavedVault *row = &ui->page.rows[slot];
    SelectedCosignVault *selected = g_new0(SelectedCosignVault, 1);
    selected->list = ui;
    selected->revision = ui->page.revision;
    memcpy(selected->id, row->policy.identity.hash, sizeof selected->id);
    working = TRUE;
    scruple_gui_vault_cosign_open_selected(GTK_WINDOW(ui->dialog), &wallet_rpc,
        row->policy.identity.security_code, match_selected_vault, sign_selected_vault, selected,
        release_selected_cosign_vault, devnet_wallet != NULL);
}

static void show_vault_page(SavedVaultList *ui)
{
    GList *children = gtk_container_get_children(GTK_CONTAINER(ui->rows));
    for (GList *node = children; node; node = node->next) gtk_widget_destroy(node->data);
    g_list_free(children);
    gtk_widget_set_sensitive(ui->rows, !ui->busy && !ui->stale);
    if (ui->stale) return;
    if (!ui->page.total) {
        gtk_label_set_text(GTK_LABEL(ui->status), "This wallet has no saved multisig vaults.");
        return;
    }
    gchar *range = g_strdup_printf("Saved vaults %zu–%zu of %zu · Stored addresses only; not checked for use.",
        ui->page.from + 1, ui->page.from + ui->page.count, ui->page.total);
    gtk_label_set_text(GTK_LABEL(ui->status), range);
    g_free(range);
    for (size_t i = 0; i < ui->page.count; ++i) {
        const XslSavedVault *row = &ui->page.rows[i];
        GtkWidget *frame = gtk_frame_new(NULL);
        GtkWidget *content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
        gtk_container_set_border_width(GTK_CONTAINER(content), 8);
        gtk_container_add(GTK_CONTAINER(frame), content);
        gtk_box_pack_start(GTK_BOX(content), vault_label(*row->name ? row->name : "Unnamed vault", TRUE), FALSE, FALSE, 0);
        gchar *policy = g_strdup_printf("%u of %u cosigners · account %u · %u active addresses · code %s",
            (unsigned)row->policy.threshold, (unsigned)row->policy.cosigner_count, (unsigned)row->policy.account,
            (unsigned)row->policy.active_count, row->policy.identity.security_code);
        gtk_box_pack_start(GTK_BOX(content), vault_label(policy, FALSE), FALSE, FALSE, 0);
        g_free(policy);
        gchar *address = g_strdup_printf("Stored receive address #%u\n%s",
            (unsigned)row->receive.index, row->receive.identity.address);
        gtk_box_pack_start(GTK_BOX(content), vault_label(address, TRUE), FALSE, FALSE, 0);
        g_free(address);
        GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        GtkWidget *copy = gtk_button_new_with_label("Copy public backup JSON");
        GtkWidget *save = gtk_button_new_with_label("Save public backup…");
        GtkWidget *check = gtk_button_new_with_label("Check receive address");
        GtkWidget *review = gtk_button_new_with_label("Review spend");
        gtk_widget_set_name(review, "saved-vault-review");
        gtk_widget_set_sensitive(review, wallet_rpc.loopback && wallet_rpc.cookie_path);
        g_object_set_data(G_OBJECT(review), "scruple-vault-slot", GUINT_TO_POINTER((guint)i));
        g_signal_connect(review, "clicked", G_CALLBACK(review_selected_vault), ui);
        gtk_widget_set_name(copy, "saved-vault-copy");
        gtk_widget_set_name(save, "saved-vault-save");
        gtk_widget_set_name(check, "saved-vault-check");
        gtk_widget_set_sensitive(check, wallet_rpc.loopback && wallet_rpc.cookie_path);
        g_object_set_data(G_OBJECT(copy), "scruple-vault-slot", GUINT_TO_POINTER((guint)i));
        g_object_set_data(G_OBJECT(save), "scruple-vault-slot", GUINT_TO_POINTER((guint)i));
        g_object_set_data(G_OBJECT(check), "scruple-vault-slot", GUINT_TO_POINTER((guint)i));
        g_signal_connect(copy, "clicked", G_CALLBACK(begin_vault_operation), ui);
        g_signal_connect(save, "clicked", G_CALLBACK(begin_vault_operation), ui);
        g_signal_connect(check, "clicked", G_CALLBACK(begin_vault_operation), ui);
        gtk_box_pack_start(GTK_BOX(actions), copy, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(actions), save, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(actions), check, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(actions), review, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(content), actions, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(ui->rows), frame, FALSE, FALSE, 5);
    }
    gtk_widget_show_all(ui->rows);
}

static void vault_list_complete(GObject *object, GAsyncResult *result, gpointer unused)
{
    (void)object;
    (void)unused;
    SavedVaultRead *op = g_task_get_task_data(G_TASK(result));
    SavedVaultList *ui = op->ui;
    (void)g_task_propagate_boolean(G_TASK(result), NULL);
    ui->busy = FALSE;
    working = FALSE;
    if (ui->destroyed) return;
    if (op->result == XSL_VAULT_PAGE_OK) {
        ui->page = op->page;
        ui->loaded = TRUE;
        show_vault_page(ui);
    } else {
        ui->stale = TRUE;
        const char *message = op->result == XSL_VAULT_PAGE_AUTH ?
            "Could not unlock the selected wallet. Close this list and try again." :
            op->result == XSL_VAULT_PAGE_STALE || op->result == XSL_VAULT_PAGE_LOST_LEASE ?
            "The wallet changed. Close this list and reopen it before using an address." :
            "Could not read the saved vaults. No wallet data was changed.";
        /* Do not leave the old address selectable after a rejected refresh. */
        GList *children = gtk_container_get_children(GTK_CONTAINER(ui->rows));
        for (GList *node = children; node; node = node->next) gtk_widget_destroy(node->data);
        g_list_free(children);
        gtk_label_set_text(GTK_LABEL(ui->status), message);
    }
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), VAULT_PAGE_PREVIOUS,
        ui->loaded && !ui->stale && ui->page.from > 0);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), VAULT_PAGE_NEXT,
        ui->loaded && !ui->stale && ui->page.from + ui->page.count < ui->page.total);
}

static void queue_saved_vaults(SavedVaultList *ui, size_t from)
{
    if (working || ui->busy || ui->stale) return;
    SavedVaultRead *op = g_new0(SavedVaultRead, 1);
    op->ui = ui;
    op->from = from;
    op->has_expected = ui->loaded;
    op->expected = ui->page.revision;
    working = ui->busy = TRUE;
    gtk_label_set_text(GTK_LABEL(ui->status), "Reading saved public vaults…");
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), VAULT_PAGE_PREVIOUS, FALSE);
    gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), VAULT_PAGE_NEXT, FALSE);
    GTask *task = g_task_new(ui->dialog, NULL, vault_list_complete, NULL);
    g_task_set_task_data(task, op, g_free);
    g_task_run_in_thread(task, read_saved_vaults);
    g_object_unref(task);
}

static void saved_vault_response(GtkDialog *dialog, gint response, gpointer data)
{
    SavedVaultList *ui = data;
    if (response == VAULT_PAGE_NEXT && ui->loaded && !ui->busy &&
        ui->page.from + ui->page.count < ui->page.total)
        queue_saved_vaults(ui, ui->page.from + ui->page.count);
    else if (response == VAULT_PAGE_PREVIOUS && ui->loaded && !ui->busy && ui->page.from)
        queue_saved_vaults(ui, ui->page.from >= XSL_WALLET_VAULT_PAGE_MAX ?
                               ui->page.from - XSL_WALLET_VAULT_PAGE_MAX : 0);
    else if (response != VAULT_PAGE_PREVIOUS && response != VAULT_PAGE_NEXT)
        gtk_widget_destroy(GTK_WIDGET(dialog));
}

static void saved_vault_destroyed(GtkWidget *dialog, gpointer data)
{
    (void)dialog;
    SavedVaultList *ui = data;
    ui->destroyed = TRUE;
    if (ui->operation_cancel) g_cancellable_cancel(ui->operation_cancel);
}

static void pair_vault(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    WalletSession *session = selected_wallet(parent);
    if (working || !devnet_wallet || !session) return;
    if (!session->encrypted) {
        notice(parent, GTK_MESSAGE_WARNING, "Open an encrypted wallet first",
               "Offline vault setup derives public keys from the selected encrypted private-devnet wallet.");
        return;
    }
    GtkWidget *toolbar = g_object_get_data(G_OBJECT(parent), wallet_bar_key);
    struct stat revision;
    if (!toolbar || g_lstat(session->path, &revision) || !S_ISREG(revision.st_mode)) return;
    g_object_ref(parent);
    session_ref(session);
    working = TRUE;
    gtk_widget_set_sensitive(toolbar, FALSE);
    scruple_gui_vault_pair_run(parent, session->path, &session->lock, &revision);
    session_unref(session);
    working = FALSE;
    if (gtk_widget_get_visible(GTK_WIDGET(parent))) gtk_widget_set_sensitive(toolbar, TRUE);
    g_object_unref(parent);
}

static void saved_vaults(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    WalletSession *session = selected_wallet(parent);
    if (working || !devnet_wallet || !session || !xsl_wallet_lock_matches(&session->lock, session->path)) return;
    session_ref(session);
    g_object_ref(parent);
    char *pass = session->encrypted ? ask_passphrase(parent, "Read saved vaults", FALSE, NULL) : g_strdup("");
    if (!pass || !gtk_widget_get_visible(GTK_WIDGET(parent)) || selected_wallet(parent) != session) {
        forget_passphrase(pass);
        session_unref(session);
        g_object_unref(parent);
        return;
    }
    SavedVaultList *ui = g_new0(SavedVaultList, 1);
    ui->session = session;
    ui->passphrase = pass;
    ui->dialog = gtk_dialog_new_with_buttons("Saved multisig vaults", parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "_Close", GTK_RESPONSE_CLOSE,
        "_Previous", VAULT_PAGE_PREVIOUS, "_Next", VAULT_PAGE_NEXT, NULL);
    gtk_window_set_default_size(GTK_WINDOW(ui->dialog), 720, 490);
    g_object_set_data_full(G_OBJECT(ui->dialog), "scruple-saved-vault-list", ui, release_vault_list);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(ui->dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    ui->status = vault_label("Reading saved public vaults…", TRUE);
    gtk_widget_set_name(ui->status, "saved-vault-status");
    gtk_box_pack_start(GTK_BOX(box), ui->status, FALSE, FALSE, 6);
    GtkWidget *scroller = gtk_scrolled_window_new(NULL, NULL);
    ui->rows = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_name(ui->rows, "saved-vault-rows");
    gtk_container_add(GTK_CONTAINER(scroller), ui->rows);
    gtk_box_pack_start(GTK_BOX(box), scroller, TRUE, TRUE, 4);
    gtk_dialog_set_default_response(GTK_DIALOG(ui->dialog), GTK_RESPONSE_CLOSE);
    g_signal_connect(ui->dialog, "response", G_CALLBACK(saved_vault_response), ui);
    g_signal_connect(ui->dialog, "destroy", G_CALLBACK(saved_vault_destroyed), ui);
    queue_saved_vaults(ui, 0);
    gtk_widget_show_all(ui->dialog);
    g_object_unref(parent);
}

GtkWidget *scruple_gui_wallet_toolbar(GtkWindow *window, gboolean owns_devnet)
{
    g_signal_connect(window, "destroy", G_CALLBACK(release_selection), NULL);
    GtkWidget *toolbar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *payments = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *selection = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *label = gtk_label_new("No wallet selected");
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_xalign(GTK_LABEL(label), 0.0f);
    GtkWidget *close = gtk_button_new_with_mnemonic("C_lose wallet");
    GtkWidget *browse = gtk_button_new_with_mnemonic("_Browse wallets");
    GtkWidget *custom = gtk_button_new_with_mnemonic("Create with custom _entropy");
    gtk_box_pack_start(GTK_BOX(selection), label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(selection), browse, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(selection), custom, FALSE, FALSE, 0);
    g_signal_connect(custom, "clicked", G_CALLBACK(create_custom_wallet), window);
    gtk_box_pack_start(GTK_BOX(selection), close, FALSE, FALSE, 0);
    g_signal_connect(browse, "clicked", G_CALLBACK(browse_wallets), window);
    gtk_box_pack_start(GTK_BOX(toolbar), selection, FALSE, FALSE, 0);
    g_signal_connect(close, "clicked", G_CALLBACK(close_wallet), window);
    gtk_box_pack_start(GTK_BOX(toolbar), bar, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(toolbar), payments, FALSE, FALSE, 0);
    gtk_container_set_border_width(GTK_CONTAINER(toolbar), 6);
    GtkWidget *create = gtk_button_new_with_mnemonic("_Create wallet");
    GtkWidget *open = gtk_button_new_with_mnemonic("_Open wallet");
    GtkWidget *receive = gtk_button_new_with_mnemonic("_New receive address");
    GtkWidget *recover = gtk_button_new_with_mnemonic("_Recover wallet");
    GtkWidget *rescan = gtk_button_new_with_mnemonic("_Rescan wallet");
    GtkWidget *balance = gtk_button_new_with_mnemonic("Wallet _balance");
    GtkWidget *coins = gtk_button_new_with_mnemonic("_Coins");
    GtkWidget *preview = gtk_button_new_with_mnemonic("_Payment preview");
    GtkWidget *next = gtk_button_new_with_mnemonic("Next _unused receive");
    GtkWidget *history = gtk_button_new_with_mnemonic("Wallet _history");
    GtkWidget *reservations = gtk_button_new_with_mnemonic("_Local reservations");
    GtkWidget *backup = gtk_button_new_with_mnemonic("Recovery _words");
    GtkWidget *encrypt = gtk_button_new_with_mnemonic("_Encrypt wallet");
    gtk_widget_set_name(encrypt, "wallet-encrypt-open");
    g_object_set_data(G_OBJECT(window), wallet_encryption_key, encrypt);
    gtk_box_pack_start(GTK_BOX(selection), encrypt, FALSE, FALSE, 0);
    g_signal_connect(encrypt, "clicked", G_CALLBACK(encrypt_wallet), window);
    GtkWidget *lock = gtk_button_new_with_mnemonic("_Lock wallet");
    gtk_widget_set_name(lock, "wallet-lock-selected");
    g_object_set_data(G_OBJECT(window), wallet_lock_action_key, lock);
    gtk_box_pack_start(GTK_BOX(selection), lock, FALSE, FALSE, 0);
    g_signal_connect(lock, "clicked", G_CALLBACK(lock_selected_wallet), window);
    g_object_set_data(G_OBJECT(window), wallet_bar_key, toolbar);
    g_object_set_data(G_OBJECT(window), wallet_selection_label, label);
    GPtrArray *actions = g_ptr_array_new();
    g_object_set_data_full(G_OBJECT(window), wallet_actions_key, actions, (GDestroyNotify)g_ptr_array_unref);
    GtkWidget *const selected_only[] = {close, receive, rescan, balance, coins, preview, next, history, reservations, backup};
    for (size_t i = 0; i < G_N_ELEMENTS(selected_only); ++i) g_ptr_array_add(actions, selected_only[i]);
    gtk_box_pack_start(GTK_BOX(bar), create, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), open, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), receive, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), recover, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), rescan, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), balance, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), backup, FALSE, FALSE, 0);
    g_signal_connect(backup, "clicked", G_CALLBACK(backup_wallet), window);
    gtk_box_pack_start(GTK_BOX(payments), coins, FALSE, FALSE, 0);
    g_signal_connect(coins, "clicked", G_CALLBACK(coins_wallet), window);
    gtk_box_pack_start(GTK_BOX(payments), history, FALSE, FALSE, 0);
    g_signal_connect(history, "clicked", G_CALLBACK(history_wallet), window);
    gtk_box_pack_start(GTK_BOX(payments), reservations, FALSE, FALSE, 0);
    g_signal_connect(reservations, "clicked", G_CALLBACK(reservations_wallet), window);
    gtk_box_pack_start(GTK_BOX(payments), next, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(payments), preview, FALSE, FALSE, 0);
    g_signal_connect(next, "clicked", G_CALLBACK(next_receive_wallet), window);
    if (owns_devnet) {
        GtkWidget *pair = gtk_button_new_with_label("Offline vault setup…");
        gtk_widget_set_name(pair, "wallet-offline-vault-setup");
        gtk_box_pack_start(GTK_BOX(selection), pair, FALSE, FALSE, 0);
        g_ptr_array_add(actions, pair);
        g_signal_connect(pair, "clicked", G_CALLBACK(pair_vault), window);
        GtkWidget *vaults = gtk_button_new_with_mnemonic("Saved _vaults");
        gtk_widget_set_name(vaults, "wallet-saved-vaults");
        gtk_box_pack_start(GTK_BOX(payments), vaults, FALSE, FALSE, 0);
        g_ptr_array_add(actions, vaults);
        g_signal_connect(vaults, "clicked", G_CALLBACK(saved_vaults), window);
        GtkWidget *send = gtk_button_new_with_mnemonic("Send on private _devnet");
        gtk_box_pack_start(GTK_BOX(payments), send, FALSE, FALSE, 0);
        GtkWidget *observe = gtk_button_new_with_mnemonic("Check devnet _payment");
        gtk_box_pack_start(GTK_BOX(payments), observe, FALSE, FALSE, 0);
        g_ptr_array_add(actions, send);
        g_ptr_array_add(actions, observe);
        g_signal_connect(observe, "clicked", G_CALLBACK(observe_wallet), window);
        g_signal_connect(send, "clicked", G_CALLBACK(review_wallet), window);
    }
    g_signal_connect(preview, "clicked", G_CALLBACK(preview_wallet), window);
    g_signal_connect(balance, "clicked", G_CALLBACK(balance_wallet), window);
    g_signal_connect(recover, "clicked", G_CALLBACK(recover_wallet), window);
    g_signal_connect(rescan, "clicked", G_CALLBACK(rescan_wallet), window);
    g_signal_connect(create, "clicked", G_CALLBACK(create_wallet), window);
    g_signal_connect(open, "clicked", G_CALLBACK(open_wallet), window);
    g_signal_connect(receive, "clicked", G_CALLBACK(receive_address), window);
    select_wallet(window, NULL, FALSE);
    return toolbar;
}
