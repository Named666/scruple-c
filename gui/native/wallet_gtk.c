#include "wallet_gtk.h"
#include "wallet.h"
#include "wallet_crypto.h"

#include <string.h>

static const char wallet_path_key[] = "scruple-native-wallet-path";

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

static char *choose(GtkWindow *parent, gboolean create)
{
    GtkWidget *d = gtk_file_chooser_dialog_new(create ? "Create wallet file" : "Open wallet file",
        parent, create ? GTK_FILE_CHOOSER_ACTION_SAVE : GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL, create ? "_Create" : "_Open", GTK_RESPONSE_ACCEPT, NULL);
    gtk_window_set_destroy_with_parent(GTK_WINDOW(d), TRUE);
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
static char *ask_passphrase(GtkWindow *parent, const char *title, gboolean create)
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
        if (!create || (*text && !gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(plain)) &&
                         !strcmp(text, gtk_entry_get_text(GTK_ENTRY(again)))) ||
            (!*text && !*gtk_entry_get_text(GTK_ENTRY(again)) &&
             gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(plain)))) {
            copy = g_strdup(text);
            break;
        }
        notice(GTK_WINDOW(d), GTK_MESSAGE_WARNING, "Check your passphrase",
               "Enter matching passphrases, or clear both fields and choose unencrypted.");
        if (!gtk_widget_get_visible(d)) break;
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
    xsl_wallet_crypto_wipe(text, strlen(text));
    g_free(text);
}

static void show_address(GtkWindow *parent, const char *title, const XslWalletReceive *receive)
{
    GtkWidget *d = dialog(parent, title, "_Done");
    g_object_ref_sink(d);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
    gtk_container_set_border_width(GTK_CONTAINER(box), 16);
    GtkWidget *label = gtk_label_new(receive->address[0] ? receive->address : "No receive address yet.");
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
    gtk_widget_show_all(d);
    gtk_dialog_run(GTK_DIALOG(d));
    gtk_widget_destroy(d);
    g_object_unref(d);
}

static void create_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    char *path = choose(parent, TRUE);
    if (!path) return;
    char *pass = ask_passphrase(parent, "Create Scruple wallet", TRUE);
    if (!pass) { g_free(path); return; }
    XslWalletReceive address;
    char phrase[XSL_BIP39_PHRASE_MAX] = {0};
    XslWalletCreateResult result = scruple_gui_wallet_create(path, *pass ? pass : NULL, phrase, &address);
    forget_passphrase(pass);
    if (result == XSL_WALLET_CREATE_OK) {
        g_object_set_data_full(G_OBJECT(parent), wallet_path_key, g_strdup(path), g_free);
        /* This one-time display is a native label, not selectable or logged. */
        GtkWidget *d = dialog(parent, "Back up your recovery words offline", "_Done");
        g_object_ref_sink(d);
        GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(d));
        gtk_container_set_border_width(GTK_CONTAINER(box), 16);
        GtkWidget *label = gtk_label_new("Write these 24 words in order. Anyone with them can spend your funds.");
        gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
        gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 4);
        label = gtk_label_new(phrase);
        xsl_wallet_crypto_wipe(phrase, sizeof phrase);
        g_object_ref_sink(label);
        gtk_label_set_max_width_chars(GTK_LABEL(label), 48);
        gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
        gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 8);
        gtk_widget_show_all(d);
        gtk_dialog_run(GTK_DIALOG(d));
        gtk_label_set_text(GTK_LABEL(label), "");
        g_object_unref(label);
        gtk_widget_destroy(d);
        g_object_unref(d);
    } else {
        notice(parent, GTK_MESSAGE_ERROR, "Wallet not created",
            result == XSL_WALLET_CREATE_EXISTS ? "That file already exists. Choose a new name."
                                               : "Check the wallet directory, permissions, and encryption backend.");
        xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    }
    g_free(path);
}

static void open_wallet(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    char *path = choose(parent, FALSE);
    if (!path) return;
    char *pass = ask_passphrase(parent, "Open Scruple wallet", FALSE);
    if (!pass) { g_free(path); return; }
    XslWalletReceive address;
    int encrypted;
    XslWalletViewResult result = scruple_gui_wallet_open(path, *pass ? pass : NULL, &address, &encrypted);
    forget_passphrase(pass);
    if (result == XSL_WALLET_VIEW_OK) {
        g_object_set_data_full(G_OBJECT(parent), wallet_path_key, g_strdup(path), g_free);
        show_address(parent, encrypted ? "Encrypted wallet opened" : "Unencrypted wallet opened", &address);
    } else notice(parent, GTK_MESSAGE_ERROR, "Wallet not opened",
                  "Check the passphrase and select a private Scruple wallet file (permissions 0600).");
    g_free(path);
}

static void receive_address(GtkButton *button, GtkWindow *parent)
{
    (void)button;
    char *path = g_strdup(g_object_get_data(G_OBJECT(parent), wallet_path_key));
    if (!path) {
        notice(parent, GTK_MESSAGE_INFO, "Open a wallet first", "Choose Create wallet or Open wallet.");
        return;
    }
    char *pass = ask_passphrase(parent, "Generate a new receive address", FALSE);
    if (!pass) { g_free(path); return; }
    XslWalletReceive address;
    XslWalletAppendResult result = scruple_gui_wallet_receive(path, *pass ? pass : NULL, &address);
    forget_passphrase(pass);
    if (result == XSL_WALLET_APPEND_OK) show_address(parent, "New receive address saved", &address);
    else notice(parent, GTK_MESSAGE_ERROR, "Receive address not generated",
                "Check the passphrase, close other wallet editors, and try again.");
    g_free(path);
}

GtkWidget *scruple_gui_wallet_toolbar(GtkWindow *window)
{
    GtkWidget *bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(bar), 6);
    GtkWidget *create = gtk_button_new_with_mnemonic("_Create wallet");
    GtkWidget *open = gtk_button_new_with_mnemonic("_Open wallet");
    GtkWidget *receive = gtk_button_new_with_mnemonic("_New receive address");
    gtk_box_pack_start(GTK_BOX(bar), create, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), open, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bar), receive, FALSE, FALSE, 0);
    g_signal_connect(create, "clicked", G_CALLBACK(create_wallet), window);
    g_signal_connect(open, "clicked", G_CALLBACK(open_wallet), window);
    g_signal_connect(receive, "clicked", G_CALLBACK(receive_address), window);
    return bar;
}
