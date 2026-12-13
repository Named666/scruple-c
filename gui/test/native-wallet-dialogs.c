/* Render the production GTK toolbar with disposable devnet-only funds.
 * Drive the same buttons, file chooser and masked entries a user sees. */
#define _POSIX_C_SOURCE 200809L
#include "wallet.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_write_internal.h"
#include "devnet.h"
#include "wallet_gtk.h"

#include <glib/gstdio.h>
#include <string.h>
#include <sys/stat.h>

#define PASSWORD "desktop-fixture-only"
typedef enum { CREATE, OPEN, RECEIVE, CANCEL_SEND, STALE_SEND, SEND, CHECK_MEMPOOL, CHECK_CONFIRMED, NEXT_ZERO, NEXT_EXHAUSTED, HISTORY_EMPTY, HISTORY_MINED, HISTORY_PENDING, HISTORY_CONFIRMED, HISTORY_BROWSE, RESERVE_EMPTY, RESERVE_HELD, BACKUP_CANCEL, BACKUP_BAD_PASS, BACKUP_REVEAL, SWITCH_CANCEL, SWITCH_BAD_PASS, SWITCH_VALID, SWITCH_BUSY, SWITCH_PLAIN, RECOVER_LOCKED, RESCAN_LOCKED } Action;
typedef struct {
    GtkWidget *toolbar;
    char *directory, *path;
    Action action;
    gboolean saw_chooser, saw_prompt, saw_result, saw_review, saw_backup;
    ScrupleDevnet node;
    XslWalletReceive first_receive;
    const char *miner;
    XslRpcClient rpc;
    char recipient[XSL_ADDRESS_TEXT_MAX], txid[65];
    char words[XSL_BIP39_PHRASE_MAX]; /* Disposable fixture only. */
    char *original;
    gsize original_size;
} Test;

static GtkWidget *find_type(GtkWidget *widget, GType type, const char *text)
{
    if (G_TYPE_CHECK_INSTANCE_TYPE(widget, type)) {
        if (!text) return widget;
        const char *label = GTK_IS_BUTTON(widget) ? gtk_button_get_label(GTK_BUTTON(widget)) :
                            GTK_IS_ENTRY(widget) ? gtk_entry_get_placeholder_text(GTK_ENTRY(widget)) :
                            GTK_IS_LABEL(widget) ? gtk_label_get_text(GTK_LABEL(widget)) : NULL;
        if (label && !strcmp(label, text)) return widget;
    }
    if (!GTK_IS_CONTAINER(widget)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(widget));
    GtkWidget *match = NULL;
    for (GList *it = children; it && !match; it = it->next)
        match = find_type(GTK_WIDGET(it->data), type, text);
    g_list_free(children);
    return match;
}

static GtkDialog *dialog_named(const char *title)
{
    GList *windows = gtk_window_list_toplevels();
    GtkDialog *match = NULL;
    for (GList *it = windows; it && !match; it = it->next) {
        GtkWidget *w = GTK_WIDGET(it->data);
        if (GTK_IS_DIALOG(w) && gtk_widget_get_visible(w) &&
            (title ? !g_strcmp0(gtk_window_get_title(GTK_WINDOW(w)), title) : GTK_IS_MESSAGE_DIALOG(w)))
            match = GTK_DIALOG(w);
    }
    g_list_free(windows);
    return match;
}

static void mine(const Test *test, const char *to)
{
    char *args[] = {(char *)test->miner, "mine", "--network", "devnet", "--rpc",
        (char *)test->node.endpoint, "--data-dir", (char *)test->node.directory,
        "--blocks", "1", "--to", (char *)to, NULL};
    int status;
    GError *error = NULL;
    g_assert_true(g_spawn_sync(NULL, args, NULL, G_SPAWN_STDOUT_TO_DEV_NULL,
                               NULL, NULL, NULL, NULL, &status, &error));
    g_assert_no_error(error);
    g_assert_true(g_spawn_check_wait_status(status, &error));
    g_assert_no_error(error);
}

static const char unrelated[] = "xsl1:1111111111111111111111111111111111111111111111111111111111111111";

static void unsent(const Test *test)
{
    GError *error = NULL;
    char *contents;
    gsize size;
    g_assert_true(g_file_get_contents(test->path, &contents, &size, &error));
    g_assert_no_error(error);
    g_assert_cmpuint(size, ==, test->original_size);
    g_assert_cmpint(memcmp(contents, test->original, size), ==, 0);
    g_free(contents);
    XslRpcAnswer answer = {0};
    const char *const fields[] = {"txs"};
    XslJsonView values[1], item;
    XslJsonArray array;
    g_assert_cmpint(xsl_rpc_client_read(&test->rpc, XSL_RPC_READ_MEMPOOL, 0, NULL, 0, &answer),
                    ==, XSL_RPC_CALL_OK);
    g_assert_true(xsl_json_fields(answer.result, fields, values, 1));
    g_assert_true(xsl_json_array(values[0], &array));
    g_assert_cmpint(xsl_json_next(&array, &item), ==, 0);
    xsl_rpc_answer_free(&answer);
}

static void tx_status(const Test *test, const char *expected)
{
    XslRpcAnswer answer = {0};
    const char *const fields[] = {"status", "fee"};
    const char *const id[] = {test->txid};
    XslJsonView values[2];
    char status[20];
    size_t size;
    g_assert_cmpint(xsl_rpc_client_read(&test->rpc, XSL_RPC_READ_TX, 0, id, 1, &answer),
                    ==, XSL_RPC_CALL_OK);
    g_assert_true(xsl_json_fields(answer.result, fields, values, 2));
    g_assert_true(xsl_json_utf8(values[0], status, sizeof status, &size));
    g_assert_cmpstr(status, ==, expected);
    if (!strcmp(expected, "mempool")) {
        uint64_t fee;
        g_assert_true(xsl_json_uint(values[1], &fee));
        g_assert_cmpuint(fee, ==, 341);
    }
    xsl_rpc_answer_free(&answer);
}

static const char *label_prefix(GtkWidget *widget, const char *prefix)
{
    if (GTK_IS_LABEL(widget)) {
        const char *text = gtk_label_get_text(GTK_LABEL(widget));
        return g_str_has_prefix(text, prefix) ? text : NULL;
    }
    if (!GTK_IS_CONTAINER(widget)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(widget));
    const char *found = NULL;
    for (GList *it = children; it && !found; it = it->next) found = label_prefix(it->data, prefix);
    g_list_free(children);
    return found;
}

static gboolean handle_send(Test *test)
{
    GtkDialog *d = dialog_named("Review private devnet payment");
    if (d && !test->saw_prompt) {
        GtkWidget *to = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Recipient (network-specific address)");
        GtkWidget *amount = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Amount (XSL)");
        GtkWidget *rate = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Fee rate (grains per byte)");
        GtkWidget *password = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Wallet passphrase (blank if unencrypted)");
        g_assert_nonnull(to);
        g_assert_nonnull(amount);
        g_assert_nonnull(rate);
        g_assert_nonnull(password);
        g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(rate)), ==, "1");
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(password)));
        gtk_entry_set_text(GTK_ENTRY(to), test->recipient);
        gtk_entry_set_text(GTK_ENTRY(amount), "0.1");
        gtk_entry_set_text(GTK_ENTRY(password), PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Confirm private devnet payment");
    if (d && !test->saw_review) {
        const char *quote = label_prefix(GTK_WIDGET(d), "Private devnet only.");
        g_assert_nonnull(quote);
        g_assert_nonnull(strstr(quote, test->recipient));
        g_assert_nonnull(strstr(quote, "Amount: 0.10000000 XSL"));
        g_assert_nonnull(strstr(quote, "Fee: 0.00000341 XSL"));
        g_assert_nonnull(strstr(quote, "Target fee rate: 1 gr/B"));
        g_assert_nonnull(strstr(quote, "Change: 0.89999659 XSL"));
        GtkWidget *accept = gtk_dialog_get_widget_for_response(d, GTK_RESPONSE_ACCEPT);
        g_assert_false(gtk_widget_get_sensitive(accept));
        GtkWidget *verified = find_type(GTK_WIDGET(d), GTK_TYPE_CHECK_BUTTON,
                                        "I verified the recipient, amount and fee");
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY,
                                    "Re-enter wallet passphrase (blank if unencrypted)");
        g_assert_nonnull(verified);
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(pass)), ==, "");
        unsent(test);
        test->saw_review = TRUE;
        if (test->action == CANCEL_SEND) {
            gtk_dialog_response(d, GTK_RESPONSE_CANCEL);
        } else {
            if (test->action == STALE_SEND) mine(test, unrelated);
            gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(verified), TRUE);
            g_assert_true(gtk_widget_get_sensitive(accept));
            gtk_button_clicked(GTK_BUTTON(accept));
        }
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(NULL);
    if (d && !test->saw_result) {
        if (test->action == STALE_SEND) {
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Payment not submitted"));
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "The wallet or chain changed"));
            unsent(test);
        } else {
            g_assert_cmpint(test->action, ==, SEND);
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Private devnet accepted payment"));
            const char *detail = label_prefix(GTK_WIDGET(d), "Accepted by the node, not yet confirmed");
            g_assert_nonnull(detail);
            const char *id = strstr(detail, "Transaction: ");
            g_assert_nonnull(id);
            g_strlcpy(test->txid, id + strlen("Transaction: "), sizeof test->txid);
            g_assert_true(xsl_rpc_client_hash(test->txid));
            tx_status(test, "mempool");
        }
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_observe(Test *test)
{
    GtkDialog *d = dialog_named("Check private devnet payment");
    if (d && !test->saw_prompt) {
        GtkWidget *box = gtk_dialog_get_content_area(d);
        GtkWidget *id = find_type(box, GTK_TYPE_ENTRY, NULL);
        GtkWidget *pass = find_type(box, GTK_TYPE_ENTRY, "Wallet passphrase (blank if unencrypted)");
        g_assert_nonnull(id);
        g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(id)), ==, test->txid);
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(NULL);
    if (d && !test->saw_result) {
        gboolean mempool = test->action == CHECK_MEMPOOL;
        g_assert_nonnull(label_prefix(GTK_WIDGET(d), mempool ?
                         "Payment in local mempool" : "Payment confirmed locally"));
        g_assert_nonnull(label_prefix(GTK_WIDGET(d), mempool ?
                         "The node has the exact saved payment. It is not confirmed." :
                         "The exact saved payment appears at active height"));
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
    }
    return G_SOURCE_CONTINUE;
}

static void verify_receive_qr(const Test *test, GtkDialog *dialog, const char *expected)
{
    GtkWidget *image = find_type(GTK_WIDGET(dialog), GTK_TYPE_IMAGE, NULL);
    g_assert_nonnull(image);
    GdkPixbuf *pixels = gtk_image_get_pixbuf(GTK_IMAGE(image));
    g_assert_nonnull(pixels);
    char *png = g_build_filename(test->directory, "receive-qr.png", NULL);
    GError *error = NULL;
    g_assert_true(gdk_pixbuf_save(pixels, png, "png", &error, NULL));
    g_assert_no_error(error);
    char *argv[] = {"zbarimg", "--quiet", "--raw", png, NULL};
    char *decoded = NULL;
    int status;
    g_assert_true(g_spawn_sync(NULL, argv, NULL, G_SPAWN_SEARCH_PATH | G_SPAWN_STDERR_TO_DEV_NULL,
                               NULL, NULL, &decoded, NULL, &status, &error));
    g_assert_no_error(error);
    g_assert_true(g_spawn_check_wait_status(status, &error));
    g_assert_no_error(error);
    g_assert_cmpstr(g_strchomp(decoded), ==, expected);
    g_free(decoded);
    g_assert_cmpint(g_unlink(png), ==, 0);
    g_free(png);
}

static void verify_receive(const Test *test, GtkDialog *dialog, const XslWalletReceive *value)
{
    if (!test->miner) {
        g_assert_nonnull(find_type(GTK_WIDGET(dialog), GTK_TYPE_LABEL,
                                  "Connect to a local node to verify the receive network."));
        g_assert_null(find_type(GTK_WIDGET(dialog), GTK_TYPE_BUTTON, "Copy address"));
        return;
    }
    int network;
    uint8_t version;
    XslHash hash;
    char target[XSL_ADDRESS_TEXT_MAX];
    g_assert_true(xsl_address_parse(value->address, &network, &version, hash));
    g_assert_true(xsl_address_format_bech32m(XSL_DEVNET, version, hash, target, sizeof target));
    g_assert_nonnull(find_type(GTK_WIDGET(dialog), GTK_TYPE_LABEL, "Devnet receive address"));
    GtkWidget *label = find_type(GTK_WIDGET(dialog), GTK_TYPE_LABEL, target);
    g_assert_nonnull(label);
    g_assert_true(gtk_label_get_selectable(GTK_LABEL(label)));
    verify_receive_qr(test, dialog, target);
    GtkWidget *copy = find_type(GTK_WIDGET(dialog), GTK_TYPE_BUTTON, "Copy address");
    g_assert_nonnull(copy);
    gtk_button_clicked(GTK_BUTTON(copy));
    GtkClipboard *clipboard = gtk_widget_get_clipboard(copy, GDK_SELECTION_CLIPBOARD);
    char *text = gtk_clipboard_wait_for_text(clipboard);
    g_assert_cmpstr(text, ==, target);
    g_free(text);
    GtkWidget *legacy = find_type(GTK_WIDGET(dialog), GTK_TYPE_CHECK_BUTTON,
                                 "Show official legacy format (no network checksum)");
    g_assert_nonnull(legacy);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(legacy), TRUE);
    g_assert_nonnull(find_type(GTK_WIDGET(dialog), GTK_TYPE_LABEL, value->address));
    verify_receive_qr(test, dialog, value->address);
    gtk_button_clicked(GTK_BUTTON(copy));
    text = gtk_clipboard_wait_for_text(clipboard);
    g_assert_cmpstr(text, ==, value->address);
    g_free(text);
}

static gboolean handle_next(Test *test)
{
    GtkDialog *d = dialog_named("Find next unused receive address");
    if (d && !test->saw_prompt) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    gboolean exhausted = test->action == NEXT_EXHAUSTED;
    d = dialog_named(exhausted ? NULL : "Next unused receive address · HD #0");
    if (d && !test->saw_result) {
        test->saw_result = TRUE;
        if (exhausted) {
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "No unused receive address available"));
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "Copy address"));
        } else verify_receive(test, d, &test->first_receive);
        gtk_dialog_response(d, exhausted ? GTK_RESPONSE_CLOSE : GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_history(Test *test)
{
    GtkDialog *d = dialog_named("Read recent wallet history");
    if (d && !test->saw_prompt) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    if (test->action == HISTORY_BROWSE) {
        d = dialog_named("Read confirmed wallet history");
        if (d) {
            GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
            g_assert_nonnull(pass);
            g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
            gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
            return G_SOURCE_CONTINUE;
        }
        d = dialog_named("Confirmed wallet history");
        if (d && !test->saw_result) {
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Mined · +1.00000000 XSL"));
            g_assert_null(label_prefix(GTK_WIDGET(d), "Sent · -0.10000341 XSL"));
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "_Older"));
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "_Newer"));
            test->saw_result = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
            return G_SOURCE_CONTINUE;
        }
    }
    d = dialog_named("Recent wallet history");
    if (d && test->action == HISTORY_BROWSE && !test->saw_review) {
        g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Sent · -0.10000341 XSL"));
        GtkWidget *browse = find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "_Browse confirmed");
        g_assert_nonnull(browse);
        test->saw_review = TRUE;
        gtk_button_clicked(GTK_BUTTON(browse));
        return G_SOURCE_CONTINUE;
    }
    if (d && !test->saw_result && test->action != HISTORY_BROWSE) {
        if (test->action == HISTORY_EMPTY)
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "No matching transactions"));
        else {
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Mined · +1.00000000 XSL · Fee 0 grains"));
            if (test->action >= HISTORY_PENDING) {
                const char *row = label_prefix(GTK_WIDGET(d), "Sent · -0.10000341 XSL · Fee 341 grains");
                g_assert_nonnull(row);
                g_assert_nonnull(strstr(row, test->txid));
                g_assert_nonnull(strstr(row, test->action == HISTORY_PENDING ?
                                           "Pending in local mempool" : "1 confirmation"));
            }
        }
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_reservations(Test *test)
{
    GtkDialog *d = dialog_named("Read local input reservations");
    if (d && !test->saw_prompt) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Local input reservations");
    if (d && !test->saw_result) {
        if (test->action == RESERVE_EMPTY)
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Reserved inputs in the wallet file: 0."));
        else {
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Reserved inputs in the wallet file: 1."));
            const char *row = label_prefix(GTK_WIDGET(d), "Transaction ");
            g_assert_nonnull(row);
            g_assert_nonnull(strstr(row, test->txid));
            g_assert_nonnull(strstr(row, "1 of 1 inputs are still reserved locally."));
        }
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_backup(Test *test)
{
    GtkDialog *d = dialog_named("Reveal recovery words?");
    if (d && !test->saw_review) {
        test->saw_review = TRUE;
        gtk_dialog_response(d, test->action == BACKUP_CANCEL ? GTK_RESPONSE_CANCEL : GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Unlock recovery words");
    if (d && !test->saw_prompt) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), test->action == BACKUP_BAD_PASS ? "wrong" : PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(test->action == BACKUP_BAD_PASS ? NULL : "Back up your recovery words offline");
    if (d && test->saw_prompt && !test->saw_result) {
        if (test->action == BACKUP_BAD_PASS) {
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Recovery words not revealed"));
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_LABEL, test->words));
        } else {
            GtkWidget *label = find_type(GTK_WIDGET(d), GTK_TYPE_LABEL, test->words);
            g_assert_nonnull(label);
            g_assert_false(gtk_label_get_selectable(GTK_LABEL(label)));
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "Copy"));
        }
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_switch(Test *test)
{
    GtkDialog *d = dialog_named("Open wallet file");
    if (d && !test->saw_chooser) {
        if (test->action == SWITCH_CANCEL) {
            test->saw_chooser = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_CANCEL);
            return G_SOURCE_CONTINUE;
        }
        char *selected = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
        if (!g_strcmp0(selected, test->path)) {
            test->saw_chooser = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        } else (void)gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(d), test->path);
        g_free(selected);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Open Scruple wallet");
    if (d && !test->saw_prompt) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        gtk_entry_set_text(GTK_ENTRY(pass), test->action == SWITCH_BAD_PASS ? "wrong" : test->action == SWITCH_PLAIN ? "" : PASSWORD);
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    const gboolean rejected = test->action == SWITCH_BAD_PASS || test->action == SWITCH_BUSY;
    d = dialog_named(rejected ? NULL : test->action == SWITCH_PLAIN ? "Unencrypted wallet opened" : "Encrypted wallet opened");
    if (d && test->saw_prompt && !test->saw_result) {
        if (rejected) g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Wallet not opened"));
        if (test->action == SWITCH_BUSY)
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Another process already has this wallet open."));
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_recovery_lock(Test *test)
{
    gboolean recovering = test->action == RECOVER_LOCKED;
    GtkDialog *d = recovering ? dialog_named("Create wallet file") : NULL;
    if (d && !test->saw_chooser) {
        GtkFileChooser *chooser = GTK_FILE_CHOOSER(d);
        char *picked = gtk_file_chooser_get_filename(chooser);
        if (!g_strcmp0(picked, test->path)) {
            test->saw_chooser = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        } else {
            char *folder = gtk_file_chooser_get_current_folder(chooser);
            if (g_strcmp0(folder, test->directory))
                (void)gtk_file_chooser_set_current_folder(chooser, test->directory);
            else {
                char *name = g_path_get_basename(test->path);
                gtk_file_chooser_set_current_name(chooser, name);
                g_free(name);
            }
            g_free(folder);
        }
        g_free(picked);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(recovering ? "Recover and rescan wallet" : "Rescan wallet");
    if (d && !test->saw_prompt) {
        static const char words[] =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        if (recovering) {
            GtkWidget *again = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Confirm passphrase");
            GtkWidget *recovery = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY,
                                            "Space-separated BIP-39 words");
            g_assert_nonnull(again);
            g_assert_nonnull(recovery);
            gtk_entry_set_text(GTK_ENTRY(again), PASSWORD);
            gtk_entry_set_text(GTK_ENTRY(recovery), words);
        }
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(NULL);
    if (d && test->saw_prompt && !test->saw_result) {
        const char *expect = test->miner ? "Wallet scan complete" :
                             "Wallet restored; scan did not finish";
        g_assert_nonnull(label_prefix(GTK_WIDGET(d), expect));
        test->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean handle_dialog(gpointer data)
{
    Test *test = data;
    if (test->action >= RECOVER_LOCKED) return handle_recovery_lock(test);
    if (test->action >= SWITCH_CANCEL) return handle_switch(test);
    if (test->action >= BACKUP_CANCEL) return handle_backup(test);
    if (test->action >= RESERVE_EMPTY) return handle_reservations(test);
    if (test->action >= HISTORY_EMPTY) return handle_history(test);
    if (test->action >= NEXT_ZERO) return handle_next(test);
    if (test->action >= CHECK_MEMPOOL) return handle_observe(test);
    if (test->action >= CANCEL_SEND) return handle_send(test);
    const gboolean creating = test->action == CREATE;
    GtkDialog *d = test->action == RECEIVE ? NULL :
                   dialog_named(creating ? "Create wallet file" : "Open wallet file");
    if (d) {
        GtkFileChooser *chooser = GTK_FILE_CHOOSER(d);
        char *selected = gtk_file_chooser_get_filename(chooser);
        if (!g_strcmp0(selected, test->path)) {
            test->saw_chooser = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        } else if (creating) {
            char *folder = gtk_file_chooser_get_current_folder(chooser);
            if (g_strcmp0(folder, test->directory))
                (void)gtk_file_chooser_set_current_folder(chooser, test->directory);
            else {
                char *name = g_path_get_basename(test->path);
                gtk_file_chooser_set_current_name(chooser, name);
                g_free(name);
            }
            g_free(folder);
        } else {
            (void)gtk_file_chooser_set_filename(chooser, test->path);
        }
        g_free(selected);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(creating ? "Create Scruple wallet" : test->action == OPEN ?
                     "Open Scruple wallet" : "Generate a new receive address");
    if (d) {
        GtkWidget *p = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(p);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(p)));
        gtk_entry_set_text(GTK_ENTRY(p), PASSWORD);
        if (creating) {
            GtkWidget *again = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Confirm passphrase");
            g_assert_nonnull(again);
            g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(again)));
            gtk_entry_set_text(GTK_ENTRY(again), PASSWORD);
        }
        test->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    if (creating && !test->saw_backup) {
        d = dialog_named("Back up your recovery words offline");
        if (d) {
            GtkWidget *box = gtk_dialog_get_content_area(d);
            GList *children = gtk_container_get_children(GTK_CONTAINER(box));
            GtkWidget *label = GTK_WIDGET(g_list_nth_data(children, 1));
            g_assert_true(GTK_IS_LABEL(label));
            g_assert_false(gtk_label_get_selectable(GTK_LABEL(label)));
            unsigned spaces = 0;
            for (const char *c = gtk_label_get_text(GTK_LABEL(label)); *c; ++c) spaces += *c == ' ';
            g_assert_cmpuint(spaces, ==, 23);
            g_list_free(children);
            g_strlcpy(test->words, gtk_label_get_text(GTK_LABEL(label)), sizeof test->words);
            test->saw_backup = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        }
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(creating ? "Wallet created" : test->action == OPEN ?
                     "Encrypted wallet opened" : "New receive address saved");
    if (d && !test->saw_result) {
        XslWalletReceive value;
        int encrypted;
        g_assert_cmpint(scruple_gui_wallet_open(test->path, PASSWORD, &value, &encrypted), ==, XSL_WALLET_VIEW_OK);
        g_assert_true(encrypted);
        g_assert_cmpuint(value.index, ==, test->action == RECEIVE ? 2 : 0);
        if (creating) test->first_receive = value;
        test->saw_result = TRUE;
        verify_receive(test, d, &value);
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean timeout(gpointer data)
{
    Test *test = data;
    GList *windows = gtk_window_list_toplevels();
    g_printerr("Native wallet dialog test stalled (action %d, chooser=%d, prompt=%d, result=%d).\n",
               (int)test->action, test->saw_chooser, test->saw_prompt, test->saw_result);
    for (GList *it = windows; it; it = it->next) {
        if (gtk_widget_get_visible(GTK_WIDGET(it->data)))
            g_printerr("Visible GTK window: %s\n", gtk_window_get_title(GTK_WINDOW(it->data)));
    }
    g_list_free(windows);
    g_error("Rendered wallet dialog did not complete");
    return G_SOURCE_REMOVE;
}

static void exercise_next(Test *test, Action action)
{
    test->action = action;
    test->saw_prompt = test->saw_result = FALSE;
    GtkWidget *next = find_type(test->toolbar, GTK_TYPE_BUTTON, "Next _unused receive");
    g_assert_nonnull(next);
    guint tick = g_timeout_add(40, handle_dialog, test);
    guint watchdog = g_timeout_add_seconds(35, timeout, test);
    gtk_button_clicked(GTK_BUTTON(next));
    while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(test->saw_prompt);
    g_assert_true(test->saw_result);
}

static void exercise_history(Test *test, Action action)
{
    test->action = action;
    test->saw_prompt = test->saw_result = test->saw_review = FALSE;
    GtkWidget *history = find_type(test->toolbar, GTK_TYPE_BUTTON, "Wallet _history");
    g_assert_nonnull(history);
    guint tick = g_timeout_add(40, handle_dialog, test);
    guint watchdog = g_timeout_add_seconds(35, timeout, test);
    gtk_button_clicked(GTK_BUTTON(history));
    while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(test->saw_prompt);
    g_assert_true(test->saw_result);
}

static void exercise_reservations(Test *test, Action action)
{
    test->action = action;
    test->saw_prompt = test->saw_result = FALSE;
    GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, "_Local reservations");
    g_assert_nonnull(button);
    guint tick = g_timeout_add(40, handle_dialog, test);
    guint watchdog = g_timeout_add_seconds(35, timeout, test);
    gtk_button_clicked(GTK_BUTTON(button));
    while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(test->saw_prompt);
    g_assert_true(test->saw_result);
}

static void exercise_backup(Test *test)
{
    GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, "Recovery _words");
    g_assert_nonnull(button);
    for (test->action = BACKUP_CANCEL; test->action <= BACKUP_REVEAL; ++test->action) {
        test->saw_review = test->saw_prompt = test->saw_result = FALSE;
        guint tick = g_timeout_add(40, handle_dialog, test);
        guint watchdog = g_timeout_add_seconds(15, timeout, test);
        gtk_button_clicked(GTK_BUTTON(button));
        while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
        g_source_remove(tick);
        g_source_remove(watchdog);
        g_assert_true(test->saw_review);
        g_assert_cmpint(test->saw_prompt, ==, test->action != BACKUP_CANCEL);
        g_assert_cmpint(test->saw_result, ==, test->action != BACKUP_CANCEL);
        g_assert_null(dialog_named("Back up your recovery words offline"));
    }
    xsl_wallet_crypto_wipe(test->words, sizeof test->words);
}

static void require_selection(const Test *test, const char *path)
{
    char *name = path ? g_filename_display_basename(path) : NULL;
    char *label = name ? g_strdup_printf("Selected wallet: %s (encrypted)", name) :
                          g_strdup("No wallet selected");
    g_assert_nonnull(find_type(test->toolbar, GTK_TYPE_LABEL, label));
    GtkWidget *receive = find_type(test->toolbar, GTK_TYPE_BUTTON, "_New receive address");
    GtkWidget *close = find_type(test->toolbar, GTK_TYPE_BUTTON, "C_lose wallet");
    g_assert_cmpint(gtk_widget_is_sensitive(receive), ==, path != NULL);
    g_assert_cmpint(gtk_widget_is_sensitive(close), ==, path != NULL);
    g_free(name);
    g_free(label);
}

static void switch_fixture(Test *test, Action action, char *target, const char *expected)
{
    char *former = test->path;
    test->path = target;
    test->action = action;
    test->saw_chooser = test->saw_prompt = test->saw_result = FALSE;
    GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, "_Open wallet");
    g_assert_nonnull(button);
    guint tick = g_timeout_add(40, handle_dialog, test);
    guint watchdog = g_timeout_add_seconds(15, timeout, test);
    gtk_button_clicked(GTK_BUTTON(button));
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(test->saw_chooser);
    g_assert_cmpint(test->saw_prompt, ==, action != SWITCH_CANCEL);
    g_assert_cmpint(test->saw_result, ==, action != SWITCH_CANCEL);
    if (action == SWITCH_PLAIN) {
        char *name = g_filename_display_basename(expected);
        char *label = g_strdup_printf("Selected wallet: %s (unencrypted)", name);
        g_assert_nonnull(find_type(test->toolbar, GTK_TYPE_LABEL, label));
        g_free(label);
        g_free(name);
    } else require_selection(test, expected);
    test->path = former;
}

static void require_lock(const char *path, XslWalletLockStatus expected)
{
    XslWalletLock probe;
    g_assert_cmpint(xsl_wallet_lock_acquire(path, &probe), ==, expected);
    if (expected == XSL_WALLET_LOCK_OK) xsl_wallet_lock_release(&probe);
}

static void rust_writer_blocked(const Test *test)
{
    if (!test->miner) return;
    char *args[] = {(char *)test->miner, "wallet", "new", "--wallet", test->path, NULL};
    char **env = g_get_environ();
    env = g_environ_setenv(env, "SCRUPLE_PASSPHRASE", PASSWORD, TRUE);
    char *error_text = NULL;
    int status;
    GError *error = NULL;
    g_assert_true(g_spawn_sync(NULL, args, env, G_SPAWN_STDOUT_TO_DEV_NULL, NULL, NULL,
                              NULL, &error_text, &status, &error));
    g_assert_no_error(error);
    g_assert_false(g_spawn_check_wait_status(status, &error));
    g_clear_error(&error);
    char *lower = g_ascii_strdown(error_text, -1);
    g_assert_nonnull(strstr(lower, "already open in another process"));
    g_free(lower);
    g_free(error_text);
    g_strfreev(env);
}

static void exercise_selection(Test *test)
{
    char *other = g_build_filename(test->directory, "other-fixture.json", NULL);
    XslWalletReceive receive;
    char phrase[XSL_BIP39_PHRASE_MAX];
    g_assert_cmpint(scruple_gui_wallet_create(other, PASSWORD, phrase, &receive), ==, XSL_WALLET_CREATE_OK);
    xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    char *before[2], *after;
    gsize size[2], after_size;
    const char *const files[] = {test->path, other};
    for (unsigned i = 0; i < 2; ++i)
        g_assert_true(g_file_get_contents(files[i], &before[i], &size[i], NULL));
    require_lock(test->path, XSL_WALLET_LOCK_BUSY);
    rust_writer_blocked(test);
    switch_fixture(test, SWITCH_CANCEL, other, test->path);
    require_lock(other, XSL_WALLET_LOCK_OK);
    switch_fixture(test, SWITCH_BAD_PASS, other, test->path);
    require_lock(other, XSL_WALLET_LOCK_OK);
    XslWalletLock busy;
    g_assert_cmpint(xsl_wallet_lock_acquire(other, &busy), ==, XSL_WALLET_LOCK_OK);
    switch_fixture(test, SWITCH_BUSY, other, test->path);
    require_lock(test->path, XSL_WALLET_LOCK_BUSY);
    xsl_wallet_lock_release(&busy);
    switch_fixture(test, SWITCH_VALID, other, other);
    require_lock(test->path, XSL_WALLET_LOCK_OK);
    require_lock(other, XSL_WALLET_LOCK_BUSY);
    GtkWidget *close = find_type(test->toolbar, GTK_TYPE_BUTTON, "C_lose wallet");
    gtk_button_clicked(GTK_BUTTON(close));
    require_selection(test, NULL);
    require_lock(other, XSL_WALLET_LOCK_OK);
    switch_fixture(test, SWITCH_VALID, test->path, test->path);
    require_lock(test->path, XSL_WALLET_LOCK_BUSY);
    for (unsigned i = 0; i < 2; ++i) {
        g_assert_true(g_file_get_contents(files[i], &after, &after_size, NULL));
        g_assert_cmpuint(after_size, ==, size[i]);
        g_assert_cmpint(memcmp(after, before[i], size[i]), ==, 0);
        g_free(after);
        g_free(before[i]);
    }
    char *lock = g_strconcat(other, ".lock", NULL);
    g_assert_cmpint(g_unlink(lock), ==, 0);
    g_assert_cmpint(g_unlink(other), ==, 0);
    g_free(lock);
    g_free(other);
}

typedef struct {
    gboolean commit, mismatch, saw_result;
} EncryptFixture;

static gboolean drive_encryption(gpointer data)
{
    EncryptFixture *fx = data;
    GtkDialog *d = dialog_named("Encrypt open wallet");
    if (d) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "New wallet passphrase");
        GtkWidget *again = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Confirm new wallet passphrase");
        g_assert_nonnull(pass);
        g_assert_nonnull(again);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(again)));
        if (!fx->commit && fx->mismatch) {
            g_assert_nonnull(find_type(GTK_WIDGET(d), GTK_TYPE_LABEL,
                                       "Enter two matching, non-empty passphrases."));
            gtk_dialog_response(d, GTK_RESPONSE_CANCEL);
        } else {
            gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
            gtk_entry_set_text(GTK_ENTRY(again), fx->commit ? PASSWORD : "not-the-same");
            fx->mismatch = !fx->commit;
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        }
    } else if (!fx->saw_result && (d = dialog_named(NULL))) {
        g_assert_true(fx->commit);
        g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Wallet encrypted"));
        fx->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
    }
    return G_SOURCE_CONTINUE;
}

static void exercise_encryption(Test *test)
{
    const char *const open_button = "_Encrypt wallet";
    GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, open_button);
    g_assert_nonnull(button);
    g_assert_false(gtk_widget_is_sensitive(button));
    char *plain = g_build_filename(test->directory, "encryption-fixture.json", NULL);
    XslWalletReceive original, reopened;
    char phrase[XSL_BIP39_PHRASE_MAX];
    int encrypted = 0;
    g_assert_cmpint(scruple_gui_wallet_create(plain, NULL, phrase, &original), ==, XSL_WALLET_CREATE_OK);
    xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    switch_fixture(test, SWITCH_PLAIN, plain, plain);
    g_assert_true(gtk_widget_is_sensitive(button));
    GtkWidget *lock_button = find_type(test->toolbar, GTK_TYPE_BUTTON, "_Lock wallet");
    g_assert_nonnull(lock_button);
    g_assert_false(gtk_widget_is_sensitive(lock_button));
    require_lock(plain, XSL_WALLET_LOCK_BUSY);

    char *before, *after;
    gsize size, after_size;
    g_assert_true(g_file_get_contents(plain, &before, &size, NULL));
    EncryptFixture fx = {0};
    guint tick = g_timeout_add(40, drive_encryption, &fx);
    guint watchdog = g_timeout_add_seconds(35, timeout, test);
    gtk_button_clicked(GTK_BUTTON(button));
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(fx.mismatch);
    g_assert_false(fx.saw_result);
    g_assert_true(g_file_get_contents(plain, &after, &after_size, NULL));
    g_assert_cmpuint(after_size, ==, size);
    g_assert_cmpint(memcmp(before, after, size), ==, 0);
    xsl_wallet_crypto_wipe(before, size);
    xsl_wallet_crypto_wipe(after, after_size);
    g_free(before);
    g_free(after);

    fx = (EncryptFixture){.commit = TRUE};
    tick = g_timeout_add(40, drive_encryption, &fx);
    watchdog = g_timeout_add_seconds(35, timeout, test);
    gtk_button_clicked(GTK_BUTTON(button));
    while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(fx.saw_result);
    require_selection(test, plain);
    g_assert_false(gtk_widget_is_sensitive(button));
    g_assert_true(gtk_widget_is_sensitive(lock_button));
    require_lock(plain, XSL_WALLET_LOCK_BUSY);
    g_assert_cmpint(scruple_gui_wallet_open(plain, "wrong", &reopened, &encrypted), ==, XSL_WALLET_VIEW_AUTH);
    g_assert_cmpint(scruple_gui_wallet_open(plain, PASSWORD, &reopened, &encrypted), ==, XSL_WALLET_VIEW_OK);
    g_assert_true(encrypted);
    g_assert_cmpstr(reopened.address, ==, original.address);
    GtkWidget *close = find_type(test->toolbar, GTK_TYPE_BUTTON, "C_lose wallet");
    gtk_button_clicked(GTK_BUTTON(close));
    require_lock(plain, XSL_WALLET_LOCK_OK);
    switch_fixture(test, SWITCH_VALID, plain, plain);
    require_lock(plain, XSL_WALLET_LOCK_BUSY);
    switch_fixture(test, SWITCH_VALID, test->path, test->path);
    require_lock(plain, XSL_WALLET_LOCK_OK);
    char *lock = g_strconcat(plain, ".lock", NULL);
    g_assert_cmpint(g_unlink(lock), ==, 0);
    g_assert_cmpint(g_unlink(plain), ==, 0);
    g_free(lock);
    g_free(plain);
    g_print("Rendered in-place wallet encryption: mismatch, cancel, commit, lease and reopen passed.\n");
}

typedef struct {
    gboolean cancel, prompted;
} StartupFixture;

static gboolean drive_startup_unlock(gpointer data)
{
    StartupFixture *fx = data;
    GtkDialog *d = dialog_named("Open Scruple wallet");
    if (d && !fx->prompted) {
        GtkWidget *entry = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(entry);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(entry)));
        g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(entry)), ==, "");
        fx->prompted = TRUE;
        if (!fx->cancel) gtk_entry_set_text(GTK_ENTRY(entry), PASSWORD);
        gtk_dialog_response(d, fx->cancel ? GTK_RESPONSE_CANCEL : GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static void exercise_startup_unlock(Test *test)
{
    GtkWidget *close = find_type(test->toolbar, GTK_TYPE_BUTTON, "C_lose wallet");
    gtk_button_clicked(GTK_BUTTON(close));
    require_selection(test, NULL);
    require_lock(test->path, XSL_WALLET_LOCK_OK);
    char *before, *after;
    gsize n, m;
    g_assert_true(g_file_get_contents(test->path, &before, &n, NULL));
    for (int cancel = 1; cancel >= 0; --cancel) {
        StartupFixture fx = {.cancel = cancel};
        guint tick = g_timeout_add(40, drive_startup_unlock, &fx);
        guint watchdog = g_timeout_add_seconds(15, timeout, test);
        GtkWindow *parent = GTK_WINDOW(gtk_widget_get_toplevel(test->toolbar));
        scruple_gui_wallet_startup(parent, test->path, NULL);
        while (!fx.prompted) g_main_context_iteration(NULL, TRUE);
        g_source_remove(tick);
        g_source_remove(watchdog);
        require_selection(test, cancel ? NULL : test->path);
        require_lock(test->path, cancel ? XSL_WALLET_LOCK_OK : XSL_WALLET_LOCK_BUSY);
    }
    g_assert_true(g_file_get_contents(test->path, &after, &m, NULL));
    g_assert_cmpuint(n, ==, m);
    g_assert_cmpint(memcmp(before, after, n), ==, 0);
    g_free(before);
    g_free(after);
}

typedef struct {
    const char *file, *seed;
    gboolean saw_warning, saw_prompt, saw_result;
} LegacyFixture;

static gboolean drive_legacy_backup(gpointer data)
{
    LegacyFixture *fx = data;
    GtkDialog *d = dialog_named("Reveal recovery words?");
    if (d && !fx->saw_warning) {
        fx->saw_warning = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Unlock recovery words");
    if (d && !fx->saw_prompt) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        fx->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Back up legacy wallet offline");
    if (d && !fx->saw_result) {
        const char *path = label_prefix(GTK_WIDGET(d), "Wallet file: ");
        g_assert_nonnull(path);
        g_assert_true(g_str_has_suffix(path, fx->file));
        GtkWidget *toggle = find_type(GTK_WIDGET(d), GTK_TYPE_TOGGLE_BUTTON, "Show legacy HD seed");
        if (fx->seed) {
            g_assert_nonnull(toggle);
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_LABEL, fx->seed));
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(toggle), TRUE);
            GtkWidget *secret = find_type(GTK_WIDGET(d), GTK_TYPE_LABEL, fx->seed);
            g_assert_nonnull(secret);
            g_assert_false(gtk_label_get_selectable(GTK_LABEL(secret)));
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "Copy"));
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(toggle), FALSE);
            g_assert_null(find_type(GTK_WIDGET(d), GTK_TYPE_LABEL, fx->seed));
        } else g_assert_null(toggle);
        fx->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static void exercise_legacy_backup(Test *test)
{
    GtkWidget *backup = find_type(test->toolbar, GTK_TYPE_BUTTON, "Recovery _words");
    g_assert_nonnull(backup);
    char seed[SCRUPLE_BACKUP_SEED_HEX];
    memset(seed, 'b', sizeof seed - 1);
    seed[sizeof seed - 1] = 0;
    for (int hd = 0; hd <= 1; ++hd) {
        char *path = g_build_filename(test->directory, hd ? "backup-hd-fixture.json" : "backup-old-fixture.json", NULL);
        char *payload = hd ? g_strdup_printf("{\"master_seed_hex\":\"%s\",\"keys\":[]}", seed) :
                             g_strdup("{\"keys\":[]}");
        XslWalletBytes file = {0};
        g_assert_true(xsl_wallet_make_envelope(xsl_wallet_span(payload, strlen(payload)), PASSWORD, &file));
        xsl_wallet_crypto_wipe(payload, strlen(payload));
        g_free(payload);
        g_assert_cmpint(xsl_wallet_file_create_atomic_0600(path, file.data, file.size), ==, XSL_WALLET_FILE_OK);
        switch_fixture(test, SWITCH_VALID, path, path);
        LegacyFixture fx = {.file = path, .seed = hd ? seed : NULL};
        guint tick = g_timeout_add(40, drive_legacy_backup, &fx);
        guint watchdog = g_timeout_add_seconds(35, timeout, test);
        gtk_button_clicked(GTK_BUTTON(backup));
        while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
        g_source_remove(tick);
        g_source_remove(watchdog);
        g_assert_true(fx.saw_warning && fx.saw_prompt && fx.saw_result);
        char *after;
        gsize size;
        g_assert_true(g_file_get_contents(path, &after, &size, NULL));
        g_assert_cmpuint(size, ==, file.size);
        g_assert_true(!memcmp(after, file.data, size));
        xsl_wallet_bytes_wipe(file);
        g_free(after);
        switch_fixture(test, SWITCH_VALID, test->path, test->path);
        char *lock = g_strconcat(path, ".lock", NULL);
        g_assert_cmpint(g_unlink(lock), ==, 0);
        g_assert_cmpint(g_unlink(path), ==, 0);
        g_free(lock);
        g_free(path);
    }
    xsl_wallet_crypto_wipe(seed, sizeof seed);
}

static void exercise_lock_action(Test *test)
{
    GtkWidget *lock = find_type(test->toolbar, GTK_TYPE_BUTTON, "_Lock wallet");
    GtkWidget *receive = find_type(test->toolbar, GTK_TYPE_BUTTON, "_New receive address");
    g_assert_nonnull(lock);
    g_assert_true(gtk_widget_is_sensitive(lock));
    g_assert_true(gtk_widget_is_sensitive(receive));
    char *before, *after;
    gsize n, m;
    g_assert_true(g_file_get_contents(test->path, &before, &n, NULL));
    require_lock(test->path, XSL_WALLET_LOCK_BUSY);
    gtk_button_clicked(GTK_BUTTON(lock));
    char *name = g_filename_display_basename(test->path);
    char *locked = g_strdup_printf("Locked wallet: %s", name);
    g_assert_nonnull(find_type(test->toolbar, GTK_TYPE_LABEL, locked));
    g_free(locked);
    g_free(name);
    g_assert_false(gtk_widget_is_sensitive(lock));
    g_assert_false(gtk_widget_is_sensitive(receive));
    require_lock(test->path, XSL_WALLET_LOCK_OK);
    switch_fixture(test, SWITCH_VALID, test->path, test->path);
    require_lock(test->path, XSL_WALLET_LOCK_BUSY);
    g_assert_true(g_file_get_contents(test->path, &after, &m, NULL));
    g_assert_cmpuint(n, ==, m);
    g_assert_true(!memcmp(before, after, n));
    g_free(before);
    g_free(after);
}

static void exercise_recovery_lock(Test *test)
{
    char *former = test->path;
    test->path = g_build_filename(test->directory, "restored-fixture.json", NULL);
    for (test->action = RECOVER_LOCKED; test->action <= RESCAN_LOCKED; ++test->action) {
        const gboolean recovering = test->action == RECOVER_LOCKED;
        if (!recovering && !test->miner) break;
        test->saw_chooser = test->saw_prompt = test->saw_result = FALSE;
        GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON,
                                      recovering ? "_Recover wallet" : "_Rescan wallet");
        g_assert_nonnull(button);
        guint tick = g_timeout_add(40, handle_dialog, test);
        guint watchdog = g_timeout_add_seconds(35, timeout, test);
        gtk_button_clicked(GTK_BUTTON(button));
        while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
        g_source_remove(tick);
        g_source_remove(watchdog);
        g_assert_cmpint(test->saw_chooser, ==, recovering);
        g_assert_true(test->saw_prompt);
        g_assert_true(test->saw_result);
        require_selection(test, test->path);
        require_lock(test->path, XSL_WALLET_LOCK_BUSY);
        require_lock(former, XSL_WALLET_LOCK_OK);
    }
    switch_fixture(test, SWITCH_VALID, former, former);
    require_lock(test->path, XSL_WALLET_LOCK_OK);
    char *lock = g_strconcat(test->path, ".lock", NULL);
    g_assert_cmpint(g_unlink(lock), ==, 0);
    g_assert_cmpint(g_unlink(test->path), ==, 0);
    g_free(lock);
    g_free(test->path);
    test->path = former;
}

typedef struct {
    const char *choice, *result;
    gboolean cancel, prompt, saw_list, saw_prompt, saw_result;
} CatalogFixture;

static gboolean drive_catalog(gpointer data)
{
    CatalogFixture *f = data;
    GtkDialog *d = dialog_named("Discovered wallets");
    if (d && !f->saw_list) {
        GtkWidget *list = find_type(GTK_WIDGET(d), GTK_TYPE_COMBO_BOX_TEXT, NULL);
        g_assert_nonnull(list);
        GtkTreeModel *model = gtk_combo_box_get_model(GTK_COMBO_BOX(list));
        GtkTreeIter iter;
        g_assert_true(gtk_tree_model_get_iter_first(model, &iter));
        unsigned count = 0, choices = 0;
        int pick = -1;
        do {
            char *label = NULL;
            gtk_tree_model_get(model, &iter, 0, &label, -1);
            if (!g_strcmp0(label, f->choice)) { pick = (int)count; ++choices; }
            g_assert_true(g_str_has_prefix(label, "alpha ") || g_str_has_prefix(label, "wallet ") ||
                          g_str_has_prefix(label, "Zebra "));
            g_free(label);
            ++count;
        } while (gtk_tree_model_iter_next(model, &iter));
        g_assert_cmpuint(count, ==, 3);
        g_assert_cmpuint(choices, ==, 1);
        f->saw_list = TRUE;
        if (f->cancel) gtk_dialog_response(d, GTK_RESPONSE_CANCEL);
        else {
            gtk_combo_box_set_active(GTK_COMBO_BOX(list), pick);
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        }
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Open Scruple wallet");
    if (d && !f->saw_prompt) {
        g_assert_true(f->prompt);
        GtkWidget *p = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(p);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(p)));
        gtk_entry_set_text(GTK_ENTRY(p), PASSWORD);
        f->saw_prompt = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named(f->result);
    if (d && f->saw_list && !f->saw_result && !f->cancel) {
        f->saw_result = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static void exercise_catalog(Test *test)
{
    char *dir = g_build_filename(test->directory, "wallets", NULL);
    g_assert_cmpint(g_mkdir(dir, 0700), ==, 0);
    char *alpha = g_build_filename(dir, "alpha.json", NULL);
    char *zebra = g_build_filename(dir, "Zebra.json", NULL);
    const char *const paths[] = {alpha, zebra};
    char *before[2];
    gsize lengths[2];
    for (unsigned i = 0; i < G_N_ELEMENTS(paths); ++i) {
        XslWalletReceive receive;
        char phrase[XSL_BIP39_PHRASE_MAX];
        g_assert_cmpint(scruple_gui_wallet_create(paths[i], i ? PASSWORD : NULL, phrase, &receive),
                        ==, XSL_WALLET_CREATE_OK);
        xsl_wallet_crypto_wipe(phrase, sizeof phrase);
        g_assert_true(g_file_get_contents(paths[i], &before[i], &lengths[i], NULL));
    }
    GtkWidget *browse = find_type(test->toolbar, GTK_TYPE_BUTTON, "_Browse wallets");
    g_assert_nonnull(browse);
    CatalogFixture steps[] = {
        {.choice = "alpha [unencrypted]", .cancel = TRUE},
        {.choice = "Zebra [encrypted]", .result = "Encrypted wallet opened", .prompt = TRUE},
        {.choice = "alpha [unencrypted]", .result = "Unencrypted wallet opened"},
        {.choice = "wallet [encrypted]", .result = "Encrypted wallet opened", .prompt = TRUE},
    };
    const char *const expected[] = {test->path, zebra, alpha, test->path};
    const size_t locked[] = {2, 1, 0, 2};
    for (size_t i = 0; i < G_N_ELEMENTS(steps); ++i) {
        CatalogFixture *step = &steps[i];
        guint tick = g_timeout_add(40, drive_catalog, step);
        guint watchdog = g_timeout_add_seconds(20, timeout, test);
        gtk_button_clicked(GTK_BUTTON(browse));
        while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
        g_source_remove(tick);
        g_source_remove(watchdog);
        g_assert_true(step->saw_list);
        g_assert_cmpint(step->saw_prompt, ==, step->prompt);
        g_assert_cmpint(step->saw_result, ==, !step->cancel);
        char *basename = g_filename_display_basename(expected[i]);
        char *label = g_strdup_printf("Selected wallet: %s (%s)", basename,
                                       i == 2 ? "unencrypted" : "encrypted");
        g_assert_nonnull(find_type(test->toolbar, GTK_TYPE_LABEL, label));
        g_free(label);
        g_free(basename);
        for (size_t j = 0; j < G_N_ELEMENTS(paths); ++j)
            require_lock(paths[j], j == locked[i] ? XSL_WALLET_LOCK_BUSY : XSL_WALLET_LOCK_OK);
        require_lock(test->path, locked[i] == 2 ? XSL_WALLET_LOCK_BUSY : XSL_WALLET_LOCK_OK);
    }
    for (size_t i = 0; i < G_N_ELEMENTS(paths); ++i) {
        char *after;
        gsize len;
        g_assert_true(g_file_get_contents(paths[i], &after, &len, NULL));
        g_assert_cmpuint(len, ==, lengths[i]);
        g_assert_cmpint(memcmp(before[i], after, len), ==, 0);
        g_free(after);
        g_free(before[i]);
        char *sidecar = g_strconcat(paths[i], ".lock", NULL);
        g_assert_cmpint(g_unlink(sidecar), ==, 0);
        g_assert_cmpint(g_unlink(paths[i]), ==, 0);
        g_free(sidecar);
    }
    g_assert_cmpint(g_rmdir(dir), ==, 0);
    g_free(dir);
    g_free(alpha);
    g_free(zebra);
}

typedef struct {
    Test fixture;
    gboolean cancel, saw_entropy, rejected;
} ByoeFixture;

static gboolean drive_byoe(gpointer data)
{
    ByoeFixture *f = data;
    GtkDialog *d = dialog_named("Custom wallet entropy");
    if (!d) return handle_dialog(&f->fixture);
    if (f->cancel) {
        f->saw_entropy = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_CANCEL);
        return G_SOURCE_CONTINUE;
    }
    GtkWidget *combo = find_type(GTK_WIDGET(d), GTK_TYPE_COMBO_BOX_TEXT, NULL);
    g_assert_nonnull(combo);
    GtkWidget *mix = find_type(GTK_WIDGET(d), GTK_TYPE_CHECK_BUTTON,
                              "Mix with OS randomness (recommended)");
    g_assert_nonnull(mix);
    if (!f->saw_entropy) {
        g_assert_true(gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(mix)));
        GtkWidget *dice = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Dice rolls: 1–6");
        g_assert_nonnull(dice);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(dice)));
        gtk_entry_set_text(GTK_ENTRY(dice), "11111");
        gtk_combo_box_set_active(GTK_COMBO_BOX(combo), 2);
        GtkWidget *hex = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "64 hexadecimal characters");
        g_assert_nonnull(hex);
        g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(hex)), ==, "");
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(mix), FALSE);
        gtk_entry_set_text(GTK_ENTRY(hex), "f");
        f->saw_entropy = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    } else if (!f->rejected) {
        g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Invalid or oversized input"));
        g_assert_false(g_file_test(f->fixture.path, G_FILE_TEST_EXISTS));
        GtkWidget *hex = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "64 hexadecimal characters");
        g_assert_nonnull(hex);
        gtk_entry_set_text(GTK_ENTRY(hex),
            "0000000000000000000000000000000000000000000000000000000000000000");
        f->rejected = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
    }
    return G_SOURCE_CONTINUE;
}

static void exercise_byoe(Test *test)
{
    char *target = g_build_filename(test->directory, "entropy-fixture.json", NULL);
    GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, "Create with custom _entropy");
    g_assert_nonnull(button);
    for (unsigned i = 0; i < 2; ++i) {
        ByoeFixture f = {.fixture = *test, .cancel = i == 0};
        f.fixture.path = target;
        f.fixture.action = CREATE;
        f.fixture.saw_chooser = f.fixture.saw_prompt = f.fixture.saw_backup = f.fixture.saw_result = FALSE;
        guint tick = g_timeout_add(40, drive_byoe, &f);
        guint watchdog = g_timeout_add_seconds(25, timeout, &f.fixture);
        gtk_button_clicked(GTK_BUTTON(button));
        g_source_remove(tick);
        g_source_remove(watchdog);
        g_assert_true(f.saw_entropy);
        g_assert_true(f.fixture.saw_chooser);
        g_assert_true(f.fixture.saw_prompt);
        if (f.cancel) {
            g_assert_false(f.fixture.saw_backup);
            g_assert_false(g_file_test(target, G_FILE_TEST_EXISTS));
            char *sidecar = g_strconcat(target, ".lock", NULL);
            g_assert_false(g_file_test(sidecar, G_FILE_TEST_EXISTS));
            g_free(sidecar);
            require_selection(test, test->path);
        } else {
            g_assert_true(f.rejected);
            g_assert_true(f.fixture.saw_backup);
            g_assert_true(f.fixture.saw_result);
            g_assert_cmpstr(f.fixture.words, ==,
                "abandon abandon abandon abandon abandon abandon abandon abandon "
                "abandon abandon abandon abandon abandon abandon abandon abandon "
                "abandon abandon abandon abandon abandon abandon abandon art");
            xsl_wallet_crypto_wipe(f.fixture.words, sizeof f.fixture.words);
            require_selection(test, target);
            require_lock(target, XSL_WALLET_LOCK_BUSY);
        }
    }
    switch_fixture(test, SWITCH_VALID, test->path, test->path);
    require_lock(target, XSL_WALLET_LOCK_OK);
    char *sidecar = g_strconcat(target, ".lock", NULL);
    g_assert_cmpint(g_unlink(sidecar), ==, 0);
    g_assert_cmpint(g_unlink(target), ==, 0);
    g_free(sidecar);
    g_free(target);
}

typedef enum { READ_COINS, CANCEL_FREEZE, WRONG_FREEZE, FREEZE_COIN, UNFREEZE_COIN,
               CANCEL_LABEL, SAVE_LABEL, REMOVE_LABEL, READ_EMPTY_LABEL, QUOTE_COINS, SWEEP_COINS, REVIEW_CANCEL_COINS, REVIEW_SWEEP_COINS } CoinAction;

static const char coin_label_fixture[] = "Devnet 備考";

typedef struct {
    unsigned rows;
    const char *state, *confirmations, *recipient;
    CoinAction action;
    gboolean prompted, displayed, reviewed, result;
} CoinsFixture;

static gboolean is_coin_review(CoinAction action)
{
    return action == REVIEW_CANCEL_COINS || action == REVIEW_SWEEP_COINS;
}

static gboolean drive_coins(gpointer data)
{
    CoinsFixture *f = data;
    const gboolean label_action = f->action >= CANCEL_LABEL && f->action <= REMOVE_LABEL;
    const gboolean cancelled = f->action == CANCEL_FREEZE || f->action == CANCEL_LABEL;
    const gboolean preview = f->action == QUOTE_COINS || f->action == SWEEP_COINS;
    const gboolean sweep_review = f->action == REVIEW_SWEEP_COINS;
    const gboolean review = is_coin_review(f->action);
    GtkDialog *d = dialog_named("Read wallet coins");
    if (d && !f->prompted) {
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Passphrase");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), PASSWORD);
        f->prompted = TRUE;
        gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        return G_SOURCE_CONTINUE;
    }
    d = dialog_named("Coins");
    if (d && !f->displayed) {
        GtkWidget *grid = find_type(GTK_WIDGET(d), GTK_TYPE_TREE_VIEW, NULL);
        g_assert_nonnull(grid);
        GtkTreeModel *model = gtk_tree_view_get_model(GTK_TREE_VIEW(grid));
        g_assert_cmpint(gtk_tree_model_iter_n_children(model, NULL), ==, (int)f->rows);
        if (f->rows) {
            GtkTreeIter i;
            char *point = NULL, *state = NULL, *amount = NULL, *confs = NULL, *txid = NULL, *name = NULL;
            g_assert_true(gtk_tree_model_get_iter_first(model, &i));
            gtk_tree_model_get(model, &i, 0, &point, 1, &state, 2, &amount, 3, &confs, 4, &name, 5, &txid, -1);
            if (f->action == REMOVE_LABEL) g_assert_cmpstr(name, ==, coin_label_fixture);
            if (f->action == SAVE_LABEL || f->action == READ_EMPTY_LABEL) g_assert_cmpstr(name, ==, "");
            g_free(name);
            g_assert_cmpstr(point, ==, "1:0:0");
            g_assert_cmpstr(state, ==, f->state);
            g_assert_cmpstr(amount, ==, "1.00000000");
            g_assert_cmpstr(confs, ==, f->confirmations);
            g_assert_cmpuint(strlen(txid), ==, 64);
            g_free(point);
            g_free(state);
            g_free(amount);
            g_free(confs);
            g_free(txid);
        }
        f->displayed = TRUE;
        GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(grid));
        gtk_tree_selection_unselect_all(sel);
        GtkWidget *edit = gtk_dialog_get_widget_for_response(d,
            review ? GTK_RESPONSE_REJECT : preview ? GTK_RESPONSE_OK : label_action ? GTK_RESPONSE_YES : GTK_RESPONSE_APPLY);
        g_assert_nonnull(edit);
        g_assert_false(gtk_widget_get_sensitive(edit));
        if (f->action == READ_COINS || f->action == READ_EMPTY_LABEL) {
            if (f->rows && strcmp(f->state, "Spendable")) {
                GtkTreePath *path = gtk_tree_path_new_first();
                gtk_tree_selection_select_path(sel, path);
                gtk_tree_path_free(path);
                g_assert_false(gtk_widget_get_sensitive(gtk_dialog_get_widget_for_response(d, GTK_RESPONSE_OK)));
            }
            gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
        }
        else {
            GtkTreePath *path = gtk_tree_path_new_first();
            gtk_tree_selection_select_path(sel, path);
            gtk_tree_path_free(path);
            g_assert_true(gtk_widget_get_sensitive(edit));
            g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(edit)), ==,
                review ? "_Review selected devnet payment" : preview ? "_Preview with selected coins" :
                label_action ? "Edit coin _label" : f->action == UNFREEZE_COIN ?
                    "_Unfreeze selected coin" : "_Freeze selected coin");
            gtk_button_clicked(GTK_BUTTON(edit));
        }
    }
    d = dialog_named(review ? "Review with selected devnet coins" : preview ? "Preview with selected coins" :
                     label_action ? "Edit coin label" :
                     f->action == UNFREEZE_COIN ? "Confirm coin unfreeze" : "Confirm coin freeze");
    if (d && !f->reviewed) {
        if (preview || review) {
            GtkWidget *recipient = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Recipient (network-specific address)");
            GtkWidget *amount = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Amount (XSL)");
            GtkWidget *max = find_type(GTK_WIDGET(d), GTK_TYPE_CHECK_BUTTON, NULL);
            g_assert_nonnull(recipient);
            g_assert_nonnull(amount);
            g_assert_nonnull(max);
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), "1 selected inputs at local height"));
            gtk_entry_set_text(GTK_ENTRY(recipient), f->recipient);
            gtk_entry_set_text(GTK_ENTRY(amount), "0.1");
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(max), f->action == SWEEP_COINS || sweep_review);
            g_assert_cmpint(gtk_widget_get_sensitive(amount), ==, f->action != SWEEP_COINS && !sweep_review);
            GtkWidget *fee = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Fee rate (grains per byte)");
            g_assert_nonnull(fee);
            if (f->action == SWEEP_COINS) {
                GtkWidget *normal = find_type(GTK_WIDGET(d), GTK_TYPE_BUTTON, "Normal 2 gr/B");
                if (!normal) return G_SOURCE_CONTINUE;
                g_assert_true(gtk_widget_get_sensitive(normal));
                gtk_button_clicked(GTK_BUTTON(normal));
                g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(fee)), ==, "2");
            }
            const char *invalid_fee = "18446744073709551616";
            if (preview && f->action != SWEEP_COINS &&
                strcmp(gtk_entry_get_text(GTK_ENTRY(fee)), invalid_fee)) {
                g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(fee)), ==, "1");
                gtk_entry_set_text(GTK_ENTRY(fee), invalid_fee);
                gtk_dialog_response(d, GTK_RESPONSE_ACCEPT);
                return G_SOURCE_CONTINUE;
            }
            if (preview && f->action != SWEEP_COINS)
                g_assert_nonnull(label_prefix(GTK_WIDGET(d), "Enter a whole-number fee rate"));
            gtk_entry_set_text(GTK_ENTRY(fee), f->action == SWEEP_COINS ? "0" : "　+7 ");
        }
        GtkWidget *pass = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Wallet passphrase (blank if unencrypted)");
        g_assert_nonnull(pass);
        g_assert_false(gtk_entry_get_visibility(GTK_ENTRY(pass)));
        gtk_entry_set_text(GTK_ENTRY(pass), f->action == WRONG_FREEZE ? "wrong" : PASSWORD);
        if (label_action) {
            GtkWidget *entry = find_type(GTK_WIDGET(d), GTK_TYPE_ENTRY, "Coin label");
            g_assert_nonnull(entry);
            if (f->action == REMOVE_LABEL)
                g_assert_cmpstr(gtk_entry_get_text(GTK_ENTRY(entry)), ==, coin_label_fixture);
            gtk_entry_set_text(GTK_ENTRY(entry), f->action == REMOVE_LABEL ? " 	 " : " Devnet 備考 ");
        }
        f->reviewed = TRUE;
        gtk_dialog_response(d, cancelled ? GTK_RESPONSE_CANCEL : GTK_RESPONSE_ACCEPT);
    }
    if (review && f->reviewed && !f->result) {
        d = dialog_named("Confirm private devnet payment");
        if (d) {
            const char *points = label_prefix(GTK_WIDGET(d), "Exact selected inputs");
            g_assert_nonnull(points);
            g_assert_nonnull(strstr(points, "\n1:0:0"));
            const char *quote = label_prefix(GTK_WIDGET(d), "Private devnet only");
            g_assert_nonnull(quote);
            g_assert_nonnull(strstr(quote, "Target fee rate: 7 gr/B"));
            if (sweep_review) {
                g_assert_nonnull(strstr(quote, "Send Max: one recipient"));
                g_assert_nonnull(strstr(quote, "Fee: 0.00002128 XSL (2128 grains)"));
                g_assert_nonnull(strstr(quote, "1 inputs, 1 outputs, 304 bytes"));
                g_assert_nonnull(strstr(quote, "Change: 0.00000000 XSL"));
            } else {
                g_assert_nonnull(strstr(quote, "Fee: 0.00002387 XSL (2387 grains)"));
            }
            GtkWidget *submit = gtk_dialog_get_widget_for_response(d, GTK_RESPONSE_ACCEPT);
            g_assert_false(gtk_widget_get_sensitive(submit));
            f->result = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_CANCEL);
        }
    }
    if (!review && f->reviewed && !cancelled && !f->result) {
        d = dialog_named(NULL);
        if (d) {
            const char *expected = preview ? "Selected-coin preview only" : label_action ? "Coin label saved" :
                                   f->action == FREEZE_COIN ? "Coin frozen" :
                                   f->action == UNFREEZE_COIN ? "Coin unfrozen" : "Coin unchanged";
            g_assert_nonnull(label_prefix(GTK_WIDGET(d), expected));
            if (preview) {
                const char *detail = label_prefix(GTK_WIDGET(d), "Network: devnet");
                g_assert_nonnull(detail);
                g_assert_nonnull(strstr(detail, f->recipient));
                g_assert_nonnull(strstr(detail, "Nothing was signed, reserved, or sent."));
                g_assert_nonnull(strstr(detail, f->action == SWEEP_COINS ?
                    "Target fee rate: 1 gr/B" : "Target fee rate: 7 gr/B"));
                g_assert_nonnull(strstr(detail, f->action == SWEEP_COINS ?
                    "Fee: 0.00000304 XSL" : "Fee: 0.00002387 XSL"));
                g_assert_nonnull(strstr(detail, f->action == SWEEP_COINS ? "1 inputs, 1 outputs, 304 bytes" :
                                                                 "1 inputs, 2 outputs, 341 bytes"));
            }
            f->result = TRUE;
            gtk_dialog_response(d, GTK_RESPONSE_CLOSE);
        }
    }
    return G_SOURCE_CONTINUE;
}

static void exercise_coin_action(Test *test, unsigned rows, const char *state, const char *confs,
                                 CoinAction action)
{
    GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, "_Coins");
    g_assert_nonnull(button);
    char *before, *after;
    gsize a, b;
    g_assert_true(g_file_get_contents(test->path, &before, &a, NULL));
    CoinsFixture f = {.rows = rows, .state = state, .confirmations = confs, .recipient = test->recipient, .action = action};
    guint tick = g_timeout_add(40, drive_coins, &f);
    guint watchdog = g_timeout_add_seconds(25, timeout, test);
    gtk_button_clicked(GTK_BUTTON(button));
    while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
    g_source_remove(tick);
    g_source_remove(watchdog);
    g_assert_true(f.prompted);
    g_assert_true(f.displayed);
    g_assert_true(g_file_get_contents(test->path, &after, &b, NULL));
    g_assert_cmpint(f.reviewed, ==, action != READ_COINS && action != READ_EMPTY_LABEL);
    gboolean saved = action == FREEZE_COIN || action == UNFREEZE_COIN || action == SAVE_LABEL || action == REMOVE_LABEL;
    g_assert_cmpint(f.result, ==, saved || action == WRONG_FREEZE || action == QUOTE_COINS ||
                    action == SWEEP_COINS || is_coin_review(action));
    if (saved)
        g_assert_true(a != b || memcmp(before, after, a));
    else {
        g_assert_cmpuint(a, ==, b);
        g_assert_cmpint(memcmp(before, after, a), ==, 0);
    }
    g_free(before);
    g_free(after);
}

static void exercise_coins(Test *test, unsigned rows, const char *state, const char *confs)
{
    exercise_coin_action(test, rows, state, confs, READ_COINS);
}

static gboolean exercise(gpointer data)
{
    Test *test = data;
    require_selection(test, NULL);
    static const char *const labels[] = {"_Create wallet", "_Open wallet", "_New receive address"};
    for (unsigned i = 0; i < G_N_ELEMENTS(labels); ++i) {
        test->action = (Action)i;
        test->saw_chooser = test->saw_prompt = test->saw_result = FALSE;
        GtkWidget *button = find_type(test->toolbar, GTK_TYPE_BUTTON, labels[i]);
        g_assert_nonnull(button);
        guint tick = g_timeout_add(40, handle_dialog, test);
        guint watchdog = g_timeout_add_seconds(15, timeout, test);
        gtk_button_clicked(GTK_BUTTON(button));
        g_source_remove(tick);
        g_source_remove(watchdog);
        if (i != RECEIVE) g_assert_true(test->saw_chooser);
        if (i == CREATE) g_assert_true(test->saw_backup);
        g_assert_true(test->saw_prompt);
        g_assert_true(test->saw_result);
    }
    exercise_backup(test);
    exercise_selection(test);
    exercise_encryption(test);
    exercise_startup_unlock(test);
    exercise_legacy_backup(test);
    exercise_lock_action(test);
    exercise_recovery_lock(test);
    exercise_byoe(test);
    GtkWidget *send = find_type(test->toolbar, GTK_TYPE_BUTTON, "Send on private _devnet");
    if (test->miner) {
        exercise_catalog(test);
        g_assert_nonnull(send);
        XslWalletReceive source;
        int encrypted;
        g_assert_cmpint(scruple_gui_wallet_open(test->path, PASSWORD, &source, &encrypted), ==, XSL_WALLET_VIEW_OK);
        int network;
        uint8_t version;
        XslHash hash;
        char funding[XSL_ADDRESS_TEXT_MAX];
        g_assert_true(xsl_address_parse(source.address, &network, &version, hash));
        g_assert_true(xsl_address_format_bech32m(XSL_DEVNET, version, hash, funding, sizeof funding));
        memset(hash, 0, sizeof hash);
        hash[0] = 0x71;
        g_assert_true(xsl_address_format_bech32m(XSL_DEVNET, 1, hash, test->recipient, sizeof test->recipient));
        exercise_next(test, NEXT_ZERO);
        exercise_history(test, HISTORY_EMPTY);
        exercise_coins(test, 0, NULL, NULL);
        exercise_reservations(test, RESERVE_EMPTY);
        mine(test, funding);
        exercise_coins(test, 1, "Immature", "1");
        exercise_history(test, HISTORY_MINED);
        exercise_next(test, NEXT_EXHAUSTED);
        mine(test, unrelated);
        exercise_coin_action(test, 1, "Spendable", "2", CANCEL_FREEZE);
        exercise_coin_action(test, 1, "Spendable", "2", WRONG_FREEZE);
        exercise_coin_action(test, 1, "Spendable", "2", FREEZE_COIN);
        exercise_coin_action(test, 1, "Frozen", "2", UNFREEZE_COIN);
        exercise_coin_action(test, 1, "Spendable", "2", CANCEL_LABEL);
        exercise_coin_action(test, 1, "Spendable", "2", SAVE_LABEL);
        exercise_coin_action(test, 1, "Spendable", "2", REMOVE_LABEL);
        exercise_coin_action(test, 1, "Spendable", "2", READ_EMPTY_LABEL);
        exercise_coin_action(test, 1, "Spendable", "2", QUOTE_COINS);
        exercise_coin_action(test, 1, "Spendable", "2", SWEEP_COINS);
        exercise_coin_action(test, 1, "Spendable", "2", REVIEW_CANCEL_COINS);
        exercise_coin_action(test, 1, "Spendable", "2", REVIEW_SWEEP_COINS);
        exercise_coins(test, 1, "Spendable", "2");
        GError *error = NULL;
        g_assert_true(g_file_get_contents(test->path, &test->original, &test->original_size, &error));
        g_assert_no_error(error);
        for (test->action = CANCEL_SEND; test->action <= SEND; ++test->action) {
            test->saw_prompt = test->saw_review = test->saw_result = FALSE;
            guint tick = g_timeout_add(40, handle_dialog, test);
            guint watchdog = g_timeout_add_seconds(35, timeout, test);
            gtk_button_clicked(GTK_BUTTON(send));
            while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
            g_source_remove(tick);
            g_source_remove(watchdog);
            g_assert_true(test->saw_prompt);
            g_assert_true(test->saw_review);
            if (test->action != SEND) unsent(test);
            g_assert_cmpint(test->saw_result, ==, test->action != CANCEL_SEND);
        }
        exercise_history(test, HISTORY_PENDING);
        exercise_reservations(test, RESERVE_HELD);
        exercise_history(test, HISTORY_BROWSE);
        GtkWidget *check = find_type(test->toolbar, GTK_TYPE_BUTTON, "Check devnet _payment");
        g_assert_nonnull(check);
        g_free(test->original);
        g_assert_true(g_file_get_contents(test->path, &test->original, &test->original_size, &error));
        g_assert_no_error(error);
        for (test->action = CHECK_MEMPOOL; test->action <= CHECK_CONFIRMED; ++test->action) {
            if (test->action == CHECK_CONFIRMED) mine(test, unrelated);
            test->saw_prompt = test->saw_result = FALSE;
            guint tick = g_timeout_add(40, handle_dialog, test);
            guint watchdog = g_timeout_add_seconds(35, timeout, test);
            gtk_button_clicked(GTK_BUTTON(check));
            while (!gtk_widget_get_sensitive(test->toolbar)) g_main_context_iteration(NULL, TRUE);
            g_source_remove(tick);
            g_source_remove(watchdog);
            g_assert_true(test->saw_prompt);
            g_assert_true(test->saw_result);
            char *after;
            gsize size;
            g_assert_true(g_file_get_contents(test->path, &after, &size, &error));
            g_assert_no_error(error);
            g_assert_cmpuint(size, ==, test->original_size);
            g_assert_cmpint(memcmp(after, test->original, size), ==, 0);
            g_free(after);
        }
        tx_status(test, "confirmed");
        exercise_history(test, HISTORY_CONFIRMED);
        exercise_reservations(test, RESERVE_HELD);
        g_free(test->original);
        g_print("Rendered GTK private devnet payment: cancel and stale quote did not send; reviewed fee and exact tx confirmed.\n");
    } else {
        g_assert_null(send);
        g_assert_null(find_type(test->toolbar, GTK_TYPE_BUTTON, "Check devnet _payment"));
    }
    gtk_main_quit();
    return G_SOURCE_REMOVE;
}

int main(int argc, char **argv)
{
    gtk_init(&argc, &argv);
    Test test = {0};
    GError *error = NULL;
    g_assert_true(argc == 1 || argc == 3);
    if (argc == 3) {
        test.miner = argv[2];
        g_assert_true(scruple_devnet_start(&test.node, argv[1]));
        test.directory = g_strdup(test.node.directory);
        test.rpc = (XslRpcClient){test.node.endpoint, test.node.cookie, 2500};
        scruple_gui_wallet_rpc(test.node.endpoint, test.node.cookie, test.node.directory);
    } else {
        test.directory = g_dir_make_tmp("scruple-gtk-wallet.XXXXXX", &error);
        g_assert_no_error(error);
    }
    test.path = g_build_filename(test.directory, test.miner ? "wallet.json" : "desktop-fixture.json", NULL);
    GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    test.toolbar = scruple_gui_wallet_toolbar(GTK_WINDOW(window), test.miner != NULL);
    gtk_container_add(GTK_CONTAINER(window), test.toolbar);
    gtk_widget_show_all(window);
    g_idle_add(exercise, &test);
    gtk_main();
    gtk_widget_destroy(window);
    require_lock(test.path, XSL_WALLET_LOCK_OK);
    struct stat st;
    g_assert_cmpint(g_stat(test.path, &st), ==, 0);
    g_assert_cmpuint(st.st_mode & 0777, ==, 0600);
    char *lock = g_strconcat(test.path, ".lock", NULL);
    g_assert_cmpint(g_unlink(lock), ==, 0);
    g_assert_cmpint(g_unlink(test.path), ==, 0);
    scruple_gui_wallet_drain();
    if (test.miner) g_assert_true(scruple_devnet_stop(&test.node));
    else g_assert_cmpint(g_rmdir(test.directory), ==, 0);
    g_free(lock);
    g_free(test.path);
    g_free(test.directory);
    g_print("Rendered GTK wallet create, open and receive dialogs passed.\n");
    return 0;
}
