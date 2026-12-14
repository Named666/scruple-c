#include "vault_cosign_gtk.h"
#include "address.h"
#include "sqi_verify_ref.h"
#include "wallet_cosign_inspect.h"

#include <inttypes.h>
#include <string.h>

enum { CODE_CAP = 2 * 1024 * 1024 };

typedef struct {
    const ScrupleDevnet *node;
    GtkWidget *dialog, *input, *review, *summary;
    GCancellable *cancel;
    gboolean destroyed;
} Dialog;

typedef struct {
    char *code, *endpoint, *cookie;
} ReadRequest;

static void release_request(gpointer data)
{
    ReadRequest *r = data;
    g_free(r->code);
    g_free(r->endpoint);
    g_free(r->cookie);
    g_free(r);
}

static int is_cancelled(void *state)
{
    return g_cancellable_is_cancelled(state);
}

static void append_hash(GString *text, const XslHash hash)
{
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) g_string_append_printf(text, "%02x", (unsigned)hash[i]);
}

static char *summary(const XslCosignInspection *r)
{
    GString *text = g_string_new("Transaction ID: ");
    append_hash(text, r->transaction.txid);
    g_string_append(text, "\nSigning digest: ");
    append_hash(text, r->transaction.digest);
    g_string_append_printf(text, "\nFee: %" PRIu64 " grains\nEstimated signed size: %zu bytes"
        "\nComplete authorizations: %zu of %zu\n\nRequested outputs (no change inferred):",
        r->transaction.amounts.fee, r->transaction.amounts.final_bytes,
        r->transaction.complete_authorizations, r->transaction.authorizations);
    for (size_t i = 0; i < r->output_count; ++i) {
        char address[XSL_ADDRESS_TEXT_MAX];
        const XslOutput *out = &r->outputs[i];
        if (!xsl_address_format_bech32m(XSL_DEVNET, out->version, out->address, address, sizeof address)) {
            g_string_free(text, TRUE);
            return g_strdup("Could not format a requested devnet output.");
        }
        g_string_append_printf(text, "\n%zu. %" PRIu64 " grains to %s",i + 1,out->amount,address);
    }
    g_string_append_printf(text, "\n\nChecked private devnet tip: height %" PRIu64 "\n", r->checked_tip.height);
    append_hash(text, r->checked_tip.hash);
    g_string_append(text, "\nInputs matched the active chain at that tip. Pending spends were not checked. "
                          "This review does not authorize signing or broadcast.");
    return g_string_free(text, FALSE);
}

static const char *message(XslCosignInspectionStatus status)
{
    if (status.review == XSL_COSIGN_REVIEW_INVALID)
        return "Invalid request or wrong network. Use one complete private devnet cosign code.";
    if (status.review != XSL_COSIGN_REVIEW_OK) return "Could not verify this request.";
    switch (status.anchor) {
    case XSL_COSIGN_ANCHOR_IMMATURE: return "A coinbase input is not yet mature.";
    case XSL_COSIGN_ANCHOR_MISSING: return "An input is absent or spent on the active chain.";
    case XSL_COSIGN_ANCHOR_MISMATCH: return "An input does not match the node's active-chain record.";
    case XSL_COSIGN_ANCHOR_STALE: return "The active tip changed during review. Review again.";
    case XSL_COSIGN_ANCHOR_LIMIT: return "Too many active-chain records to check this request.";
    default: return "Could not verify inputs on the authenticated private devnet.";
    }
}

static void read_request(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    const ReadRequest *r = data;
    const XslRpcClient config = {r->endpoint, r->cookie, 3000};
    XslRpcPin *pin = NULL;
    char *text;
    if (xsl_rpc_pin(&config, &pin) == XSL_RPC_CALL_OK) {
        XslCosignInspection result;
        XslCosignInspectionStatus status = xsl_wallet_cosign_inspect(pin, r->code, strlen(r->code),
                xsl_verify_signature_reference, NULL, is_cancelled, cancel, &result);
        xsl_rpc_unpin(pin);
        text = status.review == XSL_COSIGN_REVIEW_OK && status.anchor == XSL_COSIGN_ANCHOR_OK
            ? summary(&result) : g_strdup(message(status));
    } else text = g_strdup("Could not authenticate the managed private devnet.");
    g_task_return_pointer(task, text, g_free);
}

static void finished(GObject *source, GAsyncResult *result, gpointer unused)
{
    (void)unused;
    Dialog *ui = g_object_get_data(source, "scruple-cosign");
    char *text = g_task_propagate_pointer(G_TASK(result), NULL);
    g_clear_object(&ui->cancel);
    if (!ui->destroyed) {
        gtk_widget_set_sensitive(ui->review, TRUE);
        gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input), TRUE);
        gtk_label_set_text(GTK_LABEL(ui->summary), text ? text : "Review cancelled.");
    }
    g_free(text);
}

static void destroyed(GtkWidget *dialog, Dialog *ui)
{
    (void)dialog;
    ui->destroyed = TRUE;
    if (ui->cancel) g_cancellable_cancel(ui->cancel);
}

static void changed(GtkTextBuffer *buffer, Dialog *ui)
{
    (void)buffer;
    gtk_label_set_text(GTK_LABEL(ui->summary), "");
}

static void bound_paste(GtkTextBuffer *buffer, GtkTextIter *where, gchar *text, gint len, Dialog *ui)
{
    (void)where;
    gboolean valid = len >= 0 && len <= CODE_CAP - gtk_text_buffer_get_char_count(buffer);
    for (gint i = 0; valid && i < len; ++i)
        valid = (guchar)text[i] < 128 && text[i] != '\0';
    if (!valid) {
        g_signal_stop_emission_by_name(buffer, "insert-text");
        gtk_label_set_text(GTK_LABEL(ui->summary), "Paste one complete ASCII cosign code within the size limit.");
    }
}

static void inspect(GtkButton *button, Dialog *ui)
{
    (void)button;
    if (ui->cancel || ui->destroyed) return;
    if (ui->node->pid <= 0 || !ui->node->endpoint[0] || !ui->node->cookie[0]) {
        gtk_label_set_text(GTK_LABEL(ui->summary), "The managed private devnet is not available.");
        return;
    }
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->input));
    GtkTextIter begin, end;
    gtk_text_buffer_get_bounds(buffer, &begin, &end);
    char *code = g_strstrip(gtk_text_buffer_get_text(buffer, &begin, &end, TRUE));
    if (!*code) {
        gtk_label_set_text(GTK_LABEL(ui->summary), "Paste a cosign request first.");
        g_free(code);
        return;
    }
    ReadRequest *r = g_new0(ReadRequest, 1);
    *r = (ReadRequest){code, g_strdup(ui->node->endpoint), g_strdup(ui->node->cookie)};
    ui->cancel = g_cancellable_new();
    gtk_widget_set_sensitive(ui->review, FALSE);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ui->input), FALSE);
    gtk_label_set_text(GTK_LABEL(ui->summary), "Checking request and active-chain inputs…");
    GTask *task = g_task_new(ui->dialog, ui->cancel, finished, NULL);
    g_task_set_task_data(task, r, release_request);
    g_task_run_in_thread(task, read_request);
    g_object_unref(task);
}

static void open_dialog(GtkButton *button, const ScrupleDevnet *node)
{
    GtkWindow *parent = GTK_WINDOW(gtk_widget_get_toplevel(GTK_WIDGET(button)));
    GtkWidget *dialog = gtk_dialog_new_with_buttons("Review vault spend", parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "_Close", GTK_RESPONSE_CLOSE, NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 710, 560);
    Dialog *ui = g_new0(Dialog, 1);
    ui->node = node;
    ui->dialog = dialog;
    g_object_set_data_full(G_OBJECT(dialog), "scruple-cosign", ui, g_free);
    g_signal_connect(dialog, "destroy", G_CALLBACK(destroyed), ui);
    g_signal_connect_swapped(dialog, "response", G_CALLBACK(gtk_widget_destroy), dialog);

    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_set_spacing(GTK_BOX(box), 8);
    GtkWidget *hint = gtk_label_new("Paste one complete cosign request. This is read-only and uses only the managed private devnet.");
    gtk_label_set_line_wrap(GTK_LABEL(hint), TRUE);
    gtk_label_set_xalign(GTK_LABEL(hint), 0);
    gtk_box_pack_start(GTK_BOX(box), hint, FALSE, FALSE, 0);

    GtkWidget *input_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_widget_set_size_request(input_scroll, -1, 96);
    ui->input = gtk_text_view_new();
    gtk_widget_set_name(ui->input, "cosign-code");
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(ui->input), GTK_WRAP_CHAR);
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ui->input));
    g_signal_connect(buffer, "insert-text", G_CALLBACK(bound_paste), ui);
    g_signal_connect(buffer, "changed", G_CALLBACK(changed), ui);
    gtk_container_add(GTK_CONTAINER(input_scroll), ui->input);
    gtk_box_pack_start(GTK_BOX(box), input_scroll, FALSE, TRUE, 0);

    ui->review = gtk_button_new_with_mnemonic("_Review request");
    gtk_widget_set_name(ui->review, "cosign-review");
    g_signal_connect(ui->review, "clicked", G_CALLBACK(inspect), ui);
    gtk_box_pack_start(GTK_BOX(box), ui->review, FALSE, FALSE, 0);

    GtkWidget *out_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(out_scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    ui->summary = gtk_label_new("");
    gtk_widget_set_name(ui->summary, "cosign-summary");
    gtk_label_set_line_wrap(GTK_LABEL(ui->summary), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(ui->summary), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(ui->summary), TRUE);
    gtk_label_set_xalign(GTK_LABEL(ui->summary), 0);
    gtk_label_set_yalign(GTK_LABEL(ui->summary), 0);
    gtk_container_add(GTK_CONTAINER(out_scroll), ui->summary);
    gtk_box_pack_start(GTK_BOX(box), out_scroll, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);
}

GtkWidget *scruple_gui_vault_cosign_button(const ScrupleDevnet *node)
{
    GtkWidget *button = gtk_button_new_with_mnemonic("Review _vault spend");
    gtk_widget_set_name(button, "vault-cosign-open");
    g_signal_connect(button, "clicked", G_CALLBACK(open_dialog), (gpointer)node);
    return button;
}
