#include "vault_qr_gtk.h"
#include "multisig_chunks.h"
#include "multisig_final.h"
#include <stdlib.h>
#include <string.h>

enum { RESET = 1, ENTRY_LIMIT = 4096 };
static const XslNetwork networks[] = {XSL_MAINNET, XSL_TESTNET, XSL_DEVNET};
static const char *const names[] = {"mainnet", "testnet", "devnet"};
static unsigned workers;

typedef struct {
    GtkWidget *dialog, *network, *entry, *status;
    XslMsQrAssembler *frames;
    GCancellable *cancel;
    gboolean destroyed, showing_result;
} QrDialog;

typedef struct {
    char *text;
    size_t length;
    gint selected;
    XslMultisigFinalStatus result;
    XslMultisigFinal *vault;
    XslMultisigFinalView view;
} QrJob;

static void free_ui(gpointer data)
{
    QrDialog *ui = data;
    xsl_msqr_assembler_free(ui->frames);
    g_clear_object(&ui->cancel);
    g_free(ui);
}

static void free_job(gpointer data)
{
    QrJob *job = data;
    free(job->text);
    xsl_multisig_final_free(job->vault);
    g_free(job);
}

static void status(QrDialog *ui, const char *text)
{
    gtk_label_set_text(GTK_LABEL(ui->status), text);
}

static void reset(QrDialog *ui)
{
    xsl_msqr_assembler_reset(ui->frames);
    gtk_entry_set_text(GTK_ENTRY(ui->entry), "");
    ui->showing_result = FALSE;
    status(ui, "Paste a final-vault code or one animated QR frame at a time.");
}

static void reset_on_network(GtkComboBox *combo, gpointer data)
{
    (void)combo;
    reset(data);
}

static void entry_changed(GtkEditable *entry, gpointer data)
{
    (void)entry;
    QrDialog *ui = data;
    if (ui->showing_result) {
        ui->showing_result = FALSE;
        status(ui, "Choose Add / verify to review the newly entered code.");
    }
}

static int cancelled(void *data) { return g_cancellable_is_cancelled(data); }

static void verify(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    QrJob *job = data;
    job->result = XSL_MS_FINAL_INVALID;
    if (!cancelled(cancel) && xsl_multisig_final_decode(job->text, job->length, &job->vault))
        job->result = xsl_multisig_final_inspect(job->vault, networks[job->selected],
            NULL, NULL, cancelled, cancel, &job->view);
    g_task_return_boolean(task, TRUE);
}

static void finished(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    QrDialog *ui = data;
    QrJob *job = g_task_get_task_data(G_TASK(result));
    gboolean completed = g_task_propagate_boolean(G_TASK(result), NULL);
    g_clear_object(&ui->cancel);
    if (!ui->destroyed) {
        if (completed && job->result == XSL_MS_FINAL_OK) {
            char *detail = g_strdup_printf(
                "Public final vault (%s)\n%u of %u cosigners · account %u\n%s\nSecurity code: %s\n"
                "Compare the address and code with your cosigners independently. "
                "No pairing session or key ownership was checked; no wallet was changed.",
                names[job->selected], (unsigned)job->vault->threshold, (unsigned)job->vault->count,
                (unsigned)job->vault->account, job->view.identity.address, job->view.identity.security_code);
            status(ui, detail);
            g_free(detail);
            ui->showing_result = TRUE;
        } else if (!completed || job->result == XSL_MS_FINAL_CANCELLED)
            status(ui, "Verification canceled.");
        else if (job->result == XSL_MS_FINAL_WRONG_NETWORK)
            status(ui, "This vault is for a different network.");
        else if (job->result == XSL_MS_FINAL_BAD_CURVE)
            status(ui, "A public SQIsign key in this vault did not validate.");
        else status(ui, "This is not a valid final-vault code.");
        gtk_widget_set_sensitive(ui->entry, TRUE);
        gtk_widget_set_sensitive(ui->network, TRUE);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), GTK_RESPONSE_APPLY, TRUE);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), RESET, TRUE);
    }
    --workers;
}

static void response(GtkDialog *dialog, gint id, gpointer data)
{
    QrDialog *ui = data;
    if (id != GTK_RESPONSE_APPLY && id != RESET) {
        gtk_widget_destroy(GTK_WIDGET(dialog));
        return;
    }
    if (ui->cancel || ui->destroyed) return;
    if (id == RESET) { reset(ui); return; }
    const gint selected = gtk_combo_box_get_active(GTK_COMBO_BOX(ui->network)) - 1;
    if (selected < 0 || selected >= (gint)G_N_ELEMENTS(networks)) {
        status(ui, "Choose the expected network before adding a code.");
        return;
    }
    if (gtk_entry_get_text_length(GTK_ENTRY(ui->entry)) >= ENTRY_LIMIT) {
        status(ui, "This code is too long for one entry. Use its animated QR frames.");
        return;
    }
    gchar *input = g_strdup(gtk_entry_get_text(GTK_ENTRY(ui->entry)));
    g_strstrip(input);
    size_t length = strlen(input);
    XslMsQrProgress progress = {0};
    XslMsQrChunkStatus code;
    if (!g_ascii_strncasecmp(input, "xslms1:v:", 9)) {
        progress.completed = malloc(length + 1);
        progress.length = length;
        if (progress.completed) memcpy(progress.completed, input, length + 1);
        code = progress.completed ? XSL_MSQR_CHUNK_OK : XSL_MSQR_CHUNK_RESOURCE;
    } else code = xsl_msqr_assembler_feed(ui->frames, input, length, &progress);
    g_free(input);
    gtk_entry_set_text(GTK_ENTRY(ui->entry), "");
    if (code != XSL_MSQR_CHUNK_OK) {
        status(ui, code == XSL_MSQR_CHUNK_INTEGRITY ?
            "Transfer checksum did not match. Collect the frames again." :
            code == XSL_MSQR_CHUNK_RESOURCE ? "The transfer exceeds the preview limit." :
            "Enter a valid final-vault code or animated QR frame.");
        return;
    }
    if (!progress.completed) {
        char *detail = g_strdup_printf("Transfer %02X%02X: received %zu of %zu frames.",
            (unsigned)progress.id[0], (unsigned)progress.id[1], progress.received, progress.total);
        status(ui, detail);
        g_free(detail);
        return;
    }
    xsl_msqr_assembler_reset(ui->frames);
    QrJob *job = g_new0(QrJob, 1);
    job->text = progress.completed;
    job->length = progress.length;
    job->selected = selected;
    ui->cancel = g_cancellable_new();
    GTask *task = g_task_new(dialog, ui->cancel, finished, ui);
    g_task_set_task_data(task, job, free_job);
    gtk_widget_set_sensitive(ui->entry, FALSE);
    gtk_widget_set_sensitive(ui->network, FALSE);
    gtk_dialog_set_response_sensitive(dialog, GTK_RESPONSE_APPLY, FALSE);
    gtk_dialog_set_response_sensitive(dialog, RESET, FALSE);
    status(ui, "Verifying the final vault and its public SQIsign keys…");
    ++workers;
    g_task_run_in_thread(task, verify);
    g_object_unref(task);
}

static void destroyed(GtkWidget *widget, gpointer data)
{
    (void)widget;
    QrDialog *ui = data;
    ui->destroyed = TRUE;
    if (ui->cancel) g_cancellable_cancel(ui->cancel);
}

static void open_qr(GtkButton *button, gpointer data)
{
    GtkWindow *parent = data;
    QrDialog *ui = g_new0(QrDialog, 1);
    ui->frames = xsl_msqr_assembler_new();
    if (!ui->frames) { g_free(ui); return; }
    ui->dialog = gtk_dialog_new_with_buttons("Preview final-vault code", parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Close", GTK_RESPONSE_CLOSE, "_Reset transfer", RESET,
        "_Add / verify", GTK_RESPONSE_APPLY, NULL);
    g_object_set_data_full(G_OBJECT(ui->dialog), "vault-qr-state", ui, free_ui);
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(ui->dialog));
    gtk_container_set_border_width(GTK_CONTAINER(content), 12);
    gtk_box_set_spacing(GTK_BOX(content), 8);
    ui->network = gtk_combo_box_text_new();
    gtk_widget_set_name(ui->network, "vault-qr-network");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Choose expected network");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Mainnet");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Testnet");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Devnet");
    gtk_combo_box_set_active(GTK_COMBO_BOX(ui->network),
        g_object_get_data(G_OBJECT(button), "managed-devnet") ? 3 : 0);
    ui->entry = gtk_entry_new();
    gtk_widget_set_name(ui->entry, "vault-qr-code");
    gtk_entry_set_placeholder_text(GTK_ENTRY(ui->entry), "Public xslms1:v: code or xslms1:c: frame");
    gtk_entry_set_width_chars(GTK_ENTRY(ui->entry), 54);
    gtk_entry_set_max_length(GTK_ENTRY(ui->entry), ENTRY_LIMIT);
    ui->status = gtk_label_new(NULL);
    gtk_widget_set_name(ui->status, "vault-qr-result");
    gtk_label_set_line_wrap(GTK_LABEL(ui->status), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(ui->status), 74);
    gtk_label_set_selectable(GTK_LABEL(ui->status), TRUE);
    gtk_box_pack_start(GTK_BOX(content), ui->network, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui->entry, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui->status, FALSE, FALSE, 0);
    reset(ui);
    g_signal_connect(ui->network, "changed", G_CALLBACK(reset_on_network), ui);
    g_signal_connect(ui->entry, "changed", G_CALLBACK(entry_changed), ui);
    g_signal_connect(ui->dialog, "response", G_CALLBACK(response), ui);
    g_signal_connect(ui->dialog, "destroy", G_CALLBACK(destroyed), ui);
    gtk_widget_show_all(ui->dialog);
}

GtkWidget *scruple_gui_vault_qr_button(GtkWindow *parent, gboolean managed_devnet)
{
    GtkWidget *button = gtk_button_new_with_label("Preview vault code…");
    if (managed_devnet) g_object_set_data(G_OBJECT(button), "managed-devnet", GINT_TO_POINTER(1));
    g_signal_connect(button, "clicked", G_CALLBACK(open_qr), parent);
    return button;
}

void scruple_gui_vault_qr_drain(void)
{
    while (workers) g_main_context_iteration(NULL, TRUE);
}
