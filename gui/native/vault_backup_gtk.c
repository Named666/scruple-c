#include "vault_backup_gtk.h"
#include "vault_backup_file.h"

enum { RESTORE = 1 };

typedef struct {
    GtkWidget *dialog, *network, *chooser, *status;
    GCancellable *cancel;
    GtkWindow *host;
    ScrupleVaultRestore restore;
    XslBackupRecord *record;
    gboolean destroyed, reviewing;
    unsigned long generation;
} PreviewDialog;

typedef struct {
    gchar *path;
    XslNetwork network;
    XslBackupRecord *record;
    ScrupleVaultFileResult result;
} PreviewJob;

typedef struct {
    GtkWindow *parent;
    gboolean managed_devnet;
    ScrupleVaultRestore restore;
} PreviewOwner;

static unsigned active_workers;

static void destroy_job(gpointer opaque)
{
    PreviewJob *job = opaque;
    g_free(job->path);
    xsl_multisig_backup_record_free(job->record);
    g_free(job);
}

static void release_preview(PreviewDialog *ui)
{
    ++ui->generation;
    xsl_multisig_backup_record_free(ui->record);
    ui->record = NULL;
    if (!ui->destroyed && ui->restore)
        gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), RESTORE, FALSE);
}

static void destroy_preview(gpointer opaque)
{
    PreviewDialog *ui = opaque;
    xsl_multisig_backup_record_free(ui->record);
    g_free(ui);
}

static int cancelled(void *opaque)
{
    return g_cancellable_is_cancelled(opaque);
}

static void work(GTask *task, gpointer source, gpointer opaque, GCancellable *cancel)
{
    (void)source;
    PreviewJob *job = opaque;
    job->result = scruple_vault_backup_record_file(job->path, job->network, cancelled, cancel, &job->record);
    g_task_return_boolean(task, TRUE);
}

static const char *failure(ScrupleVaultFileResult result)
{
    switch (result) {
    case SCRUPLE_VAULT_FILE_CHANGED: return "The selected file changed while it was being read. Choose it again.";
    case SCRUPLE_VAULT_FILE_TOO_LARGE: return "The backup is larger than 40 MiB.";
    case SCRUPLE_VAULT_FILE_INVALID: return "This is not a valid public vault backup for the selected network.";
    case SCRUPLE_VAULT_FILE_CANCELLED: return "Verification canceled.";
    default: return "Could not read the selected regular file. Links are not accepted.";
    }
}

static void complete(GObject *source, GAsyncResult *result, gpointer opaque)
{
    (void)source;
    PreviewDialog *ui = opaque;
    PreviewJob *job = g_task_get_task_data(G_TASK(result));
    gboolean finished = g_task_propagate_boolean(G_TASK(result), NULL);
    g_clear_object(&ui->cancel);
    if (!ui->destroyed) {
        if (finished && job->result == SCRUPLE_VAULT_FILE_OK) {
            const char *network = job->network == XSL_MAINNET ? "mainnet" :
                                  job->network == XSL_TESTNET ? "testnet" : "devnet";
            const XslBackupPreview *v = xsl_multisig_backup_record_preview(job->record);
            if (ui->restore && job->network == XSL_DEVNET) {
                ui->record = job->record;
                job->record = NULL;
                gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), RESTORE, TRUE);
            }
            gchar *detail = g_strdup_printf(
                "Verified public backup (%s)\n%u of %u cosigners · account %u · %u active addresses\n"
                "%s\nSecurity code: %s\nNo wallet was opened or changed. Key ownership was not checked.",
                network, (unsigned)v->threshold, (unsigned)v->cosigner_count,
                (unsigned)v->account, (unsigned)v->active_count, v->identity.address,
                v->identity.security_code);
            gtk_label_set_text(GTK_LABEL(ui->status), detail);
            g_free(detail);
        } else gtk_label_set_text(GTK_LABEL(ui->status), failure(finished ? job->result : SCRUPLE_VAULT_FILE_CANCELLED));
        gtk_widget_set_sensitive(ui->network, TRUE);
        gtk_widget_set_sensitive(ui->chooser, TRUE);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), GTK_RESPONSE_APPLY, TRUE);
    }
    --active_workers;
}

static void on_destroy(GtkWidget *widget, gpointer opaque)
{
    (void)widget;
    PreviewDialog *ui = opaque;
    ui->destroyed = TRUE;
    if (ui->cancel) g_cancellable_cancel(ui->cancel);
    release_preview(ui);
}

static void clear_previous(GtkWidget *widget, gpointer opaque)
{
    (void)widget;
    PreviewDialog *ui = opaque;
    if (!ui->destroyed && !ui->cancel) {
        release_preview(ui);
        gtk_label_set_text(GTK_LABEL(ui->status), "Select a public backup file and choose Verify.");
    }
}

static void respond(GtkDialog *dialog, gint response, gpointer opaque)
{
    PreviewDialog *ui = opaque;
    if (ui->reviewing) return;
    if (response == RESTORE) {
        if (ui->destroyed || ui->cancel || !ui->restore || !ui->record) return;
        g_object_ref(dialog); /* Confirmation can re-enter GTK and close this dialog. */
        ui->reviewing = TRUE;
        const unsigned long generation = ui->generation;
        XslBackupRecord *record = ui->record;
        ui->record = NULL;
        gtk_dialog_set_response_sensitive(dialog, RESTORE, FALSE);
        gboolean queued = ui->restore(ui->host, GTK_WINDOW(dialog), record);
        ui->reviewing = FALSE;
        if (queued) {
            if (!ui->destroyed) gtk_widget_destroy(GTK_WIDGET(dialog));
        } else if (ui->destroyed || ui->generation != generation) xsl_multisig_backup_record_free(record);
        else {
            ui->record = record;
            gtk_dialog_set_response_sensitive(dialog, RESTORE, TRUE);
        }
        g_object_unref(dialog);
        return;
    }
    if (response != GTK_RESPONSE_APPLY) { gtk_widget_destroy(GTK_WIDGET(dialog)); return; }
    if (ui->cancel || ui->destroyed) return;
    release_preview(ui);
    const gint selected = gtk_combo_box_get_active(GTK_COMBO_BOX(ui->network));
    gchar *path = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(ui->chooser));
    if (selected < 1 || selected > 3 || !path) {
        gtk_label_set_text(GTK_LABEL(ui->status), "Choose the expected network and a local public backup file.");
        g_free(path);
        return;
    }
    const XslNetwork networks[] = {XSL_MAINNET, XSL_TESTNET, XSL_DEVNET};
    PreviewJob *job = g_new0(PreviewJob, 1);
    job->path = path;
    job->network = networks[selected - 1];
    ui->cancel = g_cancellable_new();
    ++active_workers;
    GTask *task = g_task_new(dialog, ui->cancel, complete, ui);
    g_task_set_task_data(task, job, destroy_job);
    gtk_widget_set_sensitive(ui->network, FALSE);
    gtk_widget_set_sensitive(ui->chooser, FALSE);
    gtk_dialog_set_response_sensitive(dialog, GTK_RESPONSE_APPLY, FALSE);
    gtk_label_set_text(GTK_LABEL(ui->status), "Verifying the public backup and its SQIsign keys…");
    g_task_run_in_thread(task, work);
    g_object_unref(task);
}

static void open_preview(GtkButton *button, gpointer opaque)
{
    (void)button;
    const PreviewOwner *owner = opaque;
    PreviewDialog *ui = g_new0(PreviewDialog, 1);
    ui->dialog = gtk_dialog_new_with_buttons("Preview public vault backup", owner->parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Close", GTK_RESPONSE_CLOSE, "_Verify", GTK_RESPONSE_APPLY, NULL);
    ui->host = owner->parent;
    ui->restore = owner->managed_devnet ? owner->restore : NULL;
    g_object_set_data_full(G_OBJECT(ui->dialog), "scruple-vault-preview", ui, destroy_preview);
    if (ui->restore) {
        gtk_dialog_add_button(GTK_DIALOG(ui->dialog), "_Save restored vault…", RESTORE);
        gtk_dialog_set_response_sensitive(GTK_DIALOG(ui->dialog), RESTORE, FALSE);
    }
    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(ui->dialog));
    gtk_container_set_border_width(GTK_CONTAINER(content), 12);
    gtk_box_set_spacing(GTK_BOX(content), 8);
    GtkWidget *heading = gtk_label_new("Verify a .scruple-vault.json without opening, attaching, or changing a wallet.");
    gtk_label_set_line_wrap(GTK_LABEL(heading), TRUE);
    ui->network = gtk_combo_box_text_new();
    gtk_widget_set_name(ui->network, "vault-backup-network");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Choose expected network");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Mainnet");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Testnet");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(ui->network), "Devnet");
    gtk_combo_box_set_active(GTK_COMBO_BOX(ui->network), owner->managed_devnet ? 3 : 0);
    ui->chooser = gtk_file_chooser_button_new("Choose public vault backup", GTK_FILE_CHOOSER_ACTION_OPEN);
    gtk_widget_set_name(ui->chooser, "vault-backup-file");
    gtk_file_chooser_set_local_only(GTK_FILE_CHOOSER(ui->chooser), TRUE);
    GtkFileFilter *filter = gtk_file_filter_new();
    gtk_file_filter_set_name(filter, "JSON files");
    gtk_file_filter_add_pattern(filter, "*.json");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(ui->chooser), filter);
    ui->status = gtk_label_new("Select a public backup file and choose Verify.");
    gtk_widget_set_name(ui->status, "vault-backup-result");
    gtk_label_set_line_wrap(GTK_LABEL(ui->status), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(ui->status), 74);
    gtk_label_set_selectable(GTK_LABEL(ui->status), TRUE);
    gtk_box_pack_start(GTK_BOX(content), heading, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui->network, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui->chooser, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), ui->status, FALSE, FALSE, 0);
    g_signal_connect(ui->network, "changed", G_CALLBACK(clear_previous), ui);
    g_signal_connect(ui->chooser, "file-set", G_CALLBACK(clear_previous), ui);
    g_signal_connect(ui->dialog, "response", G_CALLBACK(respond), ui);
    g_signal_connect(ui->dialog, "destroy", G_CALLBACK(on_destroy), ui);
    gtk_dialog_set_default_response(GTK_DIALOG(ui->dialog), GTK_RESPONSE_CLOSE);
    gtk_widget_show_all(ui->dialog);
}

GtkWidget *scruple_gui_vault_backup_button_with_restore(GtkWindow *parent,
    gboolean managed_devnet, ScrupleVaultRestore restore)
{
    GtkWidget *button = gtk_button_new_with_label("Preview vault backup…");
    PreviewOwner *owner = g_new(PreviewOwner, 1);
    owner->parent = parent;
    owner->managed_devnet = managed_devnet;
    owner->restore = restore;
    g_object_set_data_full(G_OBJECT(button), "scruple-vault-owner", owner, g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(open_preview), owner);
    return button;
}

GtkWidget *scruple_gui_vault_backup_button(GtkWindow *parent, gboolean managed_devnet)
{
    return scruple_gui_vault_backup_button_with_restore(parent, managed_devnet, NULL);
}

void scruple_gui_vault_backup_drain(void)
{
    while (active_workers) g_main_context_iteration(NULL, TRUE);
}
