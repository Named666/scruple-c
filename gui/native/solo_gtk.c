#include "solo_gtk.h"
#include "solo_job.h"
#include "address.h"

#include <inttypes.h>
#include <string.h>

typedef struct {
    const ScrupleDevnet *node;
    GtkWindow *parent;
} SoloOwner;

typedef struct {
    ScrupleSoloJob *job;
    XslRpcClient client;
    char payout[XSL_ADDRESS_TEXT_MAX];
    ScrupleSoloResult result;
    GtkWidget *dialog, *status;
    gboolean finished, destroyed, stop_requested;
} SoloDialog;

/* The front end has one application window. The modal operation owns this
 * pointer until its worker finishes; the host drains it before node shutdown. */
static SoloDialog *running;
static unsigned active_dialogs;

static void work(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    (void)cancel;
    SoloDialog *view = data;
    view->result = scruple_solo_run(view->job, &view->client, view->payout, 4096);
    g_task_return_boolean(task, TRUE);
}

static void completed(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)source;
    SoloDialog *view = data;
    (void)g_task_propagate_boolean(G_TASK(result), NULL);
    view->finished = TRUE;
    if (!view->destroyed) gtk_dialog_response(GTK_DIALOG(view->dialog), GTK_RESPONSE_APPLY);
}

static void stop_job(SoloDialog *view)
{
    if (!view->job || view->finished || view->stop_requested) return;
    view->stop_requested = TRUE;
    int before_send = scruple_solo_cancel(view->job);
    if (!view->destroyed) {
        gtk_dialog_set_response_sensitive(GTK_DIALOG(view->dialog), GTK_RESPONSE_CANCEL, FALSE);
        gtk_label_set_text(GTK_LABEL(view->status), before_send ? "Stopping; no block will be sent."
            : "Submission may have started. Waiting for the result.");
    }
}

static void destroyed(GtkWidget *widget, gpointer data)
{
    (void)widget;
    SoloDialog *view = data;
    view->destroyed = TRUE;
    stop_job(view);
}

static gboolean progress(gpointer data)
{
    SoloDialog *view = data;
    if (!view->destroyed && !view->stop_requested && !view->finished) {
        const char *const phases[] = {"Queued", "Checking the private node and payout…", "Hashing with RandomX…",
            "Checking the candidate block…", "Submitting and verifying the active block…", "Finishing…"};
        ScrupleSoloPhase phase = scruple_solo_phase(view->job);
        gtk_label_set_text(GTK_LABEL(view->status), phases[phase]);
        if (phase >= SCRUPLE_SOLO_SUBMITTING)
            gtk_dialog_set_response_sensitive(GTK_DIALOG(view->dialog), GTK_RESPONSE_CANCEL, FALSE);
    }
    return G_SOURCE_CONTINUE;
}

static gchar *message(const ScrupleSoloResult *r)
{
    if (r->outcome == SCRUPLE_SOLO_ACTIVE) {
        char hash[65];
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof r->active_id; ++i) {
            hash[2*i] = hex[r->active_id[i] >> 4];
            hash[2*i+1] = hex[r->active_id[i] & 15];
        }
        hash[64] = 0;
        return g_strdup_printf("Verified active devnet block #%" PRIu64 "\n%s", r->height, hash);
    }
    switch (r->outcome) {
        case SCRUPLE_SOLO_CANCELLED: return g_strdup("Stopped before submission. Nothing was sent.");
        case SCRUPLE_SOLO_NO_TEMPLATE: return g_strdup("No valid block template for that payout and private node.");
        case SCRUPLE_SOLO_EXHAUSTED: return g_strdup("No block found in this attempt. Nothing was sent.");
        case SCRUPLE_SOLO_NOT_ACTIVE: return g_strdup("The candidate was not verified on the active chain.");
        case SCRUPLE_SOLO_UNCERTAIN: return g_strdup("Submission could not be verified. Check Explorer before trying again.");
        default: return g_strdup("The worker could not mine a block.");
    }
}

static void clicked(GtkButton *button, gpointer data)
{
    (void)button;
    const SoloOwner *owner = data;
    if (active_dialogs || owner->node->pid <= 0) return;
    ++active_dialogs;
    SoloDialog view = {.client = {owner->node->endpoint, owner->node->cookie, 2500}};
    view.dialog = gtk_dialog_new_with_buttons("Mine one private devnet block", owner->parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Cancel", GTK_RESPONSE_CANCEL, "_Mine one block", GTK_RESPONSE_ACCEPT, NULL);
    g_object_ref_sink(view.dialog);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(view.dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    GtkWidget *context = gtk_label_new("Private managed devnet only. No public mining.\n"
        "Paste the checksummed devnet receive address that should get the reward.");
    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(entry), XSL_ADDRESS_TEXT_MAX - 1);
    gtk_entry_set_width_chars(GTK_ENTRY(entry), 72);
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), "Devnet payout address");
    view.status = gtk_label_new("Review the payout before choosing Mine one block.");
    gtk_label_set_selectable(GTK_LABEL(view.status), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(view.status), TRUE);
    gtk_box_pack_start(GTK_BOX(box), context, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(box), entry, FALSE, FALSE, 6);
    gtk_box_pack_start(GTK_BOX(box), view.status, FALSE, FALSE, 6);
    gtk_dialog_set_default_response(GTK_DIALOG(view.dialog), GTK_RESPONSE_CANCEL);
    g_signal_connect(view.dialog, "destroy", G_CALLBACK(destroyed), &view);
    gtk_widget_show_all(view.dialog);

    while (gtk_dialog_run(GTK_DIALOG(view.dialog)) == GTK_RESPONSE_ACCEPT && !view.destroyed) {
        XslHash hash;
        int net;
        uint8_t version;
        if (xsl_address_parse(gtk_entry_get_text(GTK_ENTRY(entry)), &net, &version, hash) &&
            net == XSL_DEVNET && xsl_address_format_bech32m(XSL_DEVNET, version, hash,
                      view.payout, sizeof view.payout)) break;
        gtk_label_set_text(GTK_LABEL(view.status), "Use a valid checksummed devnet payout address.");
    }
    if (!view.destroyed && view.payout[0]) {
        view.job = scruple_solo_new();
        if (view.job) {
            running = &view;
            gtk_entry_set_text(GTK_ENTRY(entry), view.payout);
            gtk_editable_set_editable(GTK_EDITABLE(entry), FALSE);
            gtk_dialog_set_response_sensitive(GTK_DIALOG(view.dialog), GTK_RESPONSE_ACCEPT, FALSE);
            gtk_label_set_text(GTK_LABEL(view.status), "Checking the private node and payout…");
            GTask *task = g_task_new(NULL, NULL, completed, &view);
            g_task_set_task_data(task, &view, NULL);
            g_task_run_in_thread(task, work);
            g_object_unref(task);
            guint timer = g_timeout_add(60, progress, &view);
            while (!view.finished) {
                if (view.destroyed) g_main_context_iteration(NULL, TRUE);
                else if (gtk_dialog_run(GTK_DIALOG(view.dialog)) != GTK_RESPONSE_APPLY) stop_job(&view);
            }
            g_source_remove(timer);
            running = NULL;
            scruple_solo_free(view.job);
            view.job = NULL;
            if (!view.destroyed) {
                gchar *text = message(&view.result);
                gtk_label_set_text(GTK_LABEL(view.status), text);
                g_free(text);
            }
        } else gtk_label_set_text(GTK_LABEL(view.status), "The worker could not be created.");
        if (!view.destroyed) {
            gtk_dialog_set_response_sensitive(GTK_DIALOG(view.dialog), GTK_RESPONSE_ACCEPT, FALSE);
            gtk_button_set_label(GTK_BUTTON(gtk_dialog_get_widget_for_response(GTK_DIALOG(view.dialog),
                                GTK_RESPONSE_CANCEL)), "_Close");
            gtk_dialog_set_response_sensitive(GTK_DIALOG(view.dialog), GTK_RESPONSE_CANCEL, TRUE);
            gtk_dialog_run(GTK_DIALOG(view.dialog));
        }
    }
    if (!view.destroyed) gtk_widget_destroy(view.dialog);
    g_object_unref(view.dialog);
    --active_dialogs;
}

GtkWidget *scruple_gui_solo_button(GtkWindow *parent, const ScrupleDevnet *node)
{
    GtkWidget *button = gtk_button_new_with_label("Mine one devnet block");
    SoloOwner *owner = g_new(SoloOwner, 1);
    *owner = (SoloOwner){node, parent};
    g_object_set_data_full(G_OBJECT(button), "scruple-solo-owner", owner, g_free);
    g_signal_connect(button, "clicked", G_CALLBACK(clicked), owner);
    return button;
}

void scruple_gui_solo_drain(void)
{
    if (running) stop_job(running);
    while (running && !running->finished) g_main_context_iteration(NULL, TRUE);
}
