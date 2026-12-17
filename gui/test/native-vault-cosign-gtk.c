#include "vault_cosign_gtk.h"
#include "camera_scan_gtk.h"
#include "multisig_chunks.h"

#include <stdio.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"cosign-gtk:%d: %s\n",__LINE__,#v); return 1; } } while (0)

static const char *camera_code;
static unsigned camera_cancelled, camera_delivered;

void __wrap_scruple_gui_camera_scan(GtkWindow *window, ScrupleCameraCode receive, void *context)
{
    g_assert(window && receive && context);
    g_assert(!receive("xslms1:r:unrelated", context));
    g_assert(!receive("xslms1:p:invalid", context));
    if (!camera_code) { ++camera_cancelled; return; }
    XslMsQrChunkPlan plan;
    g_assert(xsl_msqr_chunk_plan(camera_code, strlen(camera_code), 180, &plan) && plan.count > 1);
    for (size_t i = plan.count; i; --i) {
        char frame[512];
        size_t n;
        g_assert(xsl_msqr_chunk_frame(&plan, i-1, frame, sizeof frame, &n) && n == strlen(frame));
        g_assert(receive(frame, context) == (i == 1));
        if (i == plan.count) g_assert(!receive(frame, context));
    }
    ++camera_delivered;
}

static GtkWidget *find(GtkWidget *w, const char *name)
{
    if (!strcmp(gtk_widget_get_name(w),name)) return w;
    if (!GTK_IS_CONTAINER(w)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(w));
    GtkWidget *result = NULL;
    for (GList *i = children; i && !result; i = i->next) result = find(i->data,name);
    g_list_free(children);
    return result;
}

static void finalized(gpointer data, GObject *dialog)
{
    (void)dialog;
    *(gboolean *)data = TRUE;
}

/* Controlled presentation fixture. Real leased ownership is checked
 * separately with authenticated Rust-encrypted wallet fixtures. */
static XslWalletVaultPageStatus fixture_match(void *context, const XslCosignInspection *r,
    GCancellable *cancel, XslWalletSavedVaultReview *out)
{
    if (g_cancellable_is_cancelled(cancel)) return XSL_VAULT_PAGE_CANCELLED;
    gboolean approved = !strcmp(context, "fixture-approved");
    if (strcmp(context, "fixture-selected") && !approved) return XSL_VAULT_PAGE_UNRELATED;
    if (r->output_count != 1) return XSL_VAULT_PAGE_INVALID;
    *out = (XslWalletSavedVaultReview){.outputs={.returns_to_vault={1}, .vault_total=r->outputs[0].amount}};
    if (approved)
        out->owners[0] = (XslWalletHdOwnerApproval){.index=2,.hd_checked=1,.local_mask=1,.approved_local_mask=1};
    return XSL_VAULT_PAGE_OK;
}

static gboolean wait_review(GtkWidget *review)
{
    const gint64 deadline = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    while (!gtk_widget_is_sensitive(review) && g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL,FALSE)) {}
        g_usleep(5000);
    }
    return gtk_widget_is_sensitive(review);
}

typedef struct { const char *path; gint64 deadline; gboolean selected, save; } Picker;

static gboolean pick_file(gpointer data)
{
    Picker *picker = data;
    GtkWidget *chooser = NULL;
    GList *windows = gtk_window_list_toplevels();
    for (GList *i = windows; i && !chooser; i = i->next)
        if (GTK_IS_FILE_CHOOSER_DIALOG(i->data) &&
            !strcmp(gtk_widget_get_name(i->data),picker->save ? "cosign-save-picker" : "cosign-file-picker"))
            chooser = i->data;
    g_list_free(windows);
    if (g_get_monotonic_time() > picker->deadline) {
        if (chooser) gtk_dialog_response(GTK_DIALOG(chooser),GTK_RESPONSE_CANCEL);
        return G_SOURCE_REMOVE;
    }
    if (!chooser) return G_SOURCE_CONTINUE;
    if (!picker->selected) {
        if (picker->save) {
            char *dir = g_path_get_dirname(picker->path);
            char *name = g_path_get_basename(picker->path);
            picker->selected = gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(chooser),dir);
            gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(chooser),name);
            g_free(dir);
            g_free(name);
        } else picker->selected = gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(chooser),picker->path);
        return G_SOURCE_CONTINUE;
    }
    char *loaded = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(chooser));
    if (g_strcmp0(loaded,picker->path) == 0)
        gtk_dialog_response(GTK_DIALOG(chooser),GTK_RESPONSE_ACCEPT);
    g_free(loaded);
    return G_SOURCE_CONTINUE;
}

typedef struct {
    const char *txid;
    int response;
    gboolean seen, exact;
} Confirm;

static gboolean answer_submit(gpointer data)
{
    Confirm *confirm = data;
    GList *windows = gtk_window_list_toplevels();
    for (GList *i = windows; i; i = i->next) {
        GtkWidget *dialog = i->data;
        if (GTK_IS_MESSAGE_DIALOG(dialog) && gtk_widget_get_visible(dialog) &&
            !strcmp(gtk_widget_get_name(dialog),"cosign-submit-prompt")) {
            char *text = NULL;
            g_object_get(dialog,"text",&text,NULL);
            confirm->seen = TRUE;
            confirm->exact = text && strstr(text,confirm->txid) && strstr(text,"isolated private devnet");
            g_free(text);
            gtk_dialog_response(GTK_DIALOG(dialog),confirm->response);
            break;
        }
    }
    g_list_free(windows);
    /* Always exit this timer. Its callback runs after the modal loop starts. */
    if (!confirm->seen) g_error("Missing vault submission confirmation dialog");
    return G_SOURCE_REMOVE;
}

typedef struct {
    const char *png;
    int response;
    gboolean seen, ok;
    gint64 deadline;
} PhoneQr;

static gboolean capture_phone_qr(gpointer data)
{
    PhoneQr *qr = data;
    GtkWidget *dialog = NULL;
    GList *windows = gtk_window_list_toplevels();
    for (GList *i = windows; i && !dialog; i = i->next)
        if (GTK_IS_DIALOG(i->data) && gtk_widget_get_visible(i->data) &&
            !strcmp(gtk_widget_get_name(i->data),"cosign-phone-qr-dialog")) dialog = i->data;
    g_list_free(windows);
    if (!dialog) {
        if (g_get_monotonic_time() >= qr->deadline) g_error("Missing phone QR dialog");
        return G_SOURCE_CONTINUE;
    }
    GtkWidget *image = find(dialog,"cosign-phone-qr-image");
    if (image && gtk_widget_get_allocated_width(image) < 400 && g_get_monotonic_time() < qr->deadline)
        return G_SOURCE_CONTINUE;
    qr->seen = TRUE;
    if (!strcmp(qr->png,"fallback")) qr->ok = !image;
    else if (image) {
        int w = gtk_widget_get_allocated_width(image), h = gtk_widget_get_allocated_height(image);
        cairo_surface_t *surface = cairo_image_surface_create(CAIRO_FORMAT_RGB24,w,h);
        cairo_t *cr = cairo_create(surface);
        gtk_widget_draw(image,cr);
        cairo_destroy(cr);
        qr->ok = cairo_surface_write_to_png(surface,qr->png) == CAIRO_STATUS_SUCCESS;
        cairo_surface_destroy(surface);
    }
    gtk_dialog_response(GTK_DIALOG(dialog),qr->response);
    return G_SOURCE_REMOVE;
}

int main(int argc, char **argv)
{
    CHECK(argc >= 5 && gtk_init_check(NULL,NULL));
    ScrupleDevnet node = {.pid=1}; /* The Python harness owns the isolated daemon. */
    CHECK(g_strlcpy(node.endpoint,argv[1],sizeof node.endpoint) < sizeof node.endpoint);
    CHECK(g_strlcpy(node.cookie,argv[2],sizeof node.cookie) < sizeof node.cookie);
    GtkWidget *window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    GtkWidget *open = scruple_gui_vault_cosign_button(&node);
    gtk_container_add(GTK_CONTAINER(window),open);
    gtk_widget_show_all(window);
    const char *mode = g_getenv("SCRUPLE_TEST_SELECTED_VAULT");
    XslRpcClient rpc = {node.endpoint,node.cookie,3000};
    if (mode) scruple_gui_vault_cosign_open_selected(GTK_WINDOW(window), &rpc,
        "fixture-only", fixture_match, NULL, (void *)mode, NULL, FALSE);
    else gtk_button_clicked(GTK_BUTTON(open));

    GtkWidget *dialog = NULL;
    GList *windows = gtk_window_list_toplevels();
    for (GList *i = windows; i && !dialog; i = i->next)
        if (GTK_IS_DIALOG(i->data) && gtk_widget_get_visible(i->data)) dialog = i->data;
    g_list_free(windows);
    CHECK(dialog);
    const gboolean json = g_getenv("SCRUPLE_TEST_COSIGN_JSON") != NULL;
    GtkWidget *input = find(dialog,"cosign-code"),
              *review = find(dialog,json ? "cosign-review-json" : "cosign-review"),
              *summary = find(dialog,"cosign-summary");
    GtkWidget *copy_code = find(dialog,"cosign-copy-code"), *copy_json = find(dialog,"cosign-copy-json");
    CHECK(input && review && summary && copy_code && copy_json);
    CHECK(!gtk_widget_is_sensitive(copy_code) && !gtk_widget_is_sensitive(copy_json));
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(input));
    const gboolean file_review = g_getenv("SCRUPLE_TEST_COSIGN_FILE") != NULL;
    gboolean chunked = !json && strchr(argv[3],'\n') != NULL;
    if (file_review) {
        GtkWidget *open_file = find(dialog,"cosign-open-json");
        CHECK(open_file);
        Picker picker = {argv[3],g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND,FALSE,FALSE};
        guint id = g_timeout_add(50,pick_file,&picker);
        gtk_button_clicked(GTK_BUTTON(open_file));
        if (g_main_context_find_source_by_id(NULL,id)) g_source_remove(id);
        CHECK(picker.selected && !gtk_widget_is_sensitive(review));
    } else if (chunked) {
        GtkWidget *clear = find(dialog,"cosign-clear");
        CHECK(clear);
        gchar **frames = g_strsplit(argv[3],"\n",-1);
        CHECK(frames[0] && frames[1] && frames[2]);
        for (gsize i = 0; frames[i]; ++i) {
            gtk_text_buffer_set_text(buffer,frames[i],-1);
            gtk_button_clicked(GTK_BUTTON(review));
            if (i < 2) {
                CHECK(gtk_widget_is_sensitive(review));
                CHECK(strstr(gtk_label_get_text(GTK_LABEL(summary)),"received 1 of "));
            }
        }
        g_strfreev(frames);
    } else {
        gtk_text_buffer_set_text(buffer,argv[3],-1);
        gtk_button_clicked(GTK_BUTTON(review));
    }
    gint64 deadline = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    while (!gtk_widget_is_sensitive(review) && g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL,FALSE)) {}
        g_usleep(5000);
    }
    CHECK(gtk_widget_is_sensitive(review));
    const char *text = gtk_label_get_text(GTK_LABEL(summary));
    if (argc == 5 && !mode) CHECK(!strstr(text,"Transaction ID:") && !strstr(text,"Checked private devnet tip:"));
    for (int i = 4; i < argc; ++i) CHECK(strstr(text,argv[i]));
    if (mode && !strcmp(mode,"fixture-unrelated"))
        CHECK(!strstr(text,"returns to selected saved vault"));
    const gboolean valid = strstr(text,"Checked private devnet tip:") != NULL;
    CHECK(gtk_widget_is_sensitive(copy_code) == valid && gtk_widget_is_sensitive(copy_json) == valid);
    GtkWidget *save = find(dialog,"cosign-save-json"), *notice = find(dialog,"cosign-copy-notice");
    CHECK(save && notice && gtk_widget_is_sensitive(save) == valid);
    GtkWidget *final = find(dialog,"cosign-finalize"), *final_copy = find(dialog,"cosign-copy-final");
    GtkWidget *submit = find(dialog,"cosign-submit");
    CHECK(final && final_copy && submit && !gtk_widget_is_sensitive(final_copy) && !gtk_widget_is_sensitive(submit));
    const char *wire = g_getenv("SCRUPLE_TEST_COSIGN_FINAL_HEX");
    if (wire) {
        CHECK(valid && gtk_widget_is_sensitive(final));
        GtkClipboard *board = gtk_widget_get_clipboard(dialog,GDK_SELECTION_CLIPBOARD);
        gtk_clipboard_set_text(board,"final clipboard untouched",-1);
        gtk_button_clicked(GTK_BUTTON(final));
        CHECK(!gtk_widget_is_sensitive(final_copy) && wait_review(review));
        CHECK(gtk_widget_is_sensitive(final_copy));
        CHECK(mode ? !gtk_widget_get_visible(submit) && !gtk_widget_is_sensitive(submit) :
                     gtk_widget_is_sensitive(submit));
        CHECK(strstr(gtk_label_get_text(GTK_LABEL(notice)),"Finalized private devnet transaction. Nothing broadcast."));
        gchar *value = gtk_clipboard_wait_for_text(board);
        CHECK(value && !strcmp(value,"final clipboard untouched"));
        g_free(value);
        gtk_button_clicked(GTK_BUTTON(final_copy));
        value = gtk_clipboard_wait_for_text(board);
        CHECK(value && !strcmp(value,wire));
        g_free(value);
        const char *submit_id = g_getenv("SCRUPLE_TEST_COSIGN_SUBMIT_ID");
        if (submit_id) {
            CHECK(!mode && gtk_widget_get_visible(submit) && gtk_widget_is_sensitive(submit));
            Confirm confirm = {.txid=submit_id,.response=GTK_RESPONSE_CANCEL};
            g_idle_add(answer_submit,&confirm);
            gtk_button_clicked(GTK_BUTTON(submit));
            CHECK(confirm.seen && confirm.exact && gtk_widget_is_sensitive(submit));
            if (!g_getenv("SCRUPLE_TEST_COSIGN_SUBMIT_CANCEL_ONLY")) {
                confirm = (Confirm){.txid=submit_id,.response=GTK_RESPONSE_ACCEPT};
                g_idle_add(answer_submit,&confirm);
                gtk_button_clicked(GTK_BUTTON(submit));
                CHECK(confirm.seen && confirm.exact && !gtk_widget_is_sensitive(submit) &&
                      !gtk_widget_is_sensitive(review) && wait_review(review));
                CHECK(!gtk_widget_is_sensitive(submit) && !gtk_widget_is_sensitive(final_copy));
                const char *outcome = gtk_label_get_text(GTK_LABEL(notice));
                CHECK(strstr(outcome,"Exact transaction observed in the private devnet mempool.") &&
                      strstr(outcome,submit_id));
            }
        }
        gtk_text_buffer_set_text(buffer,"",0);
        CHECK(!gtk_widget_is_sensitive(final) && !gtk_widget_is_sensitive(final_copy) && !gtk_widget_is_sensitive(submit));
        gtk_dialog_response(GTK_DIALOG(dialog),GTK_RESPONSE_CLOSE);
        gtk_widget_destroy(window);
        return 0;
    }
    CHECK(!gtk_widget_is_sensitive(final));
    GtkWidget *phone = find(dialog,"cosign-phone-qr");
    CHECK(phone && gtk_widget_is_sensitive(phone) == valid);
    const char *png = g_getenv("SCRUPLE_TEST_COSIGN_QR_PNG");
    if (png) {
        CHECK(valid);
        GtkClipboard *board = gtk_widget_get_clipboard(dialog,GDK_SELECTION_CLIPBOARD);
        gtk_clipboard_set_text(board,"phone QR untouched",-1);
        for (unsigned i = 0; i < 2; ++i) {
            PhoneQr qr = {.png=png,.response=i ? GTK_RESPONSE_ACCEPT : GTK_RESPONSE_CLOSE,
                         .deadline=g_get_monotonic_time()+5*G_TIME_SPAN_SECOND};
            guint id = g_timeout_add(50,capture_phone_qr,&qr);
            gtk_button_clicked(GTK_BUTTON(phone));
            if (g_main_context_find_source_by_id(NULL,id)) g_source_remove(id);
            CHECK(qr.seen && qr.ok);
            gchar *captured = gtk_clipboard_wait_for_text(board);
            CHECK(captured && !strcmp(captured,i ? argv[3] : "phone QR untouched"));
            g_free(captured);
        }
        gtk_text_buffer_set_text(buffer,"",0);
        CHECK(!gtk_widget_is_sensitive(phone));
        gtk_dialog_response(GTK_DIALOG(dialog),GTK_RESPONSE_CLOSE);
        gtk_widget_destroy(window);
        return 0;
    }
    const char *save_path = g_getenv("SCRUPLE_TEST_COSIGN_SAVE_FILE");
    if (save_path) {
        CHECK(valid);
        for (unsigned attempt = 0; attempt < 2; ++attempt) {
            Picker picker = {save_path,g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND,FALSE,TRUE};
            guint id = g_timeout_add(50,pick_file,&picker);
            gtk_button_clicked(GTK_BUTTON(save));
            if (g_main_context_find_source_by_id(NULL,id)) g_source_remove(id);
            CHECK(picker.selected && !gtk_widget_is_sensitive(save) && wait_review(save));
            CHECK(strstr(gtk_label_get_text(GTK_LABEL(notice)),
                attempt ? "Choose an unused filename." : "Saved reviewed PartialTx JSON"));
        }
    }
    const char *response = g_getenv("SCRUPLE_TEST_COSIGN_MERGE");
    if (response) {
        const char *wanted = g_getenv("SCRUPLE_TEST_COSIGN_MERGED_CODE");
        GtkWidget *panel = find(dialog,"cosign-merge-panel");
        GtkWidget *merge_input = find(dialog,"cosign-merge-input"), *merge_code = find(dialog,"cosign-merge-code"),
            *merge_json = find(dialog,"cosign-merge-json");
        CHECK(panel && wanted && merge_input && merge_code && merge_json && gtk_widget_is_sensitive(copy_code));
        gtk_expander_set_expanded(GTK_EXPANDER(panel),TRUE);
        while (g_main_context_iteration(NULL,FALSE)) {}
        GtkTextBuffer *other = gtk_text_view_get_buffer(GTK_TEXT_VIEW(merge_input));
        GtkWidget *merge = *response == '{' ? merge_json : merge_code;
        if (*response != '{') {
            GtkWidget *camera = find(dialog, "cosign-scan-response");
            CHECK(camera && gtk_widget_is_sensitive(camera));
            gtk_text_buffer_set_text(other,"preserved",-1);
            gtk_button_clicked(GTK_BUTTON(camera));
            GtkTextIter begin, end;
            gtk_text_buffer_get_bounds(other,&begin,&end);
            char *readback = gtk_text_buffer_get_text(other,&begin,&end,TRUE);
            CHECK(camera_cancelled == 1 && !camera_delivered && !strcmp(readback,"preserved"));
            g_free(readback);
            camera_code = response;
            gtk_button_clicked(GTK_BUTTON(camera));
            camera_code = NULL;
            gtk_text_buffer_get_bounds(other,&begin,&end);
            readback = gtk_text_buffer_get_text(other,&begin,&end,TRUE);
            CHECK(camera_delivered == 1 && !strcmp(readback,response));
            CHECK(gtk_widget_is_sensitive(copy_code) && strstr(gtk_label_get_text(GTK_LABEL(summary)),"Choose Merge tagged response"));
            g_free(readback);
            puts("Rendered spend approval camera preserved cancel and staged exact Rust code for explicit merge.");
        } else gtk_text_buffer_set_text(other,response,-1);
        gtk_button_clicked(GTK_BUTTON(merge));
        CHECK(wait_review(review) && strstr(gtk_label_get_text(GTK_LABEL(summary)),"Merged 1 new approved signature."));
        CHECK(strstr(gtk_label_get_text(GTK_LABEL(summary)),"1 of 2 approvals"));
        GtkClipboard *board = gtk_widget_get_clipboard(dialog,GDK_SELECTION_CLIPBOARD);
        gtk_button_clicked(GTK_BUTTON(copy_code));
        gchar *got = gtk_clipboard_wait_for_text(board);
        CHECK(got && !strcmp(got,wanted));
        g_free(got);
        gtk_clipboard_clear(board);

        gtk_text_buffer_set_text(other,response,-1);
        gtk_button_clicked(GTK_BUTTON(merge));
        CHECK(wait_review(review) && strstr(gtk_label_get_text(GTK_LABEL(summary)),"Merged 0 new approved signatures."));
        const char *wrong = g_getenv("SCRUPLE_TEST_COSIGN_WRONG_CODE");
        CHECK(wrong);
        gtk_text_buffer_set_text(other,wrong,-1);
        gtk_button_clicked(GTK_BUTTON(merge_code));
        CHECK(wait_review(review));
        CHECK(strstr(gtk_label_get_text(GTK_LABEL(summary)),"Base request unchanged."));
        GtkTextIter begin, end;
        gtk_text_buffer_get_bounds(buffer,&begin,&end);
        got = gtk_text_buffer_get_text(buffer,&begin,&end,TRUE);
        CHECK(!strcmp(got,wanted) && !gtk_widget_is_sensitive(copy_code));
        g_free(got);
    }
    const char *expected_code = g_getenv("SCRUPLE_TEST_COSIGN_COPY_CODE");
    const char *expected_json = g_getenv("SCRUPLE_TEST_COSIGN_COPY_JSON");
    if (expected_code && expected_json) {
        GtkClipboard *board = gtk_widget_get_clipboard(dialog,GDK_SELECTION_CLIPBOARD);
        gtk_button_clicked(GTK_BUTTON(copy_code));
        gchar *got = gtk_clipboard_wait_for_text(board);
        CHECK(got && !strcmp(got,expected_code));
        g_free(got);
        gtk_button_clicked(GTK_BUTTON(copy_json));
        got = gtk_clipboard_wait_for_text(board);
        CHECK(got && !strcmp(got,expected_json));
        g_free(got);
        gtk_clipboard_clear(board);
    }
    gtk_text_buffer_set_text(buffer,"edited code",-1);
    CHECK(!*gtk_label_get_text(GTK_LABEL(summary)));
    CHECK(!gtk_widget_is_sensitive(copy_code) && !gtk_widget_is_sensitive(copy_json));
    if (chunked) {
        GtkWidget *clear = find(dialog,"cosign-clear");
        gtk_button_clicked(GTK_BUTTON(clear));
        CHECK(strstr(gtk_label_get_text(GTK_LABEL(summary)),"Cleared request and collected frames."));
        gtk_dialog_response(GTK_DIALOG(dialog),GTK_RESPONSE_CLOSE);
        gtk_widget_destroy(window);
        return 0;
    }
    /* Start another check and close before its UI callback can run. */
    gtk_text_buffer_set_text(buffer,argv[3],-1);
    gtk_button_clicked(GTK_BUTTON(review));
    CHECK(!gtk_widget_is_sensitive(review));
    gboolean released = FALSE;
    g_object_weak_ref(G_OBJECT(dialog),finalized,&released);
    if (mode) gtk_widget_destroy(window);
    else gtk_dialog_response(GTK_DIALOG(dialog),GTK_RESPONSE_CLOSE);
    deadline = g_get_monotonic_time() + 10 * G_TIME_SPAN_SECOND;
    while (!released && g_get_monotonic_time() < deadline) {
        while (g_main_context_iteration(NULL,FALSE)) {}
        g_usleep(5000);
    }
    if (!released) g_object_weak_unref(G_OBJECT(dialog),finalized,&released);
    CHECK(released);
    if (!mode) gtk_widget_destroy(window);
    return 0;
}
