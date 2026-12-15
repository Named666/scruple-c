#define _POSIX_C_SOURCE 200809L
#include "camera_scan_gtk.h"
#include "camera_v4l2.h"
#include "camera_jpeg.h"
#include "cosign_scan.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

enum { PREVIEW_W = 256, PREVIEW_H = 160, PREVIEW_BYTES = PREVIEW_W * PREVIEW_H * 3 };
typedef struct {
    GtkWidget *dialog, *choices, *preview, *notice, *start;
    ScrupleCameraCode receive;
    void *context;
    GThread *worker;
    GMutex lock;
    gint stop;
    guint timer;
    unsigned index;
    const char *error;
    gboolean changed, destroyed;
    uint8_t rgb[PREVIEW_BYTES];
    char code[SCRUPLE_SCAN_QR_MAX + 1];
} Scan;

static void mirror_preview(Scan *s, const uint8_t *pixels, size_t w, size_t h)
{
    memset(s->rgb, 0, sizeof s->rgb);
    size_t sw = PREVIEW_W, sh = h * sw / w;
    if (sh > PREVIEW_H) { sh = PREVIEW_H; sw = w * sh / h; }
    if (!sw || !sh) return;
    for (size_t y = 0; y < sh; ++y) {
        const uint8_t *row = pixels + (y * h / sh) * w;
        for (size_t x = 0; x < sw; ++x) {
            const uint8_t luma = row[w - 1 - x * w / sw];
            const size_t i = ((y + (PREVIEW_H-sh)/2) * PREVIEW_W + x + (PREVIEW_W-sw)/2) * 3;
            s->rgb[i] = s->rgb[i+1] = s->rgb[i+2] = luma;
        }
    }
    s->changed = TRUE;
}

static gpointer scan_worker(gpointer data)
{
    Scan *s = data;
    const char *error = NULL;
    ScrupleCosignScanner *scanner = scruple_cosign_scanner_new();
    ScrupleCamera *camera = NULL;
    if (!scanner) error = "The optional ZBar decoder is unavailable. Paste the code instead.";
    else if (!g_atomic_int_get(&s->stop)) {
        camera = scruple_camera_open(s->index, scruple_camera_jpeg_gray);
        if (!camera) error = "Cannot open this camera in a supported format. Paste the code or choose another camera.";
    }
    while (camera && !g_atomic_int_get(&s->stop)) {
        const uint8_t *pixels;
        size_t w, h;
        const ScrupleCameraRead status = scruple_camera_read(camera, &pixels, &w, &h);
        if (status == SCRUPLE_CAMERA_FAILED) { error = "Camera disconnected or read failed."; break; }
        if (status == SCRUPLE_CAMERA_FRAME) {
            char code[SCRUPLE_SCAN_QR_MAX + 1];
            ScrupleCosignScanStatus found = scruple_cosign_scan_gray(scanner, pixels,
                w*h, w, h, w, code);
            if (found == SCRUPLE_SCAN_RESOURCE || found == SCRUPLE_SCAN_INVALID) {
                error = "Cannot decode camera frames. Paste the code instead.";
                break;
            }
            g_mutex_lock(&s->lock);
            mirror_preview(s, pixels, w, h);
            if (found == SCRUPLE_SCAN_FOUND && !s->code[0])
                memcpy(s->code, code, strlen(code)+1);
            g_mutex_unlock(&s->lock);
        }
        g_usleep(status == SCRUPLE_CAMERA_AGAIN ? 20000 : 90000);
    }
    scruple_camera_close(camera);
    scruple_cosign_scanner_free(scanner);
    if (error) {
        g_mutex_lock(&s->lock);
        s->error = error;
        g_mutex_unlock(&s->lock);
    }
    return NULL;
}

static void stop_worker(Scan *s)
{
    if (s->timer) { g_source_remove(s->timer); s->timer = 0; }
    if (s->worker) {
        g_atomic_int_set(&s->stop, TRUE);
        g_thread_join(s->worker);
        s->worker = NULL;
    }
}

static gboolean poll_worker(gpointer data)
{
    Scan *s = data;
    char code[SCRUPLE_SCAN_QR_MAX + 1];
    GBytes *rgb = NULL;
    g_mutex_lock(&s->lock);
    if (s->changed) { rgb = g_bytes_new(s->rgb, sizeof s->rgb); s->changed = FALSE; }
    memcpy(code, s->code, strlen(s->code)+1);
    s->code[0] = 0;
    const char *error = s->error;
    g_mutex_unlock(&s->lock);
    if (rgb) {
        GdkPixbuf *pixbuf = gdk_pixbuf_new_from_bytes(rgb, GDK_COLORSPACE_RGB, FALSE, 8,
            PREVIEW_W, PREVIEW_H, PREVIEW_W*3);
        gtk_image_set_from_pixbuf(GTK_IMAGE(s->preview), pixbuf);
        g_object_unref(pixbuf);
        g_bytes_unref(rgb);
    }
    if (error) {
        s->timer = 0;
        stop_worker(s);
        gtk_image_clear(GTK_IMAGE(s->preview));
        gtk_label_set_text(GTK_LABEL(s->notice), error);
        gtk_widget_set_sensitive(s->choices, TRUE);
        gtk_widget_set_sensitive(s->start, TRUE);
        return G_SOURCE_REMOVE;
    }
    if (code[0] && s->receive(code, s->context)) {
        s->timer = 0;
        stop_worker(s);
        if (!s->destroyed) gtk_dialog_response(GTK_DIALOG(s->dialog), GTK_RESPONSE_ACCEPT);
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static void start_camera(GtkButton *button, Scan *s)
{
    (void)button;
    if (s->worker) return;
    const gchar *id = gtk_combo_box_get_active_id(GTK_COMBO_BOX(s->choices));
    if (!id || sscanf(id, "%u", &s->index) != 1) return;
    g_atomic_int_set(&s->stop, FALSE);
    s->error = NULL;
    s->changed = FALSE;
    s->code[0] = 0;
    s->worker = g_thread_try_new("scruple-camera", scan_worker, s, NULL);
    if (!s->worker) {
        gtk_label_set_text(GTK_LABEL(s->notice), "Cannot start the camera worker. Paste the code instead.");
        return;
    }
    gtk_label_set_text(GTK_LABEL(s->notice), "Starting camera. Hold the cosign QR code in view.");
    gtk_widget_set_sensitive(s->choices, FALSE);
    gtk_widget_set_sensitive(s->start, FALSE);
    s->timer = g_timeout_add(50, poll_worker, s);
}

static void close_camera(GtkWidget *widget, Scan *s)
{
    (void)widget;
    s->destroyed = TRUE;
    stop_worker(s);
}

void scruple_gui_camera_scan(GtkWindow *parent, ScrupleCameraCode receive, void *context)
{
    Scan *s = g_new0(Scan, 1);
    g_mutex_init(&s->lock);
    s->receive = receive;
    s->context = context;
    s->dialog = gtk_dialog_new_with_buttons("Scan cosign QR", parent,
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT, "Stop / Close", GTK_RESPONSE_CANCEL, NULL);
    g_object_ref_sink(s->dialog);
    gtk_widget_set_name(s->dialog, "cosign-camera-dialog");
    g_signal_connect(s->dialog, "destroy", G_CALLBACK(close_camera), s);
    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(s->dialog));
    gtk_container_set_border_width(GTK_CONTAINER(box), 12);
    gtk_box_set_spacing(GTK_BOX(box), 8);
    s->choices = gtk_combo_box_text_new();
    s->start = gtk_button_new_with_label("Start camera");
    gtk_widget_set_name(s->start, "cosign-camera-start");
    s->preview = gtk_image_new();
    gtk_widget_set_size_request(s->preview, PREVIEW_W, PREVIEW_H);
    gtk_widget_set_name(s->preview, "cosign-camera-preview");
    s->notice = gtk_label_new("Choose a camera, then press Start. Frames stay on this device.");
    gtk_widget_set_name(s->notice, "cosign-camera-notice");
    gtk_label_set_line_wrap(GTK_LABEL(s->notice), TRUE);
    gtk_box_pack_start(GTK_BOX(box), s->choices, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), s->start, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), s->notice, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), s->preview, FALSE, FALSE, 0);
    gboolean available = FALSE;
    for (unsigned i = 0; i < 64; ++i) {
        char path[24], id[8];
        struct stat st;
        (void)snprintf(path, sizeof path, "/dev/video%u", i);
        if (lstat(path, &st) || !S_ISCHR(st.st_mode)) continue;
        (void)snprintf(id, sizeof id, "%u", i);
        gtk_combo_box_text_append(GTK_COMBO_BOX_TEXT(s->choices), id, path);
        available = TRUE;
    }
    if (available) gtk_combo_box_set_active(GTK_COMBO_BOX(s->choices), 0);
    else gtk_label_set_text(GTK_LABEL(s->notice), "No Linux camera is available. You can still paste the code.");
    gtk_widget_set_sensitive(s->start, available);
    g_signal_connect(s->start, "clicked", G_CALLBACK(start_camera), s);
    gtk_widget_show_all(s->dialog);
    (void)gtk_dialog_run(GTK_DIALOG(s->dialog));
    stop_worker(s);
    if (!s->destroyed) gtk_widget_destroy(s->dialog);
    g_object_unref(s->dialog);
    g_mutex_clear(&s->lock);
    g_free(s);
}
