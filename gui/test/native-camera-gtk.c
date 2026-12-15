#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "camera_scan_gtk.h"
#include "camera_v4l2.h"
#include "cosign_scan.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static gint opened, closed, decoded, released, variant, previews, received;
static const char *fixture;
static GtkWidget *parent;

int __wrap_lstat(const char *path, struct stat *st)
{
    if (strcmp(path, "/dev/video3")) { errno = ENOENT; return -1; }
    st->st_mode = S_IFCHR;
    return 0;
}
ScrupleCamera *scruple_camera_open(unsigned index, ScrupleCameraJpeg jpeg)
{
    static int fake;
    assert(index == 3 && jpeg);
    g_atomic_int_inc(&opened);
    return (void *)&fake;
}
void scruple_camera_close(ScrupleCamera *camera)
{
    if (camera) g_atomic_int_inc(&closed);
}
ScrupleCameraRead scruple_camera_read(ScrupleCamera *camera, const uint8_t **luma,
    size_t *w, size_t *h)
{
    assert(camera);
    static uint8_t frame[32*24];
    for (size_t y = 0; y < 24; ++y)
        for (size_t x = 0; x < 32; ++x)
            frame[y*32+x] = (uint8_t)x;
    *luma = frame;
    *w = 32;
    *h = 24;
    return SCRUPLE_CAMERA_FRAME;
}
ScrupleCosignScanner *scruple_cosign_scanner_new(void)
{
    static int fake;
    return (void *)&fake;
}
void scruple_cosign_scanner_free(ScrupleCosignScanner *s)
{
    assert(s);
    g_atomic_int_inc(&released);
}
ScrupleCosignScanStatus scruple_cosign_scan_gray(ScrupleCosignScanner *s,
    const uint8_t *p, size_t n, size_t w, size_t h, size_t pitch,
    char out[static SCRUPLE_SCAN_QR_MAX + 1])
{
    assert(s && n == 32*24 && w == 32 && h == 24 && pitch == w && p[31] == 31);
    if (g_atomic_int_add(&decoded, 1) < 2 || variant != 2) return SCRUPLE_SCAN_NONE;
    memcpy(out, fixture, strlen(fixture)+1);
    return SCRUPLE_SCAN_FOUND;
}

static GtkWidget *find(GtkWidget *root, const char *name)
{
    if (!strcmp(gtk_widget_get_name(root), name)) return root;
    if (!GTK_IS_CONTAINER(root)) return NULL;
    GList *children = gtk_container_get_children(GTK_CONTAINER(root));
    GtkWidget *result = NULL;
    for (GList *c = children; c && !result; c = c->next) result = find(c->data, name);
    g_list_free(children);
    return result;
}

static gboolean drive(gpointer unused)
{
    (void)unused;
    GList *windows = gtk_window_list_toplevels();
    GtkWidget *dialog = NULL;
    for (GList *w = windows; w && !dialog; w = w->next)
        if (!strcmp(gtk_widget_get_name(w->data), "cosign-camera-dialog")) dialog = w->data;
    g_list_free(windows);
    assert(dialog);
    if (variant == 0) {
        assert(!opened);
        gtk_dialog_response(GTK_DIALOG(dialog), GTK_RESPONSE_CANCEL);
        return G_SOURCE_REMOVE;
    }
    GtkWidget *start = find(dialog, "cosign-camera-start");
    assert(start);
    if (gtk_widget_get_sensitive(start)) {
        gtk_button_clicked(GTK_BUTTON(start));
        return G_SOURCE_CONTINUE;
    }
    GtkWidget *image = find(dialog, "cosign-camera-preview");
    assert(GTK_IS_IMAGE(image));
    GdkPixbuf *p = gtk_image_get_pixbuf(GTK_IMAGE(image));
    if (!p) return G_SOURCE_CONTINUE;
    const int stride = gdk_pixbuf_get_rowstride(p);
    const guchar *pixels = gdk_pixbuf_read_pixels(p);
    assert(pixels[80*stride+24*3] > pixels[80*stride+230*3]);
    ++previews;
    if (variant == 1) {
        gtk_dialog_response(GTK_DIALOG(dialog), GTK_RESPONSE_CANCEL);
        return G_SOURCE_REMOVE;
    }
    if (variant == 3) {
        gtk_widget_destroy(parent);
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static gboolean capture(const char *code, void *context)
{
    assert(context == &received && variant == 2 && !strcmp(code, fixture));
    ++received;
    return TRUE;
}

int main(int argc, char **argv)
{
    assert(argc == 2 && !strncmp(argv[1], "xslms1:p:", 9) && strlen(argv[1]) <= SCRUPLE_SCAN_QR_MAX);
    fixture = argv[1];
    gtk_init(&argc, &argv);
    for (variant = 0; variant < 4; ++variant) {
        parent = gtk_window_new(GTK_WINDOW_TOPLEVEL);
        g_object_ref_sink(parent);
        g_atomic_int_set(&decoded, 0);
        guint source = g_timeout_add(25, drive, NULL);
        scruple_gui_camera_scan(GTK_WINDOW(parent), capture, &received);
        if (variant == 2) g_source_remove(source);
        assert(opened == variant && closed == variant && released == variant);
        assert(received == (variant >= 2));
        if (variant != 3) gtk_widget_destroy(parent);
        g_object_unref(parent);
    }
    assert(previews >= 2);
    puts("Rendered camera scanner: explicit start, mirrored preview, exact handoff, and inert cancel/teardown.");
    return 0;
}
