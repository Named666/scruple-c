#ifndef SCRUPLE_GUI_CAMERA_SCAN_GTK_H
#define SCRUPLE_GUI_CAMERA_SCAN_GTK_H
#include <gtk/gtk.h>

/* The receiver works on the GTK thread. Return TRUE to stop after a complete
 * request, FALSE to keep collecting frames. The input lives for this call. */
typedef gboolean (*ScrupleCameraCode)(const char *, void *);
void scruple_gui_camera_scan(GtkWindow *, ScrupleCameraCode, void *);
#endif
