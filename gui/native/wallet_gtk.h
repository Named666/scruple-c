#ifndef SCRUPLE_GUI_WALLET_GTK_H
#define SCRUPLE_GUI_WALLET_GTK_H
#include <gtk/gtk.h>
GtkWidget *scruple_gui_wallet_toolbar(GtkWindow *, gboolean owns_devnet);
void scruple_gui_wallet_rpc(const char *loopback, const char *cookie, const char *owned_directory);
void scruple_gui_wallet_catalog_directory(const char *directory);
void scruple_gui_wallet_drain(void);
#endif
