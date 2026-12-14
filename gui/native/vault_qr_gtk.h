#ifndef SCRUPLE_GUI_VAULT_QR_GTK_H
#define SCRUPLE_GUI_VAULT_QR_GTK_H
#include <gtk/gtk.h>

GtkWidget *scruple_gui_vault_qr_button(GtkWindow *parent, gboolean managed_devnet);
void scruple_gui_vault_qr_drain(void);

#endif
