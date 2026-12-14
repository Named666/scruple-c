#ifndef SCRUPLE_GUI_VAULT_BACKUP_GTK_H
#define SCRUPLE_GUI_VAULT_BACKUP_GTK_H
#include <gtk/gtk.h>

GtkWidget *scruple_gui_vault_backup_button(GtkWindow *parent, gboolean managed_devnet);
/* Called after closing the host window, which cancels any preview. */
void scruple_gui_vault_backup_drain(void);

#endif
