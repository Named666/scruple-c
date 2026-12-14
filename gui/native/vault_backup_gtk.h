#ifndef SCRUPLE_GUI_VAULT_BACKUP_GTK_H
#define SCRUPLE_GUI_VAULT_BACKUP_GTK_H
#include <gtk/gtk.h>
#include "multisig_backup_json.h"

GtkWidget *scruple_gui_vault_backup_button(GtkWindow *parent, gboolean managed_devnet);
/* Callback takes ownership only on TRUE. Both windows are borrowed for the
 * callback. No action is offered until a devnet preview has been verified. */
typedef gboolean (*ScrupleVaultRestore)(GtkWindow *host, GtkWindow *dialog, XslBackupRecord *);
GtkWidget *scruple_gui_vault_backup_button_with_restore(GtkWindow *, gboolean, ScrupleVaultRestore);
/* Called after closing the host window, which cancels any preview. */
void scruple_gui_vault_backup_drain(void);

#endif
