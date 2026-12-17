#ifndef SCRUPLE_GUI_WALLET_GTK_H
#define SCRUPLE_GUI_WALLET_GTK_H
#include <gtk/gtk.h>
#include "multisig_backup_json.h"
GtkWidget *scruple_gui_wallet_toolbar(GtkWindow *, gboolean owns_devnet);
void scruple_gui_wallet_rpc(const char *loopback, const char *cookie, const char *owned_directory);
void scruple_gui_wallet_catalog_directory(const char *directory);
void scruple_gui_wallet_drain(void);
/* Queue native startup selection after showing the host. An explicit path
 * takes precedence over a name from the configured discovery directory. */
void scruple_gui_wallet_startup(GtkWindow *, const char *explicit_file, const char *name);

/* Native reviewed devnet restore. TRUE means the asynchronous worker owns
 * the verified record; FALSE leaves ownership with the preview dialog. */
gboolean scruple_gui_wallet_restore_vault(GtkWindow *, GtkWindow *, XslBackupRecord *);

#endif
