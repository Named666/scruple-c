#ifndef SCRUPLE_GUI_VAULT_PAIR_GTK_H
#define SCRUPLE_GUI_VAULT_PAIR_GTK_H
#include <gtk/gtk.h>
#include "wallet_lock.h"
#include <sys/stat.h>

/* Modal managed-devnet operation. Caller retains the wallet lease, keeps
 * other wallet operations disabled, and pins the reviewed revision. */
void scruple_gui_vault_pair_run(GtkWindow *, const char *, const XslWalletLock *, const struct stat *);

#endif
