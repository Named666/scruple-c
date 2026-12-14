#ifndef SCRUPLE_GUI_VAULT_COSIGN_GTK_H
#define SCRUPLE_GUI_VAULT_COSIGN_GTK_H

#include "devnet.h"
#include <gtk/gtk.h>

/* The host owns node until the toolbar is destroyed. The dialog copies
 * only the private managed devnet's RPC coordinates before starting work. */
GtkWidget *scruple_gui_vault_cosign_button(const ScrupleDevnet *);

#endif
