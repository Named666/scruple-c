#ifndef SCRUPLE_GUI_SOLO_GTK_H
#define SCRUPLE_GUI_SOLO_GTK_H
#include "devnet.h"
#include <gtk/gtk.h>

/* Only called with the exact managed node owned by the host. The node
 * remains alive through the modal operation, including shutdown drain. */
GtkWidget *scruple_gui_solo_button(GtkWindow *, const ScrupleDevnet *);
void scruple_gui_solo_drain(void);

#endif
