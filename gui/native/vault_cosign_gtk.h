#ifndef SCRUPLE_GUI_VAULT_COSIGN_GTK_H
#define SCRUPLE_GUI_VAULT_COSIGN_GTK_H

#include "devnet.h"
#include "wallet_vault_catalog.h"
#include <gtk/gtk.h>

/* The host owns node until the toolbar is destroyed. The dialog copies
 * only the private managed devnet's RPC coordinates before starting work. */
GtkWidget *scruple_gui_vault_cosign_button(const ScrupleDevnet *);

/* match runs on the review worker. context remains owned by parent
 * through the worker's final reference; parent destruction cancels review.
 * managed permits confirmed submission only for this host's private daemon. */
typedef XslWalletVaultPageStatus (*ScrupleGuiVaultMatch)(void *,
    const XslCosignInspection *, GCancellable *, XslWalletSavedVaultReview *);
typedef XslWalletVaultPageStatus (*ScrupleGuiVaultSign)(void *, const char *,
    const XslRpcPin *, const XslCosignRequest *, const XslCosignInspection *, size_t,
    const uint8_t *explicit_stored_public_key, GCancellable *, char **, size_t *, size_t *);
void scruple_gui_vault_cosign_open_selected(GtkWindow *parent,
    const XslRpcClient *, const char *vault_code, ScrupleGuiVaultMatch, ScrupleGuiVaultSign,
    void *context, GDestroyNotify release_context, gboolean managed);

#endif
