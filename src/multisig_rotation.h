#ifndef XSL_MULTISIG_ROTATION_H
#define XSL_MULTISIG_ROTATION_H
#include "multisig_public_pool.h"

typedef struct {
    uint32_t receive, change;
} XslMultisigCursors;

typedef struct {
    uint32_t index;
    int exhausted; /* Rust compatibility returned its fallback, not a fresh address. */
    XslMultisigIdentity identity;
} XslMultisigReceive;

uint32_t xsl_multisig_scan_window_end(uint32_t pool, XslMultisigCursors,
                                      const uint32_t *highest_used, uint32_t gap);
/* Mirrors persisted Rust v0.0.7 selection: prefer even receive cursor,
 * fall back to index zero if the saved cursor is out of range. */
int xsl_multisig_saved_receive(XslNetwork, const XslMultisigPublicVault *,
                              XslMultisigCursors, XslMultisigReceive *);
/* Callback looks up the active-chain used-address set: 0 unused, 1 used,
 * negative unavailable/cancel. No wallet mutation or RPC. Callers must
 * separately verify active tip identity and not treat exhausted as fresh. */
int xsl_multisig_next_unused(XslNetwork, const XslMultisigPublicVault *,
    XslMultisigCursors, int change, int (*used)(void *, const XslHash), void *,
    XslMultisigReceive *);

#endif
