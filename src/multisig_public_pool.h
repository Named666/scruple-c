#ifndef XSL_MULTISIG_PUBLIC_POOL_H
#define XSL_MULTISIG_PUBLIC_POOL_H

#include "multisig_descriptor.h"

enum { XSL_VAULT_MAX_POOL = 20000 };
typedef struct {
    /* Contiguous active and optional reserve arrays of 83-byte public keys. */
    const uint8_t *active, *reserve;
    uint32_t active_count, reserve_count;
} XslMultisigPublicPool;

typedef struct {
    uint8_t threshold;
    uint32_t account;
    size_t count;
    const XslMultisigPublicPool *cosigners;
} XslMultisigPublicVault;

/* Compute a rotated descriptor. The persisted cosigner order is by index-0
 * key; at every other index, the selected keys are sorted for the descriptor.
 * This checks the supplied shape/index and the queried keys, not every index. */
int xsl_multisig_pool_descriptor(const XslMultisigPublicVault *, uint32_t index,
                                XslMultisigDescriptor *);
/* Structural validation only, including canonical order and uniqueness at
 * all active indices. Does not authenticate possession or check the curves. */
int xsl_multisig_pool_validate(const XslMultisigPublicVault *);

/* Compare the canonical index-0 hash, check all rotated index duplicates,
 * and commit the network, policy, pools and reserves exactly as v0.0.7.
 * Public bytes are borrowed for the duration of the call, outputs are
 * untouched on failure. No proof of possession or curve validation. */
int xsl_multisig_pool_checksum(XslNetwork, const XslMultisigPublicVault *,
                              const XslHash expected_id, XslHash checksum);

#endif
