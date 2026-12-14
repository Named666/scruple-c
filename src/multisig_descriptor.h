#ifndef XSL_MULTISIG_DESCRIPTOR_H
#define XSL_MULTISIG_DESCRIPTOR_H

#include "address.h"

enum { XSL_VAULT_SECURITY_CODE_CAP = 10 };
typedef struct {
    uint8_t threshold, key_count;
    uint8_t keys[XSL_MAX_MULTISIG_KEYS][XSL_SQISIGN_KEY_BYTES];
} XslMultisigDescriptor;

typedef struct {
    XslHash hash;
    char address[XSL_ADDRESS_TEXT_MAX];
    char security_code[XSL_VAULT_SECURITY_CODE_CAP];
    size_t auth_bytes;
} XslMultisigIdentity;

/* Accepts key_count consecutive raw public keys in any order and produces
 * canonical Rust v0.0.7 ordering. This is a public descriptor, not a proof
 * of ownership or validation of the SQIsign curves. Output unchanged on failure. */
int xsl_multisig_descriptor(uint8_t threshold, size_t key_count, const uint8_t *keys,
                            XslMultisigDescriptor *);
/* Checks that the descriptor is canonical; formats the public address,
 * security code, and finalized auth length. Does not read/write a wallet. */
int xsl_multisig_identity(XslNetwork, const XslMultisigDescriptor *, XslMultisigIdentity *);

#endif
