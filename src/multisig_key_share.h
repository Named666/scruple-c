#ifndef XSL_MULTISIG_KEY_SHARE_H
#define XSL_MULTISIG_KEY_SHARE_H

#include "multisig_pop.h"
#include "multisig_invite.h"

typedef struct {
    XslNetwork network;
    uint8_t role;
    char label[XSL_MS_INVITE_LABEL + 1];
    uint8_t key[XSL_SQISIGN_KEY_BYTES], signature[XSL_SQISIGN_SIG_BYTES];
} XslMultisigKeyShare;

/* Rust v0.0.7 standalone xslms1:k framing. Decode checks integrity only and
 * leaves output untouched on failure. Only the key and network are signed;
 * the role and label are hints, and no pairing session is authenticated. */
int xsl_multisig_key_share_encode(const XslMultisigKeyShare *, char *, size_t cap, size_t *written);
int xsl_multisig_key_share_decode(const char *, size_t, XslMultisigKeyShare *);
XslMultisigProofStatus xsl_multisig_key_share_verify(const XslMultisigKeyShare *,
    XslNetwork expected, XslVerifySignature verify, void *verify_context,
    int (*cancelled)(void *), void *cancel_context);

#endif
