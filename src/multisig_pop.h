#ifndef XSL_MULTISIG_POP_H
#define XSL_MULTISIG_POP_H

#include "block.h"
#include "multisig_public_pool.h"

/* Input public keys are raw SQIsign Level I bytes, extras contiguous. These
 * routines only derive the Rust v0.0.7 signed digest or verify an existing
 * proof; no signing, identity trust, network request, or wallet update. */
int xsl_multisig_response_digest(XslNetwork, const uint8_t session[8],
    const uint8_t initiator[XSL_SQISIGN_KEY_BYTES], const uint8_t cosigner[XSL_SQISIGN_KEY_BYTES],
    const uint8_t *extra_keys, size_t extra_count, XslHash out);
int xsl_multisig_key_share_digest(XslNetwork, const uint8_t cosigner[XSL_SQISIGN_KEY_BYTES],
    XslHash out);

typedef struct {
    uint8_t session[8];
    XslNetwork network;
    uint8_t key[XSL_SQISIGN_KEY_BYTES], signature[XSL_SQISIGN_SIG_BYTES];
    const uint8_t *extra_keys;
    size_t extra_count;
} XslMultisigResponseProof;

typedef enum {
    XSL_MS_POP_OK, XSL_MS_POP_INVALID, XSL_MS_POP_WRONG_NETWORK, XSL_MS_POP_WRONG_SESSION,
    XSL_MS_POP_BAD_CURVE, XSL_MS_POP_BAD_SIGNATURE, XSL_MS_POP_CANCELLED, XSL_MS_POP_BACKEND
} XslMultisigProofStatus;

/* Verify a response using the session network/id/initiator key from local
 * state, not echoed by the scanned response. Policy checks (requested pool
 * size, different cosigners, number of slots) are the pairing UI's job. */
XslMultisigProofStatus xsl_multisig_response_verify(const XslMultisigResponseProof *,
    XslNetwork expected, const uint8_t session[8], const uint8_t initiator[XSL_SQISIGN_KEY_BYTES],
    XslVerifySignature verify, void *verify_context, int (*cancelled)(void *), void *cancel_context);
#endif
