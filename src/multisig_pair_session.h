#ifndef XSL_MULTISIG_PAIR_SESSION_H
#define XSL_MULTISIG_PAIR_SESSION_H

#include "multisig_final.h"
#include "multisig_key_share.h"
#include "multisig_response.h"

typedef struct XslMultisigPairSession XslMultisigPairSession;

/* Owned public-only session. Initialize from a locally generated invite and
 * already derived public pools. Slot zero is local; other slots are devices.
 * No LAN callback, wallet/private material, or implicit networking. */
XslMultisigPairSession *xsl_multisig_pair_new(const XslMultisigInvite *,
    const XslMultisigPublicPool *local, int (*cancelled)(void *), void *context);
void xsl_multisig_pair_free(XslMultisigPairSession *);
size_t xsl_multisig_pair_pending(const XslMultisigPairSession *);
uint16_t xsl_multisig_pair_pool_size(const XslMultisigPairSession *);
/* Invite metadata identifies the local initiator, not the target device. */
int xsl_multisig_pair_invite(const XslMultisigPairSession *, XslMultisigInvite *);

typedef enum {
    XSL_MS_PAIR_OK, XSL_MS_PAIR_INVALID, XSL_MS_PAIR_PROOF, XSL_MS_PAIR_POOL,
    XSL_MS_PAIR_COLLISION, XSL_MS_PAIR_FULL, XSL_MS_PAIR_DOWNGRADE,
    XSL_MS_PAIR_RESOURCE, XSL_MS_PAIR_CANCELLED
} XslMultisigPairStatus;

/* Prefer the selected unfilled device slot; otherwise the first unfilled one.
 * A standalone share is intentionally a separate path, with network/key
 * proof only. Set allow_downgrade only after explicit approval; failed or
 * declined operations leave all slots unchanged. The verifier and cancellation
 * callbacks must not reenter the same session. */
XslMultisigPairStatus xsl_multisig_pair_accept(XslMultisigPairSession *, size_t preferred,
    const XslMultisigResponse *, int allow_downgrade, XslVerifySignature, void *verify_context,
    int (*cancelled)(void *), void *cancel_context, XslMultisigProofStatus *proof);
XslMultisigPairStatus xsl_multisig_pair_accept_share(XslMultisigPairSession *, size_t preferred,
    const XslMultisigKeyShare *, int allow_downgrade, XslVerifySignature, void *verify_context,
    int (*cancelled)(void *), void *cancel_context, XslMultisigProofStatus *proof);

/* Intended for explicitly trusted paper recovery public keys. A raw key has
 * no proof of possession or network tag. Validate the curve and reject
 * reused keys before allowing the explicit single-address downgrade. */
XslMultisigPairStatus xsl_multisig_pair_accept_paper_key(XslMultisigPairSession *, size_t preferred,
    const uint8_t key[XSL_SQISIGN_KEY_BYTES], int allow_downgrade,
    int (*cancelled)(void *), void *cancel_context);

/* Requires all slots. A borrowed canonical view; never free it with
 * xsl_multisig_final_free. Do not use it after changing/freeing the session. */
int xsl_multisig_pair_final(const XslMultisigPairSession *, int compact, XslMultisigFinal *);

#endif
