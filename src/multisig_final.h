#ifndef XSL_MULTISIG_FINAL_H
#define XSL_MULTISIG_FINAL_H

#include "multisig_invite.h"

typedef struct {
    XslNetwork network;
    uint8_t session[8], threshold, count;
    uint32_t account;
    char name[XSL_MS_INVITE_LABEL + 1];
    XslMultisigPublicPool pools[XSL_MAX_MULTISIG_KEYS];
    uint8_t roles[XSL_MAX_MULTISIG_KEYS];
    char labels[XSL_MAX_MULTISIG_KEYS][XSL_MS_INVITE_LABEL + 1];
} XslMultisigFinal;

typedef struct {
    XslMultisigIdentity identity;
    int known_key_index; /* -1 absent/not supplied; index-0 public membership only. */
} XslMultisigFinalView;

typedef enum {
    XSL_MS_FINAL_OK, XSL_MS_FINAL_INVALID, XSL_MS_FINAL_WRONG_NETWORK,
    XSL_MS_FINAL_WRONG_SESSION, XSL_MS_FINAL_BAD_CURVE, XSL_MS_FINAL_CANCELLED
} XslMultisigFinalStatus;

/* Rust v0.0.7 final vault QR. Order is canonical by the first public key;
 * the decoder does not silently sort. It verifies framing, not key curves or
 * ownership. Successful decode owns all spans; free only decoded objects. */
int xsl_multisig_final_encode(const XslMultisigFinal *, char *, size_t cap, size_t *written);
int xsl_multisig_final_decode(const char *, size_t, XslMultisigFinal **);
void xsl_multisig_final_free(XslMultisigFinal *);

/* Verify every public curve in the active and reserve pools before viewing.
 * An optional expected session must come from local state; NULL is for an
 * explicit offline preview without a session. No writes or trust decisions. */
XslMultisigFinalStatus xsl_multisig_final_inspect(const XslMultisigFinal *,
    XslNetwork expected, const uint8_t session[8],
    const uint8_t known_key[XSL_SQISIGN_KEY_BYTES], int (*cancelled)(void *),
    void *context, XslMultisigFinalView *);

#endif
