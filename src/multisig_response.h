#ifndef XSL_MULTISIG_RESPONSE_H
#define XSL_MULTISIG_RESPONSE_H

#include "multisig_invite.h"
#include "multisig_pop.h"

typedef struct {
    XslMultisigResponseProof proof;
    uint8_t role;
    char label[XSL_MS_INVITE_LABEL + 1];
} XslMultisigResponse;

/* Offline Rust v0.0.7 response framing. The encoder borrows the struct and
 * extra-key array. A successfully decoded record owns all borrowed fields
 * and must be released with xsl_multisig_response_free. The wire decoder
 * verifies only the integrity tag; verify proof against the local session
 * before selecting this cosigner. Outputs unchanged on failure. */
int xsl_multisig_response_encode(const XslMultisigResponse *, char *, size_t cap, size_t *written);
int xsl_multisig_response_decode(const char *, size_t size, XslMultisigResponse **);
void xsl_multisig_response_free(XslMultisigResponse *);

#endif
