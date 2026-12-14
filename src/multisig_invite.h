#ifndef XSL_MULTISIG_INVITE_H
#define XSL_MULTISIG_INVITE_H
#include "multisig_public_pool.h"

enum {
    XSL_MS_INVITE_LABEL = 32,
    XSL_MS_INVITE_CALLBACK = 64,
    /* 241 decoded bytes with tag; ceil(241*4/3) plus prefix and NUL. */
    XSL_MS_INVITE_TEXT = 332
};

typedef struct {
    XslNetwork network;
    uint8_t session[8];
    uint8_t threshold, total_keys, role;
    char name[XSL_MS_INVITE_LABEL + 1], label[XSL_MS_INVITE_LABEL + 1];
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES];
    char callback[XSL_MS_INVITE_CALLBACK + 1]; /* empty means no callback */
    uint32_t account;
    uint16_t pool_size;
} XslMultisigInvite;

/* Exact Rust v0.0.7 invite codec. Validates shape, UTF-8, domain tag and
 * canonical private URL syntax only. The tag is for integrity, not proof of
 * possession. Callers must verify network, session and keys independently.
 * There is no connection, signing, persistence or trust decision in the codec. */
int xsl_multisig_invite_encode(const XslMultisigInvite *, char *, size_t cap, size_t *written);
int xsl_multisig_invite_decode(const char *, size_t n, XslMultisigInvite *);
#endif
