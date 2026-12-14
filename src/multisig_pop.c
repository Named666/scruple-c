#include "multisig_pop.h"
#include "sqisign.h"
#include "blake3.h"

#include <string.h>

static int network_ok(XslNetwork network)
{
    return network == XSL_MAINNET || network == XSL_TESTNET || network == XSL_DEVNET;
}

static void hash_prefix(blake3_hasher *h, const char *domain, XslNetwork network)
{
    uint8_t net = (uint8_t)network;
    blake3_hasher_init(h);
    blake3_hasher_update(h, domain, strlen(domain));
    blake3_hasher_update(h, &net, 1);
}

int xsl_multisig_response_digest(XslNetwork network, const uint8_t session[8],
    const uint8_t initiator[XSL_SQISIGN_KEY_BYTES], const uint8_t cosigner[XSL_SQISIGN_KEY_BYTES],
    const uint8_t *extra_keys, size_t extra_count, XslHash out)
{
    if (!network_ok(network) || !session || !initiator || !cosigner || !out ||
        extra_count >= XSL_VAULT_MAX_POOL || (extra_count && !extra_keys)) return 0;
    blake3_hasher h;
    hash_prefix(&h, extra_count ? "scruple-ms-pop-v2" : "scruple-ms-pop-v1", network);
    blake3_hasher_update(&h, session, 8);
    blake3_hasher_update(&h, initiator, XSL_SQISIGN_KEY_BYTES);
    blake3_hasher_update(&h, cosigner, XSL_SQISIGN_KEY_BYTES);
    if (extra_count) {
        const size_t total = extra_count + 1;
        const uint8_t pool_size[2] = {(uint8_t)total, (uint8_t)(total >> 8)};
        XslHash pool;
        blake3_hasher inner;
        blake3_hasher_init(&inner);
        blake3_hasher_update(&inner, extra_keys, extra_count * XSL_SQISIGN_KEY_BYTES);
        blake3_hasher_finalize(&inner, pool, sizeof pool);
        blake3_hasher_update(&h, pool_size, sizeof pool_size);
        blake3_hasher_update(&h, pool, sizeof pool);
    }
    blake3_hasher_finalize(&h, out, XSL_HASH_SIZE);
    return 1;
}

int xsl_multisig_key_share_digest(XslNetwork network, const uint8_t cosigner[XSL_SQISIGN_KEY_BYTES],
                                 XslHash out)
{
    if (!network_ok(network) || !cosigner || !out) return 0;
    blake3_hasher h;
    hash_prefix(&h, "scruple-ms-key-v1", network);
    blake3_hasher_update(&h, cosigner, XSL_SQISIGN_KEY_BYTES);
    blake3_hasher_finalize(&h, out, XSL_HASH_SIZE);
    return 1;
}

XslMultisigProofStatus xsl_multisig_response_verify(const XslMultisigResponseProof *p,
    XslNetwork expected, const uint8_t session[8], const uint8_t initiator[XSL_SQISIGN_KEY_BYTES],
    XslVerifySignature verify, void *verify_context, int (*cancelled)(void *), void *cancel_context)
{
    const uint8_t zero[8] = {0};
    if (!p || !session || !initiator || !verify || !network_ok(expected) || !network_ok(p->network) ||
        !memcmp(p->session, zero, sizeof zero) ||
        p->extra_count >= XSL_VAULT_MAX_POOL || (p->extra_count && !p->extra_keys)) return XSL_MS_POP_INVALID;
    if (expected != p->network) return XSL_MS_POP_WRONG_NETWORK;
    if (memcmp(session, p->session, sizeof zero)) return XSL_MS_POP_WRONG_SESSION;
    if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
    if (!xsl_sqi_validate_public_curve(p->key)) return XSL_MS_POP_BAD_CURVE;
    for (size_t i = 0; i < p->extra_count; ++i) {
        if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
        if (!xsl_sqi_validate_public_curve(p->extra_keys + i * XSL_SQISIGN_KEY_BYTES))
            return XSL_MS_POP_BAD_CURVE;
    }
    XslHash digest;
    if (!xsl_multisig_response_digest(expected, session, initiator, p->key, p->extra_keys, p->extra_count, digest))
        return XSL_MS_POP_INVALID;
    if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
    int verdict = verify(verify_context, p->key, digest, p->signature);
    if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
    if (verdict < 0) return XSL_MS_POP_BACKEND;
    return verdict == 1 ? XSL_MS_POP_OK : XSL_MS_POP_BAD_SIGNATURE;
}
