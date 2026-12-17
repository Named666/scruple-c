#include "multisig_key_share.h"
#include "multisig_qr_internal.h"
#include "base64url.h"
#include "sqisign.h"

#include <string.h>

enum {
    SHARE_MIN = 4 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES + XSL_MSQR_TAG,
    SHARE_MAX = SHARE_MIN + XSL_MSQR_LABEL
};

static int network_ok(XslNetwork n)
{
    return n == XSL_MAINNET || n == XSL_TESTNET || n == XSL_DEVNET;
}

static int valid(const XslMultisigKeyShare *share)
{
    return share && network_ok(share->network) && share->role <= 3 && xsl_msqr_label(share->label);
}

int xsl_multisig_key_share_encode(const XslMultisigKeyShare *share, char *out, size_t cap, size_t *written)
{
    if (!written || !valid(share)) return 0;
    uint8_t data[SHARE_MAX], *p = data;
    *p++ = 1;
    *p++ = (uint8_t)share->network;
    *p++ = share->role;
    p = xsl_msqr_put_string(p, share->label);
    memcpy(p, share->key, sizeof share->key);
    p += sizeof share->key;
    memcpy(p, share->signature, sizeof share->signature);
    p += sizeof share->signature;
    xsl_msqr_tag(p, 'k', data, (size_t)(p-data));
    size_t n = (size_t)(p-data) + XSL_MSQR_TAG, encoded;
    if (!xsl_base64url_encode(data, n, NULL, 0, &encoded)) return 0;
    if (out) {
        if (cap <= XSL_MSQR_PREFIX + encoded ||
            !xsl_base64url_encode(data, n, out + XSL_MSQR_PREFIX, cap-XSL_MSQR_PREFIX, &encoded)) return 0;
        memcpy(out, "xslms1:k:", XSL_MSQR_PREFIX);
    }
    *written = XSL_MSQR_PREFIX + encoded;
    return 1;
}

int xsl_multisig_key_share_decode(const char *text, size_t size, XslMultisigKeyShare *out)
{
    if (!text || !out || size <= XSL_MSQR_PREFIX ||
        size > XSL_MSQR_PREFIX + (SHARE_MAX * 4 + 2) / 3 || !xsl_msqr_prefix(text, 'k')) return 0;
    uint8_t data[SHARE_MAX], tag[XSL_MSQR_TAG];
    size_t n;
    if (!xsl_base64url_decode(text + XSL_MSQR_PREFIX, size - XSL_MSQR_PREFIX, data, sizeof data, &n) ||
        n < SHARE_MIN) return 0;
    const size_t body = n-XSL_MSQR_TAG;
    xsl_msqr_tag(tag, 'k', data, body);
    if (memcmp(tag, data+body, sizeof tag)) return 0;
    XslMsQrReader reader = {data, body};
    XslMultisigKeyShare share = {0};
    uint8_t version, network;
    if (!xsl_msqr_take(&reader, &version, 1) || version != 1 ||
        !xsl_msqr_take(&reader, &network, 1) || network > 2 ||
        !xsl_msqr_take(&reader, &share.role, 1) ||
        !xsl_msqr_get_string(&reader, share.label, sizeof share.label) ||
        !xsl_msqr_take(&reader, share.key, sizeof share.key) ||
        !xsl_msqr_take(&reader, share.signature, sizeof share.signature) || reader.left) return 0;
    share.network = (XslNetwork)network;
    if (!valid(&share)) return 0;
    *out = share;
    return 1;
}

XslMultisigProofStatus xsl_multisig_key_share_verify(const XslMultisigKeyShare *share,
    XslNetwork expected, XslVerifySignature verify, void *verify_context,
    int (*cancelled)(void *), void *cancel_context)
{
    if (!valid(share) || !network_ok(expected) || !verify) return XSL_MS_POP_INVALID;
    if (expected != share->network) return XSL_MS_POP_WRONG_NETWORK;
    if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
    if (!xsl_sqi_validate_public_curve(share->key)) return XSL_MS_POP_BAD_CURVE;
    XslHash digest;
    if (!xsl_multisig_key_share_digest(expected, share->key, digest)) return XSL_MS_POP_INVALID;
    if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
    const int verdict = verify(verify_context, share->key, digest, share->signature);
    if (cancelled && cancelled(cancel_context)) return XSL_MS_POP_CANCELLED;
    if (verdict < 0) return XSL_MS_POP_BACKEND;
    return verdict == 1 ? XSL_MS_POP_OK : XSL_MS_POP_BAD_SIGNATURE;
}
