#include "multisig_response.h"
#include "multisig_qr_internal.h"
#include "base64url.h"

#include <stdlib.h>
#include <string.h>

enum {
    RESPONSE_BASE = 12 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES,
    RESPONSE_MAX = RESPONSE_BASE + XSL_MSQR_LABEL + 2 +
                   (XSL_VAULT_MAX_POOL - 1) * XSL_SQISIGN_KEY_BYTES + XSL_MSQR_TAG
};

static int shape(const XslMultisigResponse *r)
{
    const uint8_t zero[8] = {0};
    return r && (r->proof.network == XSL_MAINNET || r->proof.network == XSL_TESTNET ||
                 r->proof.network == XSL_DEVNET) &&
        memcmp(r->proof.session, zero, sizeof zero) && r->role <= 3 &&
        r->proof.extra_count < XSL_VAULT_MAX_POOL && (!r->proof.extra_count || r->proof.extra_keys) &&
        xsl_msqr_label(r->label);
}

int xsl_multisig_response_encode(const XslMultisigResponse *r, char *out, size_t cap, size_t *written)
{
    if (!written || !shape(r)) return 0;
    const size_t count = r->proof.extra_count, extra_bytes = count * XSL_SQISIGN_KEY_BYTES;
    size_t n = RESPONSE_BASE + strlen(r->label) + (count ? 2 + extra_bytes : 0) + XSL_MSQR_TAG;
    size_t encoded;
    /* Dummy non-null byte for size query; the encoder never reads its input
     * in the sizing path. */
    uint8_t dummy = 0;
    if (!xsl_base64url_encode(&dummy, n, NULL, 0, &encoded) || (out && cap <= XSL_MSQR_PREFIX + encoded))
        return 0;
    if (out) {
        uint8_t *data = malloc(n);
        if (!data) return 0;
        uint8_t *p = data;
        *p++ = count ? 2 : 1;
        *p++ = (uint8_t)r->proof.network;
        memcpy(p, r->proof.session, sizeof r->proof.session);
        p += sizeof r->proof.session;
        *p++ = r->role;
        p = xsl_msqr_put_string(p, r->label);
        memcpy(p, r->proof.key, sizeof r->proof.key);
        p += sizeof r->proof.key;
        memcpy(p, r->proof.signature, sizeof r->proof.signature);
        p += sizeof r->proof.signature;
        if (count) {
            *p++ = (uint8_t)count;
            *p++ = (uint8_t)(count >> 8);
            memcpy(p, r->proof.extra_keys, extra_bytes);
            p += extra_bytes;
        }
        xsl_msqr_tag(p, 'r', data, (size_t)(p-data));
        int ok = xsl_base64url_encode(data, n, out + XSL_MSQR_PREFIX, cap-XSL_MSQR_PREFIX, &encoded);
        free(data);
        if (!ok) return 0;
        memcpy(out, "xslms1:r:", XSL_MSQR_PREFIX);
    }
    *written = XSL_MSQR_PREFIX + encoded;
    return 1;
}

int xsl_multisig_response_decode(const char *text, size_t size, XslMultisigResponse **out)
{
    if (!text || !out || size <= XSL_MSQR_PREFIX ||
        size > XSL_MSQR_PREFIX + (RESPONSE_MAX * 4 + 2) / 3 || !xsl_msqr_prefix(text, 'r')) return 0;
    text += XSL_MSQR_PREFIX;
    size -= XSL_MSQR_PREFIX;
    size_t n;
    if (!xsl_base64url_decode(text, size, NULL, 0, &n) ||
        n < RESPONSE_BASE + XSL_MSQR_TAG || n > RESPONSE_MAX) return 0;
    uint8_t *data = malloc(n);
    if (!data) return 0;
    int ok = 0;
    if (!xsl_base64url_decode(text, size, data, n, &n)) goto done;
    uint8_t expected[XSL_MSQR_TAG], version, net;
    const size_t body = n - XSL_MSQR_TAG;
    xsl_msqr_tag(expected, 'r', data, body);
    unsigned diff = 0;
    for (size_t i = 0; i < XSL_MSQR_TAG; ++i) diff |= expected[i] ^ data[body+i];
    if (diff) goto done;
    XslMsQrReader rd = {data, body};
    XslMultisigResponse r = {0};
    if (!xsl_msqr_take(&rd, &version, 1) || (version != 1 && version != 2) ||
        !xsl_msqr_take(&rd, &net, 1) || net > 2 ||
        !xsl_msqr_take(&rd, r.proof.session, sizeof r.proof.session) ||
        !xsl_msqr_take(&rd, &r.role, 1) ||
        !xsl_msqr_get_string(&rd, r.label, sizeof r.label) ||
        !xsl_msqr_take(&rd, r.proof.key, sizeof r.proof.key) ||
        !xsl_msqr_take(&rd, r.proof.signature, sizeof r.proof.signature)) goto done;
    r.proof.network = (XslNetwork)net;
    if (version == 2) {
        uint8_t raw[2];
        if (!xsl_msqr_take(&rd, raw, sizeof raw)) goto done;
        r.proof.extra_count = raw[0] | (unsigned)raw[1] << 8;
        if (r.proof.extra_count) r.proof.extra_keys = rd.p;
    }
    if (!shape(&r) || rd.left != r.proof.extra_count * XSL_SQISIGN_KEY_BYTES) goto done;
    XslMultisigResponse *copy = malloc(sizeof *copy + rd.left);
    if (!copy) goto done;
    *copy = r;
    if (rd.left) {
        memcpy(copy + 1, rd.p, rd.left);
        copy->proof.extra_keys = (const uint8_t *)(copy + 1);
    }
    *out = copy;
    ok = 1;
done:
    free(data);
    return ok;
}

void xsl_multisig_response_free(XslMultisigResponse *r)
{
    free(r);
}
