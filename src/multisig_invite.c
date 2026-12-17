#include "multisig_invite.h"
#include "base64url.h"
#include "multisig_qr_internal.h"

#include <string.h>

enum { INVITE_BODY = 12 + 2 * (1 + XSL_MSQR_LABEL) +
    1 + XSL_SQISIGN_KEY_BYTES + 1 + XSL_MS_INVITE_CALLBACK + 6 };

static int decimal(const char **p, const char *end, unsigned limit, unsigned *value)
{
    const char *s = *p;
    if (s == end || *s < '0' || *s > '9') return 0;
    if (end - s >= 2 && *s == '0' && s[1] >= '0' && s[1] <= '9') return 0;
    unsigned v = 0;
    do {
        unsigned d = (unsigned)(*s - '0');
        if (v > (limit - d) / 10) return 0;
        v = 10 * v + d;
        ++s;
    } while (s != end && *s >= '0' && *s <= '9');
    *p = s;
    *value = v;
    return 1;
}

static int valid_callback(const char text[static XSL_MS_INVITE_CALLBACK + 1])
{
    size_t n = xsl_msqr_length(text, XSL_MS_INVITE_CALLBACK + 1);
    if (!n) return 1;
    if (n > XSL_MS_INVITE_CALLBACK || n < 12 || memcmp(text, "http://", 7) ||
        memcmp(text + n - 5, "/pair", 5)) return 0;
    const char *p = text + 7, *end = text + n - 5;
    unsigned address[4], port;
    for (size_t i = 0; i < 4; ++i)
        if (!decimal(&p, end, 255, &address[i]) || p == end || *p++ != (i == 3 ? ':' : '.')) return 0;
    int private = address[0] == 10 || (address[0] == 172 && address[1] >= 16 && address[1] <= 31) ||
                  (address[0] == 192 && address[1] == 168);
    return private && decimal(&p, end, 65535, &port) && p == end && port >= 1024;
}

static int valid(const XslMultisigInvite *v)
{
    const uint8_t zero[8] = {0};
    return v && (v->network == XSL_MAINNET || v->network == XSL_TESTNET || v->network == XSL_DEVNET) &&
        memcmp(v->session, zero, sizeof zero) && v->total_keys && v->total_keys <= XSL_MAX_MULTISIG_KEYS &&
        v->threshold && v->threshold <= v->total_keys && v->role < 4 && v->pool_size <= XSL_VAULT_MAX_POOL &&
        xsl_msqr_label(v->name) && xsl_msqr_label(v->label) && valid_callback(v->callback);
}

int xsl_multisig_invite_encode(const XslMultisigInvite *v, char *out, size_t cap, size_t *written)
{
    if (!written || !valid(v)) return 0;
    uint8_t body[INVITE_BODY + XSL_MSQR_TAG], *p = body;
    const uint16_t pool = v->pool_size ? v->pool_size : 1;
    const int v2 = v->account != 0 || pool > 1;
    *p++ = v2 ? 2 : 1;
    *p++ = (uint8_t)v->network;
    memcpy(p, v->session, sizeof v->session);
    p += sizeof v->session;
    *p++ = v->threshold;
    *p++ = v->total_keys;
    p = xsl_msqr_put_string(p, v->name);
    *p++ = v->role;
    p = xsl_msqr_put_string(p, v->label);
    memcpy(p, v->public_key, sizeof v->public_key);
    p += sizeof v->public_key;
    p = xsl_msqr_put_string(p, v->callback);
    if (v2) {
        for (unsigned i = 0; i < 4; ++i) *p++ = (uint8_t)(v->account >> (8 * i));
        *p++ = (uint8_t)pool;
        *p++ = (uint8_t)(pool >> 8);
    }
    xsl_msqr_tag(p, 'i', body, (size_t)(p - body));
    size_t len = (size_t)(p - body) + XSL_MSQR_TAG, encoded;
    if (!xsl_base64url_encode(body, len, NULL, 0, &encoded) || (out && cap <= XSL_MSQR_PREFIX + encoded))
        return 0;
    if (out) {
        if (!xsl_base64url_encode(body, len, out + XSL_MSQR_PREFIX, cap - XSL_MSQR_PREFIX, &encoded)) return 0;
        memcpy(out, "xslms1:i:", XSL_MSQR_PREFIX);
    }
    *written = XSL_MSQR_PREFIX + encoded;
    return 1;
}

int xsl_multisig_invite_decode(const char *text, size_t n, XslMultisigInvite *out)
{
    uint8_t data[INVITE_BODY + XSL_MSQR_TAG], expected[XSL_MSQR_TAG], version, network;
    size_t decoded;
    if (!text || !out || n <= XSL_MSQR_PREFIX || n >= XSL_MS_INVITE_TEXT || !xsl_msqr_prefix(text, 'i') ||
        !xsl_base64url_decode(text + XSL_MSQR_PREFIX, n - XSL_MSQR_PREFIX, data, sizeof data, &decoded) ||
        decoded <= XSL_MSQR_TAG) return 0;
    const size_t body = decoded - XSL_MSQR_TAG;
    xsl_msqr_tag(expected, 'i', data, body);
    unsigned diff = 0;
    for (size_t i = 0; i < XSL_MSQR_TAG; ++i) diff |= expected[i] ^ data[body+i];
    if (diff) return 0;
    XslMsQrReader r = {data, body};
    XslMultisigInvite v = {.pool_size = 1};
    if (!xsl_msqr_take(&r, &version, 1) || (version != 1 && version != 2) ||
        !xsl_msqr_take(&r, &network, 1) || network > 2 ||
        !xsl_msqr_take(&r, v.session, sizeof v.session) ||
        !xsl_msqr_take(&r, &v.threshold, 1) || !xsl_msqr_take(&r, &v.total_keys, 1) ||
        !xsl_msqr_get_string(&r, v.name, sizeof v.name) || !xsl_msqr_take(&r, &v.role, 1) ||
        !xsl_msqr_get_string(&r, v.label, sizeof v.label) ||
        !xsl_msqr_take(&r, v.public_key, sizeof v.public_key) ||
        !xsl_msqr_get_string(&r, v.callback, sizeof v.callback)) return 0;
    v.network = (XslNetwork)network;
    if (version == 2) {
        uint8_t raw[6];
        if (!xsl_msqr_take(&r, raw, sizeof raw)) return 0;
        for (unsigned i = 0; i < 4; ++i) v.account |= (uint32_t)raw[i] << (8 * i);
        v.pool_size = (uint16_t)(raw[4] | (unsigned)raw[5] << 8);
        if (!v.pool_size) return 0;
    }
    if (r.left || !valid(&v)) return 0;
    *out = v;
    return 1;
}
