#include "multisig_invite.h"
#include "base64url.h"
#include "blake3.h"

#include <string.h>

enum { PREFIX = 9, TAG = 8, INVITE_BODY = 12 + 2 * (1 + XSL_MS_INVITE_LABEL) +
    1 + XSL_SQISIGN_KEY_BYTES + 1 + XSL_MS_INVITE_CALLBACK + 6 };

typedef struct { const uint8_t *p; size_t left; } Read;

static int take(Read *r, void *dest, size_t n)
{
    if (n > r->left) return 0;
    memcpy(dest, r->p, n);
    r->p += n;
    r->left -= n;
    return 1;
}

static int get_string(Read *r, char *out, size_t cap)
{
    uint8_t n;
    if (!take(r, &n, 1) || n >= cap || !take(r, out, n) || memchr(out, 0, n)) return 0;
    out[n] = 0;
    return 1;
}

static size_t bounded_length(const char *text, size_t cap)
{
    const char *end = memchr(text, 0, cap);
    return end ? (size_t)(end - text) : cap;
}

static int valid_label(const char label[static XSL_MS_INVITE_LABEL + 1])
{
    const unsigned char *p = (const unsigned char *)label;
    size_t n = bounded_length(label, XSL_MS_INVITE_LABEL + 1);
    if (n > XSL_MS_INVITE_LABEL) return 0;
    for (size_t i = 0; i < n;) {
        const unsigned a = p[i++];
        if (a < 0x20 || a == 0x7f) return 0;
        if (a < 0x80) continue;
        size_t more;
        if (a >= 0xc2 && a <= 0xdf) more = 1;
        else if (a >= 0xe0 && a <= 0xef) more = 2;
        else if (a >= 0xf0 && a <= 0xf4) more = 3;
        else return 0;
        if (n - i < more) return 0;
        const unsigned b = p[i];
        if ((a == 0xe0 && b < 0xa0) || (a == 0xed && b >= 0xa0) ||
            (a == 0xf0 && b < 0x90) || (a == 0xf4 && b >= 0x90)) return 0;
        while (more--) if ((p[i++] & 0xc0) != 0x80) return 0;
    }
    return 1;
}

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
    size_t n = bounded_length(text, XSL_MS_INVITE_CALLBACK + 1);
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
        valid_label(v->name) && valid_label(v->label) && valid_callback(v->callback);
}

static void tag(uint8_t dst[static TAG], const uint8_t *data, size_t n)
{
    static const char domain[] = "scruple-ms-qr-v1";
    blake3_hasher hash;
    blake3_hasher_init(&hash);
    blake3_hasher_update(&hash, domain, sizeof domain - 1);
    blake3_hasher_update(&hash, "i", 1);
    blake3_hasher_update(&hash, data, n);
    blake3_hasher_finalize(&hash, dst, TAG);
}

static uint8_t *put_string(uint8_t *out, const char *text)
{
    size_t n = strlen(text); /* bounded by valid() */
    *out++ = (uint8_t)n;
    memcpy(out, text, n);
    return out + n;
}

int xsl_multisig_invite_encode(const XslMultisigInvite *v, char *out, size_t cap, size_t *written)
{
    if (!written || !valid(v)) return 0;
    uint8_t body[INVITE_BODY + TAG], *p = body;
    const uint16_t pool = v->pool_size ? v->pool_size : 1;
    const int v2 = v->account != 0 || pool > 1;
    *p++ = v2 ? 2 : 1;
    *p++ = (uint8_t)v->network;
    memcpy(p, v->session, sizeof v->session);
    p += sizeof v->session;
    *p++ = v->threshold;
    *p++ = v->total_keys;
    p = put_string(p, v->name);
    *p++ = v->role;
    p = put_string(p, v->label);
    memcpy(p, v->public_key, sizeof v->public_key);
    p += sizeof v->public_key;
    p = put_string(p, v->callback);
    if (v2) {
        for (unsigned i = 0; i < 4; ++i) *p++ = (uint8_t)(v->account >> (8 * i));
        *p++ = (uint8_t)pool;
        *p++ = (uint8_t)(pool >> 8);
    }
    tag(p, body, (size_t)(p - body));
    size_t len = (size_t)(p - body) + TAG, encoded;
    if (!xsl_base64url_encode(body, len, NULL, 0, &encoded) || (out && cap <= PREFIX + encoded))
        return 0;
    if (out) {
        if (!xsl_base64url_encode(body, len, out + PREFIX, cap - PREFIX, &encoded)) return 0;
        memcpy(out, "xslms1:i:", PREFIX);
    }
    *written = PREFIX + encoded;
    return 1;
}

static int has_prefix(const char *text)
{
    static const char prefix[] = "xslms1:i:";
    for (size_t i = 0; i < PREFIX; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        if (c != (unsigned char)prefix[i]) return 0;
    }
    return 1;
}

int xsl_multisig_invite_decode(const char *text, size_t n, XslMultisigInvite *out)
{
    uint8_t data[INVITE_BODY + TAG], expected[TAG], version, network;
    size_t decoded;
    if (!text || !out || n <= PREFIX || n >= XSL_MS_INVITE_TEXT || !has_prefix(text) ||
        !xsl_base64url_decode(text + PREFIX, n - PREFIX, data, sizeof data, &decoded) ||
        decoded <= TAG) return 0;
    const size_t body = decoded - TAG;
    tag(expected, data, body);
    unsigned diff = 0;
    for (size_t i = 0; i < TAG; ++i) diff |= expected[i] ^ data[body+i];
    if (diff) return 0;
    Read r = {data, body};
    XslMultisigInvite v = {.pool_size = 1};
    if (!take(&r, &version, 1) || (version != 1 && version != 2) ||
        !take(&r, &network, 1) || network > 2 ||
        !take(&r, v.session, sizeof v.session) ||
        !take(&r, &v.threshold, 1) || !take(&r, &v.total_keys, 1) ||
        !get_string(&r, v.name, sizeof v.name) || !take(&r, &v.role, 1) ||
        !get_string(&r, v.label, sizeof v.label) ||
        !take(&r, v.public_key, sizeof v.public_key) ||
        !get_string(&r, v.callback, sizeof v.callback)) return 0;
    v.network = (XslNetwork)network;
    if (version == 2) {
        uint8_t raw[6];
        if (!take(&r, raw, sizeof raw)) return 0;
        for (unsigned i = 0; i < 4; ++i) v.account |= (uint32_t)raw[i] << (8 * i);
        v.pool_size = (uint16_t)(raw[4] | (unsigned)raw[5] << 8);
        if (!v.pool_size) return 0;
    }
    if (r.left || !valid(&v)) return 0;
    *out = v;
    return 1;
}
