#include "multisig_final.h"
#include "multisig_qr_internal.h"
#include "base64url.h"
#include "sqisign.h"

#include <stdlib.h>
#include <string.h>

enum {
    HEADER = 13,
    FINAL_MAX = HEADER + XSL_MSQR_LABEL + 6 + XSL_MSQR_TAG +
        XSL_MAX_MULTISIG_KEYS * (2 + XSL_MSQR_LABEL + 2 + XSL_VAULT_MAX_POOL * XSL_SQISIGN_KEY_BYTES)
};

typedef struct {
    XslMultisigFinal view;
    uint8_t *storage;
} OwnedFinal;

static int valid_network(XslNetwork network)
{
    return network == XSL_MAINNET || network == XSL_TESTNET || network == XSL_DEVNET;
}

static XslMultisigPublicVault vault(const XslMultisigFinal *f)
{
    return (XslMultisigPublicVault){f->threshold, f->account, f->count, f->pools};
}

static int valid(const XslMultisigFinal *f)
{
    if (!f || !valid_network(f->network) || !xsl_msqr_label(f->name) ||
        !f->count || f->count > XSL_MAX_MULTISIG_KEYS) return 0;
    for (size_t i = 0; i < f->count; ++i)
        if (f->roles[i] > 3 || !xsl_msqr_label(f->labels[i])) return 0;
    XslMultisigPublicVault v = vault(f);
    return xsl_multisig_pool_validate(&v);
}

static uint8_t *put16(uint8_t *p, uint32_t value)
{
    *p++ = (uint8_t)value;
    *p++ = (uint8_t)(value >> 8);
    return p;
}

static int take16(XslMsQrReader *r, uint32_t *out)
{
    uint8_t v[2];
    if (!xsl_msqr_take(r, v, sizeof v)) return 0;
    *out = (uint32_t)v[0] | (uint32_t)v[1] << 8;
    return 1;
}

static int take_keys(XslMsQrReader *r, uint32_t count, const uint8_t **keys)
{
    const size_t bytes = (size_t)count * XSL_SQISIGN_KEY_BYTES;
    if (bytes > r->left) return 0;
    *keys = count ? r->p : NULL;
    r->p += bytes;
    r->left -= bytes;
    return 1;
}

int xsl_multisig_final_encode(const XslMultisigFinal *f, char *out, size_t cap, size_t *written)
{
    if (!written || !valid(f)) return 0;
    int v2 = f->account != 0 || f->pools[0].active_count > 1;
    for (size_t i = 0; i < f->count; ++i) if (f->pools[i].reserve_count) v2 = 1;
    size_t n = HEADER + strlen(f->name) + (v2 ? 6 : 0) + XSL_MSQR_TAG;
    for (size_t i = 0; i < f->count; ++i)
        n += 2 + strlen(f->labels[i]) + (v2 ? 2 : 0) +
             ((size_t)f->pools[i].active_count + f->pools[i].reserve_count) * XSL_SQISIGN_KEY_BYTES;
    uint8_t placeholder = 0;
    size_t encoded;
    if (!xsl_base64url_encode(&placeholder, n, NULL, 0, &encoded) ||
        (out && cap <= XSL_MSQR_PREFIX + encoded)) return 0;
    if (out) {
        uint8_t *data = malloc(n);
        if (!data) return 0;
        uint8_t *p = data;
        *p++ = v2 ? 2 : 1;
        *p++ = (uint8_t)f->network;
        memcpy(p, f->session, sizeof f->session);
        p += sizeof f->session;
        *p++ = f->threshold;
        *p++ = f->count;
        p = xsl_msqr_put_string(p, f->name);
        if (v2) {
            for (unsigned i = 0; i < 4; ++i) *p++ = (uint8_t)(f->account >> (8*i));
            p = put16(p, f->pools[0].active_count);
        }
        for (size_t i = 0; i < f->count; ++i) {
            const XslMultisigPublicPool *pool = &f->pools[i];
            *p++ = f->roles[i];
            p = xsl_msqr_put_string(p, f->labels[i]);
            size_t active = (size_t)pool->active_count * XSL_SQISIGN_KEY_BYTES;
            memcpy(p, pool->active, active);
            p += active;
            if (v2) {
                p = put16(p, pool->reserve_count);
                if (pool->reserve_count) {
                    size_t reserve = (size_t)pool->reserve_count * XSL_SQISIGN_KEY_BYTES;
                    memcpy(p, pool->reserve, reserve);
                    p += reserve;
                }
            }
        }
        xsl_msqr_tag(p, 'v', data, (size_t)(p - data));
        int ok = xsl_base64url_encode(data, n, out + XSL_MSQR_PREFIX, cap - XSL_MSQR_PREFIX, &encoded);
        free(data);
        if (!ok) return 0;
        memcpy(out, "xslms1:v:", XSL_MSQR_PREFIX);
    }
    *written = XSL_MSQR_PREFIX + encoded;
    return 1;
}

static int body(const uint8_t *data, size_t n, XslMultisigFinal *out)
{
    uint8_t version, network;
    uint32_t active = 1;
    XslMsQrReader r = {data, n};
    if (!xsl_msqr_take(&r, &version, 1) || (version != 1 && version != 2) ||
        !xsl_msqr_take(&r, &network, 1) || network > 2 ||
        !xsl_msqr_take(&r, out->session, sizeof out->session) ||
        !xsl_msqr_take(&r, &out->threshold, 1) || !xsl_msqr_take(&r, &out->count, 1) ||
        !out->count || out->count > XSL_MAX_MULTISIG_KEYS ||
        !xsl_msqr_get_string(&r, out->name, sizeof out->name)) return 0;
    out->network = (XslNetwork)network;
    if (version == 2) {
        uint8_t account[4];
        if (!xsl_msqr_take(&r, account, sizeof account) || !take16(&r, &active) ||
            !active || active > XSL_VAULT_MAX_POOL) return 0;
        for (unsigned i = 0; i < 4; ++i) out->account |= (uint32_t)account[i] << (8*i);
    }
    for (size_t i = 0; i < out->count; ++i) {
        XslMultisigPublicPool *p = &out->pools[i];
        p->active_count = active;
        if (!xsl_msqr_take(&r, &out->roles[i], 1) ||
            !xsl_msqr_get_string(&r, out->labels[i], sizeof out->labels[i]) ||
            !take_keys(&r, active, &p->active)) return 0;
        if (version == 2 &&
            (!take16(&r, &p->reserve_count) || p->reserve_count > XSL_VAULT_MAX_POOL - active ||
             !take_keys(&r, p->reserve_count, &p->reserve))) return 0;
    }
    return !r.left && valid(out);
}

int xsl_multisig_final_decode(const char *text, size_t size, XslMultisigFinal **out)
{
    if (!text || !out || size <= XSL_MSQR_PREFIX ||
        size > XSL_MSQR_PREFIX + (FINAL_MAX * 4 + 2) / 3 || !xsl_msqr_prefix(text, 'v')) return 0;
    text += XSL_MSQR_PREFIX;
    size -= XSL_MSQR_PREFIX;
    size_t n;
    if (!xsl_base64url_decode(text, size, NULL, 0, &n) ||
        n < HEADER + 2 + XSL_SQISIGN_KEY_BYTES + XSL_MSQR_TAG || n > FINAL_MAX) return 0;
    OwnedFinal *parsed = calloc(1, sizeof *parsed);
    if (!parsed) return 0;
    parsed->storage = malloc(n);
    if (!parsed->storage || !xsl_base64url_decode(text, size, parsed->storage, n, &n)) goto fail;
    size_t raw = n - XSL_MSQR_TAG;
    uint8_t expected[XSL_MSQR_TAG];
    xsl_msqr_tag(expected, 'v', parsed->storage, raw);
    unsigned diff = 0;
    for (size_t i = 0; i < XSL_MSQR_TAG; ++i) diff |= expected[i] ^ parsed->storage[raw+i];
    if (diff || !body(parsed->storage, raw, &parsed->view)) goto fail;
    *out = &parsed->view;
    return 1;
fail:
    xsl_multisig_final_free(&parsed->view);
    return 0;
}

void xsl_multisig_final_free(XslMultisigFinal *value)
{
    if (!value) return;
    OwnedFinal *owned = (OwnedFinal *)value;
    free(owned->storage);
    free(owned);
}

XslMultisigFinalStatus xsl_multisig_final_inspect(const XslMultisigFinal *f,
    XslNetwork expected, const uint8_t session[8], const uint8_t key[XSL_SQISIGN_KEY_BYTES],
    int (*cancelled)(void *), void *context, XslMultisigFinalView *out)
{
    if (!out || !f || !valid_network(expected)) return XSL_MS_FINAL_INVALID;
    if (f->network != expected) return XSL_MS_FINAL_WRONG_NETWORK;
    if (session && memcmp(session, f->session, sizeof f->session)) return XSL_MS_FINAL_WRONG_SESSION;
    if (cancelled && cancelled(context)) return XSL_MS_FINAL_CANCELLED;
    if (!valid(f)) return XSL_MS_FINAL_INVALID;
    XslMultisigFinalView view = {.known_key_index = -1};
    for (size_t i = 0; i < f->count; ++i) {
        const XslMultisigPublicPool *p = &f->pools[i];
        const unsigned char *sets[] = {p->active, p->reserve};
        const uint32_t counts[] = {p->active_count, p->reserve_count};
        for (size_t k = 0; k < 2; ++k)
            for (uint32_t j = 0; j < counts[k]; ++j) {
                if (cancelled && cancelled(context)) return XSL_MS_FINAL_CANCELLED;
                if (!xsl_sqi_validate_public_curve(sets[k] + (size_t)j * XSL_SQISIGN_KEY_BYTES))
                    return XSL_MS_FINAL_BAD_CURVE;
            }
        if (key && !memcmp(key, p->active, XSL_SQISIGN_KEY_BYTES)) view.known_key_index = (int)i;
    }
    XslMultisigDescriptor first;
    XslMultisigPublicVault policy = vault(f);
    if (!xsl_multisig_pool_descriptor(&policy, 0, &first) ||
        !xsl_multisig_identity(expected, &first, &view.identity)) return XSL_MS_FINAL_INVALID;
    *out = view;
    return XSL_MS_FINAL_OK;
}
