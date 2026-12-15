#include "multisig_cosign_internal.h"
#include "multisig_qr_internal.h"
#include "base64url.h"
#include "block.h"

#include <stdlib.h>
#include <string.h>

enum {
    V1 = 1, V2 = 2, DUST = 5000,
    P_MAX = 42 + XSL_MAX_TX_IO * (2 + XSL_MAX_MULTISIG_KEYS * XSL_SQISIGN_KEY_BYTES + 96)
        + XSL_COSIGN_OUTPUTS * 44 + XSL_COSIGN_SIGNATURES * (33+XSL_SQISIGN_KEY_BYTES+XSL_SQISIGN_SIG_BYTES)
        + XSL_MSQR_TAG
};

typedef struct {
    XslCosignRequest view;
    XslCosignInput *inputs;
    XslOutput *outputs;
    XslMultisigDescriptor *descriptors;
    XslCosignSignature *signatures;
} Owned;

static int network_ok(XslNetwork n) { return n == XSL_MAINNET || n == XSL_TESTNET || n == XSL_DEVNET; }
static int version_ok(uint8_t v) { return v == V1 || v == V2; }
static int add_amount(uint64_t *total, uint64_t add)
{
    if (add > UINT64_MAX-*total) return 0;
    *total += add;
    return 1;
}

static size_t var_bytes(uint64_t value)
{
    uint8_t scratch[XSL_VARINT_MAX];
    return xsl_varint_encode(value,scratch);
}

static int point_less(XslOutPoint a, XslOutPoint b)
{
    if (a.height != b.height) return a.height < b.height;
    if (a.tx_index != b.tx_index) return a.tx_index < b.tx_index;
    return a.out_index < b.out_index;
}

static int address_order(const XslOutput *a, const XslOutput *b)
{
    if (a->version != b->version) return (int)a->version - (int)b->version;
    return memcmp(a->address,b->address,XSL_HASH_SIZE);
}

static int output_order(const XslOutput *a, const XslOutput *b)
{
    int ordered = address_order(a,b);
    return ordered ? ordered : (a->amount > b->amount) - (a->amount < b->amount);
}

static int descriptor_hash(const XslMultisigDescriptor *d, XslHash hash)
{
    return xsl_address_hash_multisig(d->threshold,d->key_count,(const uint8_t *)&d->keys,hash);
}

static int valid_descriptors(const XslCosignRequest *q, XslHash *hashes)
{
    for (size_t i = 0; i < q->descriptor_count; ++i) {
        const XslMultisigDescriptor *d = &q->descriptors[i];
        if (!descriptor_hash(d,hashes[i])) return 0;
        for (size_t j = 0; j < i; ++j) {
            const XslMultisigDescriptor *prior = &q->descriptors[j];
            if (!memcmp(hashes[i],hashes[j],XSL_HASH_SIZE) &&
                (d->threshold != prior->threshold || d->key_count != prior->key_count ||
                 memcmp(d->keys,prior->keys,d->key_count*(size_t)XSL_SQISIGN_KEY_BYTES))) return 0;
        }
    }
    return 1;
}

int xsl_cosign_measure_slots(const XslCosignRequest *q, XslCosignMeasure *out, size_t *slot_cap)
{
    if (!q || !out || !network_ok(q->network) || !q->inputs || !q->outputs ||
        !q->input_count || q->input_count > XSL_MAX_TX_IO ||
        !q->output_count || q->output_count > XSL_COSIGN_OUTPUTS ||
        q->descriptor_count > XSL_MAX_TX_IO || (q->descriptor_count && !q->descriptors) ||
        q->signature_count > XSL_COSIGN_SIGNATURES || (q->signature_count && !q->signatures)) return 0;
    XslHash hashes[XSL_MAX_TX_IO];
    if (!valid_descriptors(q,hashes)) return 0;
    XslCosignMeasure r = {0};
    size_t auth_count = 0, slots = 0;
    r.final_bytes = 1 + var_bytes(q->input_count) + var_bytes(q->output_count);
    for (size_t i = 0; i < q->output_count; ++i) {
        const XslOutput *o = &q->outputs[i];
        if (!version_ok(o->version) || o->amount < DUST ||
            (i && output_order(o-1,o) > 0) || !add_amount(&r.output_total,o->amount)) return 0;
        r.final_bytes += 1 + XSL_HASH_SIZE + var_bytes(o->amount);
    }
    for (size_t i = 0; i < q->input_count; ++i) {
        const XslCosignInput *in = &q->inputs[i];
        const XslOutput *o = &in->output;
        if (!version_ok(o->version) || in->coinbase > 1 ||
            (i && !point_less((in-1)->point,in->point)) || !add_amount(&r.input_total,o->amount)) return 0;
        r.final_bytes += var_bytes(in->point.height) + var_bytes(in->point.tx_index) + var_bytes(in->point.out_index);
        size_t j = 0;
        for (; j < i; ++j) if (!address_order(o,&q->inputs[j].output)) break;
        if (j < i) continue;
        ++auth_count;
        if (o->version == V1) {
            ++slots;
            r.final_bytes += 1 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES;
        } else {
            for (j = 0; j < q->descriptor_count; ++j)
                if (!memcmp(o->address,hashes[j],XSL_HASH_SIZE)) break;
            if (j == q->descriptor_count) return 0;
            const XslMultisigDescriptor *d = &q->descriptors[j];
            slots += d->key_count;
            r.final_bytes += 4 + d->key_count*(size_t)XSL_SQISIGN_KEY_BYTES +
                d->threshold*(size_t)(1+XSL_SQISIGN_SIG_BYTES);
        }
    }
    r.final_bytes += var_bytes(auth_count);
    if (r.input_total < r.output_total || q->signature_count > slots ||
        r.final_bytes > XSL_MAX_TRANSACTION_BYTES) return 0;
    for (size_t i = 0; i < q->signature_count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (!memcmp(q->signatures[i].address,q->signatures[j].address,XSL_HASH_SIZE) &&
                !memcmp(q->signatures[i].key,q->signatures[j].key,XSL_SQISIGN_KEY_BYTES)) return 0;
    r.fee = r.input_total - r.output_total;
    *out = r;
    if (slot_cap) *slot_cap = slots < XSL_COSIGN_SIGNATURES ? slots : XSL_COSIGN_SIGNATURES;
    return 1;
}

int xsl_cosign_measure(const XslCosignRequest *q, XslCosignMeasure *out)
{
    return xsl_cosign_measure_slots(q,out,NULL);
}

static int number(XslMsQrReader *r, uint64_t max, uint64_t *out)
{
    size_t n = 0;
    while (n < r->left && n < XSL_VARINT_MAX) {
        if (r->p[n++] < 128) {
            if (xsl_varint_decode(r->p,n,out) != XSL_WIRE_OK || *out > max) return 0;
            r->p += n;
            r->left -= n;
            return 1;
        }
    }
    return 0;
}

static int byte(XslMsQrReader *r, uint8_t *out) { return xsl_msqr_take(r,out,1); }

static int ref_address(XslMsQrReader *r, int reference, XslHash *table, size_t count, XslOutput *o)
{
    if (!reference)
        return byte(r,&o->version) && xsl_msqr_take(r,o->address,XSL_HASH_SIZE);
    uint8_t index;
    if (!byte(r,&index) || index >= count) return 0;
    o->version = V2;
    memcpy(o->address,table[index],XSL_HASH_SIZE);
    return 1;
}

static int decode_body(XslMsQrReader *r, Owned *o)
{
    uint8_t version, network;
    uint64_t count;
    if (!byte(r,&version) || version != 1 || !byte(r,&network) || network > XSL_DEVNET ||
        !number(r,XSL_MAX_TX_IO,&count) || count > r->left/(2+XSL_SQISIGN_KEY_BYTES)) return 0;
    XslCosignRequest *q = &o->view;
    q->network = (XslNetwork)network;
    q->descriptor_count = (size_t)count;
    if (count && !(o->descriptors = calloc((size_t)count,sizeof *o->descriptors))) return 0;
    q->descriptors = o->descriptors;
    XslHash hashes[XSL_MAX_TX_IO];
    for (size_t i = 0; i < q->descriptor_count; ++i) {
        XslMultisigDescriptor *d = &o->descriptors[i];
        if (!byte(r,&d->threshold) || !byte(r,&d->key_count) || !d->key_count ||
            d->key_count > XSL_MAX_MULTISIG_KEYS ||
            !xsl_msqr_take(r,d->keys,d->key_count*(size_t)XSL_SQISIGN_KEY_BYTES) ||
            !descriptor_hash(d,hashes[i])) return 0;
    }
    if (!number(r,XSL_MAX_TX_IO,&count) || !count || count > r->left/38 ||
        !(o->inputs = calloc((size_t)count,sizeof *o->inputs))) return 0;
    q->inputs = o->inputs;
    q->input_count = (size_t)count;
    for (size_t i = 0; i < q->input_count; ++i) {
        XslCosignInput *in = &o->inputs[i];
        uint64_t tx, output;
        uint8_t flags;
        if (!number(r,UINT64_MAX,&in->point.height) || !number(r,UINT32_MAX,&tx) ||
            !number(r,UINT32_MAX,&output) || !xsl_msqr_take(r,in->txid,XSL_HASH_SIZE) ||
            !byte(r,&flags) || (flags&63) ||
            !ref_address(r,flags&64,hashes,q->descriptor_count,&in->output) ||
            !number(r,UINT64_MAX,&in->output.amount)) return 0;
        in->point.tx_index = (uint32_t)tx;
        in->point.out_index = (uint32_t)output;
        in->coinbase = flags>>7;
    }
    if (!number(r,XSL_COSIGN_OUTPUTS,&count) || !count || count > r->left/3 ||
        !(o->outputs = calloc((size_t)count,sizeof *o->outputs))) return 0;
    q->outputs = o->outputs;
    q->output_count = (size_t)count;
    for (size_t i = 0; i < q->output_count; ++i) {
        uint8_t mode;
        if (!byte(r,&mode) || mode > 1 ||
            !ref_address(r,mode,hashes,q->descriptor_count,&o->outputs[i]) ||
            !number(r,UINT64_MAX,&o->outputs[i].amount)) return 0;
    }
    if (!number(r,XSL_COSIGN_SIGNATURES,&count) ||
        count > r->left/(3+XSL_SQISIGN_SIG_BYTES) ||
        (count && !(o->signatures = calloc((size_t)count,sizeof *o->signatures)))) return 0;
    q->signatures = o->signatures;
    q->signature_count = (size_t)count;
    for (size_t i = 0; i < q->signature_count; ++i) {
        XslCosignSignature *s = &o->signatures[i];
        uint8_t mode;
        if (!byte(r,&mode) || mode > 1) return 0;
        if (mode) {
            uint8_t d,k;
            if (!byte(r,&d) || !byte(r,&k) || d >= q->descriptor_count ||
                k >= q->descriptors[d].key_count) return 0;
            memcpy(s->address,hashes[d],XSL_HASH_SIZE);
            memcpy(s->key,q->descriptors[d].keys[k],XSL_SQISIGN_KEY_BYTES);
        } else if (!xsl_msqr_take(r,s->address,XSL_HASH_SIZE) ||
                   !xsl_msqr_take(r,s->key,XSL_SQISIGN_KEY_BYTES)) return 0;
        if (!xsl_msqr_take(r,s->signature,XSL_SQISIGN_SIG_BYTES)) return 0;
    }
    XslCosignMeasure measure;
    return !r->left && xsl_cosign_measure(q,&measure);
}

static uint8_t *append_bytes(uint8_t *p, const void *data, size_t size)
{
    memcpy(p, data, size);
    return p + size;
}

static uint8_t *put_number(uint8_t *p, uint64_t number)
{
    return p + xsl_varint_encode(number, p);
}

static unsigned descriptor_index(const XslHash *hashes, unsigned count, const XslHash hash)
{
    for (unsigned i = 0; i < count; ++i)
        if (!memcmp(hashes[i], hash, XSL_HASH_SIZE)) return i;
    return count;
}

static uint8_t *put_address(uint8_t *p, const XslOutput *out, unsigned index, unsigned references)
{
    if (index < references) *p++ = (uint8_t)index;
    else {
        *p++ = out->version;
        p = append_bytes(p, out->address, XSL_HASH_SIZE);
    }
    return p;
}

int xsl_cosign_encode(const XslCosignRequest *q, char **out, size_t *length)
{
    XslCosignMeasure shape;
    if (!out || !length || !xsl_cosign_measure(q, &shape)) return 0;
    enum { INDEX_LIMIT = 256 };
    const unsigned references = q->descriptor_count < INDEX_LIMIT ? (unsigned)q->descriptor_count : INDEX_LIMIT;
    XslHash hashes[INDEX_LIMIT];
    /* Four count varints, literal addresses/signers, and maximum varints.
     * Input uses 10-byte height, two 5-byte indices and 10-byte amount. */
    size_t cap = 42 + q->input_count * 96 + q->output_count * 44 +
        q->signature_count * (1 + XSL_HASH_SIZE + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES) +
        XSL_MSQR_TAG;
    for (size_t i = 0; i < q->descriptor_count; ++i)
        cap += 2 + q->descriptors[i].key_count * (size_t)XSL_SQISIGN_KEY_BYTES;
    if (cap > P_MAX) return 0;
    uint8_t *data = malloc(cap);
    if (!data) return 0;
    uint8_t *p = data;
    *p++ = 1;
    *p++ = (uint8_t)q->network;
    p = put_number(p, q->descriptor_count);
    for (size_t i = 0; i < q->descriptor_count; ++i) {
        const XslMultisigDescriptor *d = &q->descriptors[i];
        if (i < references && !descriptor_hash(d, hashes[i])) { free(data); return 0; }
        *p++ = d->threshold;
        *p++ = d->key_count;
        p = append_bytes(p, d->keys, d->key_count * (size_t)XSL_SQISIGN_KEY_BYTES);
    }
    p = put_number(p, q->input_count);
    for (size_t i = 0; i < q->input_count; ++i) {
        const XslCosignInput *in = &q->inputs[i];
        unsigned j = in->output.version == V2 ?
            descriptor_index((const XslHash *)hashes, references, in->output.address) : references;
        p = put_number(p, in->point.height);
        p = put_number(p, in->point.tx_index);
        p = put_number(p, in->point.out_index);
        p = append_bytes(p, in->txid, XSL_HASH_SIZE);
        *p++ = (uint8_t)((in->coinbase ? 128 : 0) | (j < references ? 64 : 0));
        p = put_address(p, &in->output, j, references);
        p = put_number(p, in->output.amount);
    }
    p = put_number(p, q->output_count);
    for (size_t i = 0; i < q->output_count; ++i) {
        const XslOutput *o = &q->outputs[i];
        unsigned j = o->version == V2 ? descriptor_index((const XslHash *)hashes, references, o->address) : references;
        *p++ = (uint8_t)(j < references);
        p = put_address(p, o, j, references);
        p = put_number(p, o->amount);
    }
    p = put_number(p, q->signature_count);
    for (size_t i = 0; i < q->signature_count; ++i) {
        const XslCosignSignature *s = &q->signatures[i];
        unsigned j = descriptor_index((const XslHash *)hashes, references, s->address), k = 0;
        /* Shape validation disallows unequal descriptors for the same hash,
         * so a later duplicate cannot produce a different indexed key. */
        if (j < references) {
            const XslMultisigDescriptor *d = &q->descriptors[j];
            while (k < d->key_count && memcmp(d->keys[k], s->key, XSL_SQISIGN_KEY_BYTES)) ++k;
            if (k == d->key_count) j = references;
        }
        *p++ = (uint8_t)(j < references);
        if (j < references) { *p++ = (uint8_t)j; *p++ = (uint8_t)k; }
        else {
            p = append_bytes(p, s->address, XSL_HASH_SIZE);
            p = append_bytes(p, s->key, XSL_SQISIGN_KEY_BYTES);
        }
        p = append_bytes(p, s->signature, XSL_SQISIGN_SIG_BYTES);
    }
    xsl_msqr_tag(p, 'p', data, (size_t)(p - data));
    size_t size = (size_t)(p - data) + XSL_MSQR_TAG, encoded;
    if (!xsl_base64url_encode(data, size, NULL, 0, &encoded)) { free(data); return 0; }
    char *text = malloc(XSL_MSQR_PREFIX + encoded + 1);
    if (!text || !xsl_base64url_encode(data, size, text + XSL_MSQR_PREFIX, encoded + 1, &encoded)) {
        free(text);
        free(data);
        return 0;
    }
    free(data);
    memcpy(text, "xslms1:p:", XSL_MSQR_PREFIX);
    *length = XSL_MSQR_PREFIX + encoded;
    *out = text;
    return 1;
}

int xsl_cosign_decode(const char *text, size_t size, XslCosignRequest **out)
{
    if (!text || !out || size <= XSL_MSQR_PREFIX ||
        size > XSL_MSQR_PREFIX+(P_MAX*4+2)/3 || !xsl_msqr_prefix(text,'p')) return 0;
    text += XSL_MSQR_PREFIX;
    size -= XSL_MSQR_PREFIX;
    size_t n;
    if (!xsl_base64url_decode(text,size,NULL,0,&n) || n <= XSL_MSQR_TAG || n > P_MAX) return 0;
    uint8_t *data = malloc(n);
    if (!data) return 0;
    Owned *o = NULL;
    int valid = 0;
    if (xsl_base64url_decode(text,size,data,n,&n)) {
        size_t body = n-XSL_MSQR_TAG;
        uint8_t tag[XSL_MSQR_TAG];
        xsl_msqr_tag(tag,'p',data,body);
        if (!memcmp(tag,data+body,sizeof tag) && (o = calloc(1,sizeof *o))) {
            XslMsQrReader reader = {data,body};
            valid = decode_body(&reader,o);
        }
    }
    free(data);
    if (!valid) { if (o) xsl_cosign_free(&o->view); return 0; }
    *out = &o->view;
    return 1;
}

void xsl_cosign_free(XslCosignRequest *q)
{
    if (!q) return;
    Owned *o = (Owned *)q; /* view is the first member */
    free(o->inputs);
    free(o->outputs);
    free(o->descriptors);
    free(o->signatures);
    free(o);
}
