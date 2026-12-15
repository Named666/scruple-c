#include "multisig_cosign_json.h"
#include "multisig_cosign_internal.h"
#include "json_view.h"

#include <stdlib.h>
#include <string.h>

#define countof(a) (sizeof(a)/sizeof((a)[0]))

typedef struct { char *bytes; size_t length; } Text;
typedef struct { Text address, key; } SignatureName;

static int fields(XslJsonView view, const char *const *names, XslJsonView *out, size_t n, int strict)
{
    memset(out,0,n*sizeof *out);
    XslJsonMembers members;
    if (!xsl_json_members(view,&members)) return 0;
    XslJsonView key, value;
    int status;
    while ((status = xsl_json_member_next(&members,&key,&value)) == 1) {
        char text[32];
        size_t length, i = 0;
        if (xsl_json_utf8(key,text,sizeof text,&length)) {
            while (i < n && (strlen(names[i]) != length || memcmp(names[i],text,length))) ++i;
        } else i = n;
        if (i == n) { if (strict) return 0; }
        else {
            if (out[i].start) return 0;
            out[i] = value;
        }
    }
    return status == 0;
}

static int shape(XslJsonView view, size_t cap, size_t *count)
{
    XslJsonArray it;
    if (!xsl_json_array(view,&it)) return 0;
    *count = 0;
    XslJsonView item;
    int status;
    while ((status = xsl_json_next(&it,&item)) == 1)
        if (++*count > cap) return 0;
    return status == 0;
}

static int hash(XslJsonView view, XslHash out)
{
    XslJsonArray it;
    XslJsonView item;
    uint64_t byte;
    if (!xsl_json_array(view,&it)) return 0;
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        if (xsl_json_next(&it,&item) != 1 || !xsl_json_uint(item,&byte) || byte > UINT8_MAX) return 0;
        out[i] = (uint8_t)byte;
    }
    return xsl_json_next(&it,&item) == 0;
}

static int output(XslJsonView view, XslOutput *out)
{
    static const char *const names[] = {"addr_version","addr_hash","amount"};
    XslJsonView f[countof(names)];
    uint64_t version;
    if (!fields(view,names,f,countof(names),0) || !xsl_json_uint(f[0],&version) || version > UINT8_MAX ||
        !hash(f[1],out->address) || !xsl_json_uint(f[2],&out->amount)) return 0;
    out->version = (uint8_t)version;
    return 1;
}

static int input(XslJsonView view, XslCosignInput *in)
{
    static const char *const names[] = {"outpoint","utxo"};
    static const char *const point[] = {"height","tx_index","out_index"};
    static const char *const utxo[] = {"txid","output","is_coinbase"};
    XslJsonView f[countof(names)], p[countof(point)], u[countof(utxo)];
    uint64_t tx, index;
    int coinbase;
    if (!fields(view,names,f,countof(names),1) || !fields(f[0],point,p,countof(point),0) ||
        !fields(f[1],utxo,u,countof(utxo),0) || !xsl_json_uint(p[0],&in->point.height) ||
        !xsl_json_uint(p[1],&tx) || tx > UINT32_MAX || !xsl_json_uint(p[2],&index) || index > UINT32_MAX ||
        !hash(u[0],in->txid) || !output(u[1],&in->output) || !xsl_json_bool(u[2],&coinbase)) return 0;
    in->point.tx_index = (uint32_t)tx;
    in->point.out_index = (uint32_t)index;
    in->coinbase = (uint8_t)coinbase;
    return 1;
}

static int nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int hex(const char *s, size_t n, uint8_t *out, size_t bytes)
{
    if (n != 2*bytes) return 0;
    for (size_t i = 0; i < bytes; ++i) {
        int hi = nibble((unsigned char)s[2*i]), lo = nibble((unsigned char)s[2*i+1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)(16*hi + lo);
    }
    return 1;
}

static int descriptor(XslJsonView view, XslMultisigDescriptor *d)
{
    static const char *const names[] = {"threshold","pubkeys"};
    XslJsonView f[countof(names)], item;
    XslJsonArray keys;
    uint64_t threshold;
    if (!fields(view,names,f,countof(names),0) || !xsl_json_uint(f[0],&threshold) || threshold > UINT8_MAX ||
        !xsl_json_array(f[1],&keys)) return 0;
    d->threshold = (uint8_t)threshold;
    int status;
    while ((status = xsl_json_next(&keys,&item)) == 1) {
        char key[2*XSL_SQISIGN_KEY_BYTES + 1];
        size_t length;
        if (d->key_count == XSL_MAX_MULTISIG_KEYS || !xsl_json_utf8(item,key,sizeof key,&length) ||
            !hex(key,length,d->keys[d->key_count],XSL_SQISIGN_KEY_BYTES)) return 0;
        ++d->key_count;
    }
    return status == 0;
}

/* Same Unicode White_Space set used by Rust str::trim. It is not locale dependent. */
static size_t space(const unsigned char *p, size_t n)
{
    if (!n) return 0;
    if (*p == 32 || (*p >= 9 && *p <= 13)) return 1;
    if (n >= 2 && p[0] == 0xc2 && (p[1] == 0x85 || p[1] == 0xa0)) return 2;
    if (n < 3) return 0;
    if ((p[0] == 0xe1 && p[1] == 0x9a && p[2] == 0x80) ||
        (p[0] == 0xe2 && p[1] == 0x80 &&
          ((p[2] >= 0x80 && p[2] <= 0x8a) || p[2] == 0xa8 || p[2] == 0xa9 || p[2] == 0xaf)) ||
        (p[0] == 0xe2 && p[1] == 0x81 && p[2] == 0x9f) ||
        (p[0] == 0xe3 && p[1] == 0x80 && p[2] == 0x80)) return 3;
    return 0;
}

static void trim(const char *bytes, size_t length, size_t *start, size_t *end)
{
    const unsigned char *p = (const unsigned char *)bytes;
    size_t lead = 0, step;
    while ((step = space(p+lead,length-lead))) lead += step;
    *start = *end = lead;
    for (size_t i = lead; i < length;) {
        step = space(p+i,length-i);
        if (step) i += step;
        else *end = ++i;
    }
}

static int normalized(XslJsonView view, Text *out)
{
    size_t length;
    if (!view.start || !xsl_json_utf8(view,NULL,0,&length)) return 0;
    char *s = malloc(length+1);
    if (!s) return 0;
    if (!xsl_json_utf8(view,s,length+1,&length)) { free(s); return 0; }
    size_t first,last;
    trim(s,length,&first,&last);
    length = last-first;
    memmove(s,s+first,length);
    for (size_t i = 0; i < length; ++i)
        if (s[i] >= 'A' && s[i] <= 'Z') s[i] = (char)(s[i] + 'a' - 'A');
    *out = (Text){s,length};
    return 1;
}

static int text_compare(Text a, Text b)
{
    if (a.length != b.length) return a.length < b.length ? -1 : 1;
    return memcmp(a.bytes,b.bytes,a.length);
}

static int signature_order(const void *a, const void *b)
{
    const SignatureName *first = a, *second = b;
    const int address = text_compare(first->address,second->address);
    return address ? address : text_compare(first->key,second->key);
}

static int signatures(XslJsonView list, size_t count, XslCosignSignature *out, size_t *kept)
{
    if (!count) return 1;
    SignatureName *seen = calloc(count,sizeof *seen);
    if (!seen) return 0;
    static const char *const names[] = {"addr_hash_hex","pubkey_hex","sig_hex"};
    XslJsonArray it;
    int ok = xsl_json_array(list,&it);
    for (size_t i = 0; ok && i < count; ++i) {
        Text sig = {0};
        XslJsonView item, f[countof(names)];
        ok = xsl_json_next(&it,&item) == 1 && fields(item,names,f,countof(names),0) &&
            normalized(f[0],&seen[i].address) && normalized(f[1],&seen[i].key) && normalized(f[2],&sig);
        if (ok) {
            const Text a = seen[i].address, k = seen[i].key;
            XslCosignSignature *s = &out[*kept];
            if (hex(a.bytes,a.length,s->address,XSL_HASH_SIZE) && hex(k.bytes,k.length,s->key,XSL_SQISIGN_KEY_BYTES) &&
                hex(sig.bytes,sig.length,s->signature,XSL_SQISIGN_SIG_BYTES)) ++*kept;
        }
        free(sig.bytes);
    }
    if (ok) {
        qsort(seen,count,sizeof *seen,signature_order);
        for (size_t i = 1; i < count; ++i)
            if (!signature_order(&seen[i-1],&seen[i])) { ok = 0; break; }
    }
    for (size_t i = 0; i < count; ++i) { free(seen[i].key.bytes); free(seen[i].address.bytes); }
    free(seen);
    return ok;
}

int xsl_cosign_json_to_code(const char *json, size_t size, XslNetwork network, char **code, size_t *length)
{
    if (!json || !size || size > XSL_COSIGN_JSON_MAX || !code || !length) return 0;
    size_t first,last;
    trim(json,size,&first,&last);
    json += first;
    size = last-first;
    static const char *const names[] = {"spent_inputs","outputs","multisig_descriptors","signatures"};
    XslJsonView doc, f[countof(names)];
    XslCosignRequest q = {0};
    q.network = network;
    size_t raw_count = 0;
    if (!xsl_json_object((const unsigned char *)json,size,&doc) || !fields(doc,names,f,countof(names),1) ||
        !shape(f[0],XSL_MAX_TX_IO,&q.input_count) || !q.input_count ||
        !shape(f[1],XSL_COSIGN_OUTPUTS,&q.output_count) || !q.output_count ||
        !shape(f[2],XSL_MAX_TX_IO,&q.descriptor_count) ||
        (f[3].start && !shape(f[3],XSL_COSIGN_SIGNATURES,&raw_count))) return 0;
    XslCosignInput *inputs = calloc(q.input_count,sizeof *inputs);
    XslOutput *outputs = calloc(q.output_count,sizeof *outputs);
    XslMultisigDescriptor *descriptors = q.descriptor_count ? calloc(q.descriptor_count,sizeof *descriptors) : NULL;
    XslCosignSignature *sigs = raw_count ? calloc(raw_count,sizeof *sigs) : NULL;
    int ok = 0;
    if (!inputs || !outputs || (q.descriptor_count && !descriptors) || (raw_count && !sigs)) goto done;
    q.inputs = inputs;
    q.outputs = outputs;
    q.descriptors = descriptors;
    q.signatures = sigs;
    XslJsonArray it;
    XslJsonView item;
    if (!xsl_json_array(f[0],&it)) goto done;
    for (size_t i = 0; i < q.input_count; ++i)
        if (xsl_json_next(&it,&item) != 1 || !input(item,&inputs[i])) goto done;
    if (!xsl_json_array(f[1],&it)) goto done;
    for (size_t i = 0; i < q.output_count; ++i)
        if (xsl_json_next(&it,&item) != 1 || !output(item,&outputs[i])) goto done;
    if (!xsl_json_array(f[2],&it)) goto done;
    for (size_t i = 0; i < q.descriptor_count; ++i)
        if (xsl_json_next(&it,&item) != 1 || !descriptor(item,&descriptors[i])) goto done;
    XslCosignMeasure measure;
    size_t cap;
    if (!xsl_cosign_measure_slots(&q,&measure,&cap) || raw_count > cap ||
        !signatures(f[3],raw_count,sigs,&q.signature_count)) goto done;
    ok = xsl_cosign_encode(&q,code,length);
done:
    free(sigs);
    free(descriptors);
    free(outputs);
    free(inputs);
    return ok;
}
