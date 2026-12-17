#include "multisig_cosign_json.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    char *out;
    size_t length, depth;
    int pretty, quoted;
    char last;
} Writer;

static void raw(Writer *w, const char *bytes, size_t length)
{
    if (w->out) memcpy(w->out + w->length, bytes, length);
    w->length += length;
}

static void indent(Writer *w)
{
    raw(w,"\n",1);
    for (size_t i = 0; i < w->depth; ++i) raw(w,"  ",2);
}

/* The typed traversal below emits only numbers, booleans, field names and
 * hex strings; it never emits an escaped character or raw user text. */
static void emit(Writer *w, const char *bytes, size_t length)
{
    if (!w->pretty) { raw(w,bytes,length); return; }
    for (size_t i = 0; i < length; ++i) {
        char c = bytes[i];
        if (!w->quoted) {
            if (c == '}' || c == ']') {
                --w->depth;
                if (w->last != '{' && w->last != '[') indent(w);
            } else if (w->last == '{' || w->last == '[' || w->last == ',') indent(w);
            else if (w->last == ':') raw(w," ",1);
            if (c == '{' || c == '[') ++w->depth;
        }
        if (c == '"') w->quoted = !w->quoted;
        raw(w,&c,1);
        w->last = c;
    }
}

#define literal(w, s) emit((w), (s), sizeof(s)-1)

static void uint64(Writer *w, uint64_t value)
{
    char digits[20], *p = digits + sizeof digits;
    do {
        *--p = (char)('0' + (value % 10));
        value /= 10;
    } while (value);
    emit(w,p,(size_t)(digits + sizeof digits - p));
}

static void hex(Writer *w, const uint8_t *p, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    literal(w,"\"");
    for (size_t i = 0; i < n; ++i) {
        char pair[] = {digits[p[i] >> 4], digits[p[i] & 15]};
        emit(w,pair,sizeof pair);
    }
    literal(w,"\"");
}

static void hash(Writer *w, const XslHash bytes)
{
    literal(w,"[");
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        if (i) literal(w,",");
        uint64(w,bytes[i]);
    }
    literal(w,"]");
}

static void output(Writer *w, const XslOutput *o)
{
    literal(w,"{\"addr_version\":");
    uint64(w,o->version);
    literal(w,",\"addr_hash\":");
    hash(w,o->address);
    literal(w,",\"amount\":");
    uint64(w,o->amount);
    literal(w,"}");
}

static void encode(Writer *w, const XslCosignRequest *q)
{
    literal(w,"{\"spent_inputs\":[");
    for (size_t i = 0; i < q->input_count; ++i) {
        const XslCosignInput *in = &q->inputs[i];
        if (i) literal(w,",");
        literal(w,"{\"outpoint\":{\"height\":");
        uint64(w,in->point.height);
        literal(w,",\"tx_index\":");
        uint64(w,in->point.tx_index);
        literal(w,",\"out_index\":");
        uint64(w,in->point.out_index);
        literal(w,"},\"utxo\":{\"txid\":");
        hash(w,in->txid);
        literal(w,",\"output\":");
        output(w,&in->output);
        if (in->coinbase) literal(w,",\"is_coinbase\":true}}");
        else literal(w,",\"is_coinbase\":false}}");
    }
    literal(w,"],\"outputs\":[");
    for (size_t i = 0; i < q->output_count; ++i) {
        if (i) literal(w,",");
        output(w,&q->outputs[i]);
    }
    literal(w,"],\"multisig_descriptors\":[");
    for (size_t i = 0; i < q->descriptor_count; ++i) {
        const XslMultisigDescriptor *d = &q->descriptors[i];
        if (i) literal(w,",");
        literal(w,"{\"threshold\":");
        uint64(w,d->threshold);
        literal(w,",\"pubkeys\":[");
        for (size_t j = 0; j < d->key_count; ++j) {
            if (j) literal(w,",");
            hex(w,d->keys[j],XSL_SQISIGN_KEY_BYTES);
        }
        literal(w,"]}");
    }
    literal(w,"],\"signatures\":[");
    for (size_t i = 0; i < q->signature_count; ++i) {
        const XslCosignSignature *s = &q->signatures[i];
        if (i) literal(w,",");
        literal(w,"{\"addr_hash_hex\":");
        hex(w,s->address,XSL_HASH_SIZE);
        literal(w,",\"pubkey_hex\":");
        hex(w,s->key,XSL_SQISIGN_KEY_BYTES);
        literal(w,",\"sig_hex\":");
        hex(w,s->signature,XSL_SQISIGN_SIG_BYTES);
        literal(w,"}");
    }
    literal(w,"]}");
}

static int encode_json(const XslCosignRequest *q, char **out, size_t *length, int pretty)
{
    XslCosignMeasure measure;
    if (!out || !length || !xsl_cosign_measure(q,&measure)) return 0;
    Writer bytes = {.pretty=pretty};
    encode(&bytes,q);
    if (bytes.length > XSL_COSIGN_JSON_MAX) return 0;
    char *json = malloc(bytes.length + 1);
    if (!json) return 0;
    Writer fill = {.out=json,.pretty=pretty};
    encode(&fill,q);
    json[fill.length] = 0;
    *out = json;
    *length = fill.length;
    return 1;
}

int xsl_cosign_json_encode(const XslCosignRequest *q, char **out, size_t *length)
{
    return encode_json(q,out,length,0);
}

int xsl_cosign_json_encode_pretty(const XslCosignRequest *q, char **out, size_t *length)
{
    return encode_json(q,out,length,1);
}
