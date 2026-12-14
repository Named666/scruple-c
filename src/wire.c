#include "wire_internal.h"

#include <string.h>

enum { MAX_KEYS = XSL_MAX_MULTISIG_KEYS, PK_LEN = XSL_SQISIGN_KEY_BYTES, SIG_LEN = XSL_SQISIGN_SIG_BYTES };

typedef struct {
    const uint8_t *data;
    size_t len, pos;
    XslWireStatus error;
} Reader;

/* First failure wins. Later cursor operations do not consume input on error. */
static const uint8_t *take(Reader *r, size_t n)
{
    const uint8_t *p;
    if (r->error != XSL_WIRE_OK) return NULL;
    if (n > r->len - r->pos) {
        r->error = XSL_WIRE_EOF;
        return NULL;
    }
    p = r->data + r->pos; /* All private callers request at least one byte. */
    r->pos += n;
    return p;
}

static void reject(Reader *r, XslWireStatus error)
{
    if (r->error == XSL_WIRE_OK) r->error = error;
}

static uint64_t read_le(Reader *r, size_t n)
{
    const uint8_t *p = take(r, n);
    uint64_t value = 0;
    if (p)
        for (size_t i = 0; i < n; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void write_le(uint8_t *p, size_t n, uint64_t value)
{
    for (size_t i = 0; i < n; ++i) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t read_varint(Reader *r, uint64_t max)
{
    uint64_t value = 0;
    for (unsigned shift = 0; shift <= 63; shift += 7) {
        unsigned b = (unsigned)read_le(r, 1);
        if (r->error != XSL_WIRE_OK) return 0;
        if (shift != 0 && b == 0) {
            reject(r, XSL_WIRE_NONCANONICAL);
            return 0;
        }
        if (shift == 63 && b > 1) break;
        value |= (uint64_t)(b & 127) << shift;
        if (b < 128) {
            if (value <= max) return value;
            reject(r, XSL_WIRE_BOUNDS);
            return 0;
        }
    }
    reject(r, XSL_WIRE_OVERFLOW);
    return 0;
}

static XslWireStatus finish(Reader *r)
{
    if (r->pos != r->len) reject(r, XSL_WIRE_TRAILING);
    return r->error;
}

size_t xsl_varint_encode(uint64_t value, uint8_t out[static XSL_VARINT_MAX])
{
    size_t n = 0;
    do {
        uint8_t low = (uint8_t)(value & 127);
        value >>= 7;
        out[n++] = (uint8_t)(low | (value ? 128 : 0));
    } while (value);
    return n;
}

XslWireStatus xsl_varint_decode(const uint8_t *data, size_t len, uint64_t *out)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    uint64_t value = read_varint(&r, UINT64_MAX);
    if (finish(&r) == XSL_WIRE_OK) *out = value;
    return r.error;
}

/* Own the header field order here; never serialize C struct padding. */
void xsl_header_encode(const XslHeader *h, uint8_t out[static XSL_HEADER_SIZE])
{
    out[0] = h->version;
    memcpy(out + 1, h->prev_hash, 32);
    memcpy(out + 33, h->merkle_root, 32);
    write_le(out + XSL_HEADER_TIMESTAMP_OFFSET, 8, h->timestamp);
    write_le(out + 73, 4, h->target_bits);
    write_le(out + 77, 8, h->nonce);
}

static XslHeader read_header(Reader *r)
{
    XslHeader h = {0};
    const uint8_t *bytes = take(r, XSL_HEADER_SIZE);
    if (bytes) {
        Reader fields = {bytes, XSL_HEADER_SIZE, XSL_HEADER_TIMESTAMP_OFFSET, XSL_WIRE_OK};
        h.version = bytes[0];
        memcpy(h.prev_hash, bytes + 1, 32);
        memcpy(h.merkle_root, bytes + 33, 32);
        h.timestamp = read_le(&fields, 8);
        h.target_bits = (uint32_t)read_le(&fields, 4);
        h.nonce = read_le(&fields, 8);
    }
    return h;
}

XslWireStatus xsl_header_decode(const uint8_t *data, size_t len, XslHeader *out)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    XslHeader value = read_header(&r);
    if (finish(&r) == XSL_WIRE_OK) *out = value;
    return r.error;
}

static void read_auth(Reader *r, XslWireAuth *out)
{
    unsigned tag = (unsigned)read_le(r, 1);
    if (tag == 1) {
        const uint8_t *p = take(r, PK_LEN + SIG_LEN);
        if (out && p) *out = (XslWireAuth){p, p + PK_LEN, 1, 1, 1};
    } else if (tag == 2) {
        unsigned m = (unsigned)read_le(r, 1);
        unsigned n = (unsigned)read_le(r, 1);
        if (m == 0 || m > n || n > MAX_KEYS) {
            reject(r, XSL_WIRE_BOUNDS);
            return;
        }
        /* Check the complete minimum before interpreting keys, matching Rust. */
        const uint8_t *bytes = take(r, n * PK_LEN + 1 + m * (1 + SIG_LEN));
        if (!bytes) return;
        for (size_t k = 1; k < n; ++k) {
            if (memcmp(bytes + (k - 1) * PK_LEN, bytes + k * PK_LEN, PK_LEN) >= 0) {
                reject(r, XSL_WIRE_BOUNDS);
                return;
            }
        }
        if (bytes[n * PK_LEN] != m) {
            reject(r, XSL_WIRE_BOUNDS);
            return;
        }
        const uint8_t *signers = bytes + n * PK_LEN + 1;
        unsigned previous = 0;
        for (size_t k = 0; k < m; ++k) {
            unsigned signer = signers[k * (1 + SIG_LEN)];
            if (signer >= n || (k && signer <= previous)) {
                reject(r, XSL_WIRE_BOUNDS);
                return;
            }
            previous = signer;
        }
        if (out) *out = (XslWireAuth){bytes, signers, 2, (uint8_t)m, (uint8_t)n};
    } else {
        reject(r, XSL_WIRE_BOUNDS);
    }
}

XslWireStatus xsl_read_auth_fields(const uint8_t *data, size_t len, XslWireAuth *out)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    XslWireAuth auth;
    read_auth(&r, &auth);
    if (finish(&r) == XSL_WIRE_OK) *out = auth;
    return r.error;
}

static XslOutPoint read_outpoint(Reader *r)
{
    XslOutPoint p;
    p.height = read_varint(r, UINT64_MAX);
    p.tx_index = (uint32_t)read_varint(r, UINT32_MAX);
    p.out_index = (uint32_t)read_varint(r, UINT32_MAX);
    return p;
}

static XslTxWire read_tx(Reader *r, XslTxFields *fields)
{
    XslTxWire tx = {0};
    size_t start = r->pos;
    unsigned flag = (unsigned)read_le(r, 1);
    if (flag == 1) {
        tx.is_coinbase = 1;
        tx.height = read_varint(r, UINT64_MAX);
    } else if (flag == 0) {
        tx.input_count = (size_t)read_varint(r, XSL_MAX_TX_IO);
        for (size_t i = 0; i < tx.input_count && r->error == XSL_WIRE_OK; ++i) {
            XslOutPoint input = read_outpoint(r);
            if (fields && fields->inputs) fields->inputs[i] = input;
        }
    } else {
        reject(r, XSL_WIRE_BOUNDS);
    }
    tx.output_count = (size_t)read_varint(r, XSL_MAX_TX_IO);
    for (size_t i = 0; i < tx.output_count && r->error == XSL_WIRE_OK; ++i) {
        const uint8_t *p = take(r, 33);
        uint64_t amount = read_varint(r, UINT64_MAX);
        if (fields && fields->outputs && p) {
            fields->outputs[i].amount = amount;
            fields->outputs[i].version = p[0];
            memcpy(fields->outputs[i].address, p + 1, 32);
        }
    }
    tx.body_len = r->pos - start;
    if (!tx.is_coinbase) {
        tx.auth_count = (size_t)read_varint(r, XSL_MAX_TX_IO);
        for (size_t i = 0; i < tx.auth_count && r->error == XSL_WIRE_OK; ++i)
            read_auth(r, fields && fields->authors ? &fields->authors[i] : NULL);
    }
    return tx;
}

XslWireStatus xsl_read_tx_fields(const uint8_t *data, size_t len, XslTxFields *fields, XslTxWire *out)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    XslTxWire tx = read_tx(&r, fields);
    if (finish(&r) == XSL_WIRE_OK) *out = tx;
    return r.error;
}

XslWireStatus xsl_tx_inspect(const uint8_t *data, size_t len, XslTxWire *out)
{
    return xsl_read_tx_fields(data, len, NULL, out);
}

XslWireStatus xsl_tx_bump_inspect(const uint8_t *data, size_t len, XslTxBumpWire *out)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    XslTxBumpWire draft = {0};
    draft.tx = read_tx(&r, NULL);
    draft.tx_len = r.pos;
    draft.proof_count = (size_t)read_varint(&r, XSL_MAX_RBF_SHRINK_PROOFS);
    for (size_t i = 0; i < draft.proof_count && r.error == XSL_WIRE_OK; ++i) {
        XslRbfShrinkProof *p = &draft.proofs[i];
        const uint8_t *old = take(&r, sizeof p->old_txid);
        if (!old) break;
        memcpy(p->old_txid, old, sizeof p->old_txid);
        size_t start = r.pos;
        read_auth(&r, NULL);
        p->auth = data + start;
        p->auth_len = r.pos - start;
    }
    if (finish(&r) == XSL_WIRE_OK) *out = draft;
    return r.error;
}

size_t xsl_tx_bump_encode(const uint8_t *tx, size_t tx_len, const XslRbfShrinkProof *proofs,
                          size_t count, uint8_t *out, size_t cap)
{
    uint8_t number[XSL_VARINT_MAX];
    if (!tx || !out || !tx_len || count > XSL_MAX_RBF_SHRINK_PROOFS || (count && !proofs))
        return 0;
    const size_t prefix = xsl_varint_encode(count, number);
    XslTxWire tx_wire;
    if (tx_len > cap || prefix > cap - tx_len || xsl_tx_inspect(tx, tx_len, &tx_wire) != XSL_WIRE_OK)
        return 0;
    size_t total = tx_len + prefix;
    for (size_t i = 0; i < count; ++i) {
        const XslRbfShrinkProof *proof = &proofs[i];
        if (!proof->auth || !proof->auth_len || sizeof proof->old_txid > cap - total)
            return 0;
        total += sizeof proof->old_txid;
        if (proof->auth_len > cap - total) return 0;
        Reader reader = {proof->auth, proof->auth_len, 0, XSL_WIRE_OK};
        read_auth(&reader, NULL);
        if (finish(&reader) != XSL_WIRE_OK) return 0;
        total += proof->auth_len;
    }
    memcpy(out, tx, tx_len);
    memcpy(out + tx_len, number, prefix);
    size_t pos = tx_len + prefix;
    for (size_t i = 0; i < count; ++i) {
        memcpy(out + pos, proofs[i].old_txid, sizeof proofs[i].old_txid);
        pos += sizeof proofs[i].old_txid;
        memcpy(out + pos, proofs[i].auth, proofs[i].auth_len);
        pos += proofs[i].auth_len;
    }
    return total;
}

XslWireStatus xsl_dsproof_inspect(const uint8_t *data, size_t len, XslDsProofWire *out)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    XslDsProofWire proof = {.point = read_outpoint(&r)};
    const uint8_t *original = take(&r, sizeof proof.original_id);
    if (original) {
        memcpy(proof.original_id, original, sizeof proof.original_id);
        proof.conflicting_tx = data + r.pos;
        size_t start = r.pos;
        (void)read_tx(&r, NULL);
        proof.tx_len = r.pos - start;
    }
    if (finish(&r) == XSL_WIRE_OK) *out = proof;
    return r.error;
}

size_t xsl_dsproof_encode(const XslDsProofWire *proof, uint8_t *out, size_t cap)
{
    uint8_t prefix[3 * XSL_VARINT_MAX + 32];
    size_t n = xsl_varint_encode(proof->point.height, prefix);
    n += xsl_varint_encode(proof->point.tx_index, prefix + n);
    n += xsl_varint_encode(proof->point.out_index, prefix + n);
    memcpy(prefix + n, proof->original_id, sizeof proof->original_id);
    n += sizeof proof->original_id;
    if (cap < n || !proof->conflicting_tx || !proof->tx_len || proof->tx_len > cap - n)
        return 0;
    memcpy(out, prefix, n);
    memcpy(out + n, proof->conflicting_tx, proof->tx_len);
    return n + proof->tx_len;
}

XslWireStatus xsl_block_count_prefix(const uint8_t *bytes, size_t len, size_t *count)
{
    Reader r = {bytes, len, 0, XSL_WIRE_OK};
    uint64_t value = read_varint(&r, XSL_MAX_BLOCK_TX);
    if (r.error == XSL_WIRE_OK) *count = (size_t)value;
    return r.error;
}

XslWireStatus xsl_coinbase_payout_prefix(const uint8_t *bytes, size_t len,
                                        uint64_t height, XslOutput *out)
{
    Reader r = {bytes, len, 0, XSL_WIRE_OK};
    if (!read_varint(&r, XSL_MAX_BLOCK_TX) || read_le(&r, 1) != 1 ||
        read_varint(&r, UINT64_MAX) != height || !read_varint(&r, XSL_MAX_TX_IO))
        reject(&r, XSL_WIRE_BOUNDS);
    const uint8_t *destination = take(&r, 33);
    uint64_t value = read_varint(&r, UINT64_MAX);
    if (r.error == XSL_WIRE_OK) {
        if (destination[0] != 1 && destination[0] != 2) return XSL_WIRE_BOUNDS;
        XslOutput first = {.version = destination[0], .amount = value};
        memcpy(first.address, destination + 1, sizeof first.address);
        *out = first;
    }
    return r.error;
}

XslWireStatus xsl_scan_block(const uint8_t *data, size_t len, XslBlockWire *out,
                             XslTxVisitor visit, void *context)
{
    Reader r = {data, len, 0, XSL_WIRE_OK};
    XslBlockWire block;
    block.header = read_header(&r);
    block.tx_count = (size_t)read_varint(&r, XSL_MAX_BLOCK_TX);
    for (size_t i = 0; i < block.tx_count && r.error == XSL_WIRE_OK; ++i) {
        size_t start = r.pos;
        XslTxWire tx = read_tx(&r, NULL);
        if (visit && r.error == XSL_WIRE_OK)
            visit(context, data + start, tx.body_len, r.pos - start);
    }
    if (finish(&r) == XSL_WIRE_OK) *out = block;
    return r.error;
}

XslWireStatus xsl_block_inspect(const uint8_t *data, size_t len, XslBlockWire *out)
{
    return xsl_scan_block(data, len, out, NULL, NULL);
}
