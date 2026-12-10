#include "mining.h"
#include "difficulty.h"
#include "wire_internal.h"
#include "network_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int xsl_mining_random_nonce(uint64_t *out)
{
    FILE *entropy = fopen("/dev/urandom", "rb");
    if (!entropy) return 0;
    uint64_t nonce;
    int read = fread(&nonce, 1, sizeof nonce, entropy) == sizeof nonce;
    fclose(entropy);
    if (read) *out = nonce;
    return read;
}

XslMineStatus xsl_mine_block_cancellable(XslProof *proof, const XslHash seed, uint8_t *block,
                                        size_t len, uint64_t attempts, XslHash id,
                                        XslMiningCancel cancel, void *context)
{
    XslHeader h;
    XslHash root, target, digest;
    if (len <= XSL_HEADER_SIZE || len > XSL_MAX_BLOCK_BYTES ||
        xsl_header_decode(block, XSL_HEADER_SIZE, &h) != XSL_WIRE_OK ||
        h.version != 1 || !xsl_target_from_bits(h.target_bits, target) ||
        xsl_block_root(block, len, root) != XSL_WIRE_OK ||
        memcmp(root, h.merkle_root, sizeof root) != 0)
        return XSL_MINE_BAD_TEMPLATE;

    /* The caller supplies a trusted node template. A matching root proves
     * integrity, not that all its transactions or its coinbase are valid. */
    for (uint64_t i = 0; i < attempts; ++i, ++h.nonce) {
        if (cancel && cancel(context)) return XSL_MINE_CANCELLED;
        if (!xsl_proof_hash(proof, seed, &h, digest)) return XSL_MINE_RESOURCE;
        if (memcmp(digest, target, sizeof digest) <= 0) {
            if (cancel && cancel(context)) return XSL_MINE_CANCELLED;
            xsl_header_encode(&h, block);
            xsl_header_id(&h, id);
            return XSL_MINE_FOUND;
        }
    }
    return XSL_MINE_EXHAUSTED;
}

XslMineStatus xsl_mine_block(XslProof *proof, const XslHash seed, uint8_t *block,
                            size_t len, uint64_t attempts, XslHash id)
{
    return xsl_mine_block_cancellable(proof, seed, block, len, attempts, id, NULL, NULL);
}

static size_t write_coinbase(uint8_t *out, uint64_t height, uint8_t payout_version,
                             const XslHash payout, uint64_t amount)
{
    uint8_t encoded[XSL_VARINT_MAX];
    size_t n = 0;
    out[n++] = 1; /* coinbase flag */
    size_t count = xsl_varint_encode(height, encoded);
    memcpy(out + n, encoded, count);
    n += count;
    out[n++] = 1; /* output count */
    out[n++] = payout_version;
    memcpy(out + n, payout, XSL_HASH_SIZE);
    n += XSL_HASH_SIZE;
    count = xsl_varint_encode(amount, encoded);
    memcpy(out + n, encoded, count);
    n += count;
    return n;
}

size_t xsl_build_coinbase_template(const XslHeader *header, uint64_t height, uint8_t payout_version,
                                   const XslHash payout, uint8_t block[static XSL_COINBASE_TEMPLATE_MAX])
{
    XslHeader h = *header;
    XslHash target;
    if (!height || h.version != 1 || (payout_version != 1 && payout_version != 2) ||
        !xsl_target_from_bits(h.target_bits, target)) return 0;

    uint8_t raw[XSL_COINBASE_TEMPLATE_MAX];
    xsl_header_encode(&h, raw);
    size_t n = XSL_HEADER_SIZE;
    raw[n++] = 1;
    n += write_coinbase(raw + n, height, payout_version, payout, XSL_BLOCK_SUBSIDY);
    if (xsl_block_root(raw, n, h.merkle_root) != XSL_WIRE_OK) return 0;
    xsl_header_encode(&h, raw);
    memcpy(block, raw, n);
    return n;
}

static int template_header(XslNetwork network, const XslIndexedHeader *parent,
                           XslHeaderLookup lookup, void *view, uint64_t now, XslHeader *out)
{
    enum { HISTORY = 61, MTP = 11 };
    if (!lookup || parent->height == UINT64_MAX) return 0;
    size_t n = parent->height < HISTORY ? (size_t)parent->height + 1 : HISTORY;
    XslHeader recent[HISTORY];
    XslIndexedHeader at = *parent;
    for (size_t i = n; i > 0; --i) {
        recent[i - 1] = at.header;
        if (i > 1) {
            XslIndexedHeader prev;
            if (!lookup(view, at.header.prev_hash, &prev) ||
                at.height == 0 || prev.height != at.height - 1 ||
                memcmp(prev.id, at.header.prev_hash, 32) != 0) return 0;
            at = prev;
        }
    }
    uint64_t times[MTP];
    size_t m = n < MTP ? n : MTP;
    for (size_t i = 0; i < m; ++i) {
        uint64_t timestamp = recent[n - m + i].timestamp;
        size_t j = i;
        while (j && times[j - 1] > timestamp) {
            times[j] = times[j - 1];
            --j;
        }
        times[j] = timestamp;
    }
    if (times[m / 2] == UINT64_MAX) return 0;
    uint64_t min_time = times[m / 2] + 1;
    XslHeader header = {0};
    header.version = 1;
    header.timestamp = now > min_time ? now : min_time;
    header.target_bits = xsl_next_target(network, recent, n);
    memcpy(header.prev_hash, parent->id, 32);
    *out = header;
    return 1;
}

size_t xsl_prepare_coinbase_template(XslNetwork network, const XslIndexedHeader *parent,
                                      XslHeaderLookup lookup, void *view, uint64_t now,
                                      uint8_t version, const XslHash payout,
                                      uint8_t block[static XSL_COINBASE_TEMPLATE_MAX],
                                      XslHeaderContext *ready)
{
    XslHeader header;
    if (!template_header(network, parent, lookup, view, now, &header)) return 0;
    uint8_t draft[XSL_COINBASE_TEMPLATE_MAX];
    size_t len = xsl_build_coinbase_template(&header, parent->height + 1, version, payout, draft);
    if (!len || xsl_header_decode(draft, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK ||
        xsl_check_header_context(network, &header, now, lookup, view, ready) != XSL_HEADER_OK)
        return 0;
    memcpy(block, draft, len);
    return len;
}


/* The wire limit makes each size at most 100,000. Split the product at
 * bit 32 so a 64-bit fee times another entry's size never truncates. */
static int rank_entries(const void *a, const void *b)
{
    const XslMempoolTx *x = a, *y = b;
    uint64_t low_x = (uint64_t)(uint32_t)x->fee * y->size;
    uint64_t low_y = (uint64_t)(uint32_t)y->fee * x->size;
    uint64_t high_x = (x->fee >> 32) * y->size + (low_x >> 32);
    uint64_t high_y = (y->fee >> 32) * x->size + (low_y >> 32);
    if (high_x != high_y) return high_x > high_y ? -1 : 1;
    if ((uint32_t)low_x != (uint32_t)low_y) return (uint32_t)low_x > (uint32_t)low_y ? -1 : 1;
    /* Rust's stable sort retains randomized hash-map order for exact ties. */
    return memcmp(x->txid, y->txid, XSL_HASH_SIZE);
}

static int still_current(const XslMempoolTx *tx, uint64_t height, uint8_t maturity,
                          XslUtxoLookup utxo, void *view)
{
    size_t count;
    const XslUtxo *spent = xsl_block_spent(tx->delta, &count);
    if (!count) return 0;
    for (size_t i = 0; i < count; ++i) {
        XslUtxo current;
        const XslUtxo *old = &spent[i];
        int rc = utxo(view, &old->point, &current);
        if (rc < 0) return -1;
        if (!rc || old->coinbase != current.coinbase ||
            old->output.amount != current.output.amount ||
            old->output.address_version != current.output.address_version ||
            memcmp(old->output.address_hash, current.output.address_hash, XSL_HASH_SIZE) ||
            memcmp(old->output.creating_txid, current.output.creating_txid, XSL_HASH_SIZE))
            return 0;
        uint64_t eligible = old->point.height > UINT64_MAX - maturity ?
                            UINT64_MAX : old->point.height + maturity;
        if (current.coinbase && height < eligible) return 0;
    }
    return 1;
}

size_t xsl_prepare_mempool_template(XslNetwork net, const XslIndexedHeader *parent,
                                     XslHeaderLookup lookup, XslUtxoLookup utxo, void *view,
                                     uint64_t now, uint8_t version, const XslHash payout,
                                     const XslMempool *pool,
                                     uint8_t block[static XSL_MAX_BLOCK_BYTES], XslHeaderContext *ready)
{
    const XslNetworkParams *params = xsl_network_params(net);
    XslHeader header;
    if (!params || !utxo || (version != 1 && version != 2) ||
        !template_header(net, parent, lookup, view, now, &header)) return 0;
    size_t count = xsl_mempool_count(pool);
    if (count > SIZE_MAX / sizeof(XslMempoolTx)) return 0;
    XslMempoolTx *candidates = count ? malloc(count * sizeof *candidates) : NULL;
    if (count && !candidates) return 0;
    size_t result = 0;
    for (size_t i = 0; i < count; ++i)
        if (!xsl_mempool_get(pool, i, &candidates[i]) ||
            !candidates[i].size || candidates[i].size > XSL_MAX_TRANSACTION_BYTES)
            goto done;
    if (count > 1) qsort(candidates, count, sizeof *candidates, rank_entries);

    const uint64_t height = parent->height + 1;
    size_t selected = 0, running = XSL_HEADER_SIZE + 128; /* Rust's selection budget. */
    uint64_t reward = XSL_BLOCK_SUBSIDY;
    for (size_t i = 0; i < count && selected + 1 < XSL_MAX_BLOCK_TX; ++i) {
        XslMempoolTx *tx = &candidates[i];
        if (tx->size > XSL_MAX_BLOCK_BYTES - running || tx->fee > UINT64_MAX - reward)
            continue;
        /* The mempool's input index prevents conflicting spends by design. */
        int status = still_current(tx, height, params->coinbase_maturity, utxo, view);
        if (status < 0) goto done;
        if (!status) continue;
        running += tx->size;
        reward += tx->fee;
        candidates[selected++] = *tx;
    }

    xsl_header_encode(&header, block);
    size_t len = XSL_HEADER_SIZE;
    len += xsl_varint_encode(selected + 1, block + len);
    len += write_coinbase(block + len, height, version, payout, reward);
    for (size_t i = 0; i < selected; ++i) {
        memcpy(block + len, candidates[i].bytes, candidates[i].size);
        len += candidates[i].size;
    }
    if (xsl_block_root(block, len, header.merkle_root) != XSL_WIRE_OK ||
        xsl_check_header_context(net, &header, now, lookup, view, ready) != XSL_HEADER_OK)
        goto done;
    xsl_header_encode(&header, block);
    result = len;
done:
    free(candidates);
    return result;
}
