#include "mining.h"
#include "difficulty.h"

#include <string.h>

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

size_t xsl_build_coinbase_template(const XslHeader *header, uint64_t height, uint8_t payout_version,
                                   const XslHash payout, uint8_t block[static XSL_COINBASE_TEMPLATE_MAX])
{
    XslHeader h = *header;
    XslHash target;
    if (!height || h.version != 1 || (payout_version != 1 && payout_version != 2) ||
        !xsl_target_from_bits(h.target_bits, target)) return 0;

    uint8_t raw[XSL_COINBASE_TEMPLATE_MAX], encoded[XSL_VARINT_MAX];
    xsl_header_encode(&h, raw);
    size_t n = XSL_HEADER_SIZE;
    raw[n++] = 1; /* transaction count */
    raw[n++] = 1; /* coinbase flag */
    size_t count = xsl_varint_encode(height, encoded);
    memcpy(raw + n, encoded, count);
    n += count;
    raw[n++] = 1; /* output count */
    raw[n++] = payout_version;
    memcpy(raw + n, payout, XSL_HASH_SIZE);
    n += XSL_HASH_SIZE;
    count = xsl_varint_encode(XSL_BLOCK_SUBSIDY, encoded);
    memcpy(raw + n, encoded, count);
    n += count;
    if (xsl_block_root(raw, n, h.merkle_root) != XSL_WIRE_OK) return 0;
    xsl_header_encode(&h, raw);
    memcpy(block, raw, n);
    return n;
}

size_t xsl_prepare_coinbase_template(XslNetwork network, const XslIndexedHeader *parent,
                                      XslHeaderLookup lookup, void *view, uint64_t now,
                                      uint8_t version, const XslHash payout,
                                      uint8_t block[static XSL_COINBASE_TEMPLATE_MAX],
                                      XslHeaderContext *ready)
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
    uint8_t draft[XSL_COINBASE_TEMPLATE_MAX];
    size_t len = xsl_build_coinbase_template(&header, parent->height + 1, version, payout, draft);
    if (!len || xsl_header_decode(draft, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK ||
        xsl_check_header_context(network, &header, now, lookup, view, ready) != XSL_HEADER_OK)
        return 0;
    memcpy(block, draft, len);
    return len;
}
