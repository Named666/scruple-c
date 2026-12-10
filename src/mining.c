#include "mining.h"
#include "difficulty.h"

#include <string.h>

XslMineStatus xsl_mine_block(XslProof *proof, const XslHash seed, uint8_t *block,
                            size_t len, uint64_t attempts, XslHash id)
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
        if (!xsl_proof_hash(proof, seed, &h, digest)) return XSL_MINE_RESOURCE;
        if (memcmp(digest, target, sizeof digest) <= 0) {
            xsl_header_encode(&h, block);
            xsl_header_id(&h, id);
            return XSL_MINE_FOUND;
        }
    }
    return XSL_MINE_EXHAUSTED;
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
