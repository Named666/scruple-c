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
