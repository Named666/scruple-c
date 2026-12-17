#include "miner_dominance.h"

#include <stdlib.h>
#include <string.h>

static int address_order(const XslMinerRank *a, const XslMinerRank *b)
{
    /* Rust sorts by the string "unknown" or "xsl{version}:<hex>".
     * Lower-case hex order is raw byte order, and 'u' sorts before 'x'. */
    if (a->version != b->version) return (int)a->version - (int)b->version;
    return a->version ? memcmp(a->hash, b->hash, XSL_HASH_SIZE) : 0;
}

static int rank_order(const void *left, const void *right)
{
    const XslMinerRank *a = left, *b = right;
    if (a->blocks_won != b->blocks_won) return a->blocks_won > b->blocks_won ? -1 : 1;
    return address_order(a, b);
}

int xsl_miner_dominance(const XslBlockMiner *blocks, size_t count, XslMinerDominance *out)
{
    if (!out || (count && !blocks) || count > XSL_DOMINANCE_WINDOW) return 0;
    XslMinerDominance result = {0};
    XslMinerRank bins[XSL_DOMINANCE_WINDOW];
    for (size_t i = 0; i < count; ++i) {
        const XslBlockMiner *b = &blocks[i];
        if (i && blocks[i - 1].height <= b->height) return 0;
        if (!b->height) continue;
        if (b->version > 2) return 0;
        XslMinerRank key = {.version = b->version};
        if (key.version) memcpy(key.hash, b->hash, sizeof key.hash);
        size_t j = 0;
        while (j < result.unique_miners && address_order(&key, &bins[j])) ++j;
        if (j == result.unique_miners) {
            bins[j] = key;
            ++result.unique_miners;
        }
        ++bins[j].blocks_won;
        ++result.window;
    }
    qsort(bins, result.unique_miners, sizeof *bins, rank_order);
    result.count = result.unique_miners < XSL_DOMINANCE_RANKS ?
                   result.unique_miners : XSL_DOMINANCE_RANKS;
    memcpy(result.top, bins, result.count * sizeof *bins);
    *out = result;
    return 1;
}
