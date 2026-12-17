#include "miner_dominance.h"
#include "wire_internal.h"

#include <assert.h>
#include <string.h>

static void prefix_cases(void)
{
    uint8_t prefix[XSL_COINBASE_PAYOUT_PREFIX_MAX] = {0};
    size_t n = xsl_varint_encode(2, prefix);
    prefix[n++] = 1;
    n += xsl_varint_encode(UINT64_MAX, prefix + n);
    n += xsl_varint_encode(XSL_MAX_TX_IO, prefix + n);
    size_t version = n;
    prefix[n++] = 2;
    memset(prefix + n, 0xef, XSL_HASH_SIZE);
    n += XSL_HASH_SIZE;
    n += xsl_varint_encode(UINT64_MAX, prefix + n);
    XslOutput payout = {.amount = 17};
    assert(xsl_coinbase_payout_prefix(prefix, n - 1, UINT64_MAX, &payout) != XSL_WIRE_OK);
    assert(xsl_coinbase_payout_prefix(prefix, n, 10, &payout) != XSL_WIRE_OK);
    assert(payout.amount == 17);
    assert(xsl_coinbase_payout_prefix(prefix, n, UINT64_MAX, &payout) == XSL_WIRE_OK);
    assert(payout.version == 2 && payout.amount == UINT64_MAX && payout.address[31] == 0xef);
    prefix[version] = 3;
    assert(xsl_coinbase_payout_prefix(prefix, n, UINT64_MAX, &payout) != XSL_WIRE_OK);
    assert(payout.version == 2);
    prefix[version] = 1;
    prefix[1] = 0;
    assert(xsl_coinbase_payout_prefix(prefix, n, UINT64_MAX, &payout) != XSL_WIRE_OK);
}

int main(void)
{
    prefix_cases();
    XslBlockMiner input[XSL_DOMINANCE_WINDOW + 1] = {0};
    XslMinerDominance out;
    assert(xsl_miner_dominance(NULL, 0, &out) && !out.count && !out.window);
    assert(xsl_miner_dominance(input, 1, &out) && !out.unique_miners && !out.window);
    for (size_t i = 0; i < XSL_DOMINANCE_WINDOW; ++i) {
        input[i].height = 200 - 2 * i;
        input[i].version = (uint8_t)(1 + (i % 2));
        input[i].hash[0] = (uint8_t)(i % 10);
    }
    assert(xsl_miner_dominance(input, XSL_DOMINANCE_WINDOW, &out));
    assert(out.window == 100 && out.unique_miners == 10 && out.count == 8);
    for (size_t i = 0; i < out.count; ++i) {
        const XslMinerRank *rank = &out.top[i];
        assert(rank->blocks_won == 10 && rank->version == (i < 5 ? 1 : 2));
        assert(rank->hash[0] == (i < 5 ? 2 * i : 2 * (i - 5) + 1));
    }
    /* Unknowns group together independently of bytes, first if counts tie. */
    input[0].version = input[1].version = 0;
    input[1].hash[3] = 255;
    input[2].version = input[3].version = 1;
    input[2].hash[0] = input[3].hash[0] = 9;
    assert(xsl_miner_dominance(input, 4, &out));
    assert(out.window == 4 && out.unique_miners == 2 && out.count == 2);
    assert(!out.top[0].version && out.top[0].blocks_won == 2 && out.top[0].hash[3] == 0);
    assert(out.top[1].version == 1 && out.top[1].blocks_won == 2 && out.top[1].hash[0] == 9);
    /* An explicit genesis record consumes a row but does not count. */
    input[3].height = 0;
    assert(xsl_miner_dominance(input, 4, &out) && out.window == 3);
    out.window = 99;
    assert(!xsl_miner_dominance(input, XSL_DOMINANCE_WINDOW + 1, &out) && out.window == 99);
    input[1].height = input[0].height;
    assert(!xsl_miner_dominance(input, 2, &out) && out.window == 99);
    input[0].version = 3;
    assert(!xsl_miner_dominance(input, 1, &out) && out.window == 99);
    return 0;
}
