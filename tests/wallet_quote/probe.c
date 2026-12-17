#include "wallet_quote.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    int selecting = argc == 2 && !strcmp(argv[1], "select");
    assert(argc == 1 || selecting);
    unsigned version, fixed;
    uint64_t send, rate, lower;
    size_t n;
    while (scanf("%u %u %" SCNu64 " %" SCNu64 " %" SCNu64 " %zu",
                 &version, &fixed, &send, &rate, &lower, &n) == 6) {
        assert(version <= UINT8_MAX && fixed <= 1 && n < 2048);
        XslUtxo *coins = calloc(n ? n : 1, sizeof *coins);
        assert(coins);
        for (size_t i = 0; i < n; ++i) {
            unsigned signer, kind;
            XslUtxo *u = &coins[i];
            assert(scanf("%" SCNu64 " %" SCNu32 " %" SCNu32 " %u %u %" SCNu64,
                         &u->point.height, &u->point.tx_index, &u->point.out_index,
                         &signer, &kind, &u->output.amount) == 6);
            assert(signer < 1024 && kind < 256);
            u->output.address_hash[0] = (uint8_t)signer;
            u->output.address_hash[1] = (uint8_t)(signer >> 8);
            u->output.address_version = (uint8_t)kind;
        }

        XslWalletQuote out;
        memset(&out, 0x45, sizeof out);
        size_t indices[XSL_MAX_TX_IO];
        for (size_t i = 0; i < XSL_MAX_TX_IO; ++i) indices[i] = SIZE_MAX;
        XslWalletQuoteStatus status = selecting
            ? xsl_wallet_select(coins, n, (uint8_t)version, fixed ? &send : NULL, rate, lower, indices, &out)
            : xsl_wallet_quote(coins, n, (uint8_t)version, fixed ? &send : NULL, rate, lower, &out);
        if (status != XSL_WALLET_QUOTE_OK) {
            const unsigned char *bytes = (const unsigned char *)&out;
            for (size_t i = 0; i < sizeof out; ++i) assert(bytes[i] == 0x45);
            for (size_t i = 0; i < XSL_MAX_TX_IO; ++i) assert(indices[i] == SIZE_MAX);
            puts("error");
        } else {
            printf("%zu %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %zu %zu",
                   out.bytes, out.fee, out.send, out.change, out.absorbed, out.inputs, out.outputs);
            if (selecting) {
                uint64_t total = 0;
                for (size_t i = 0; i < out.inputs; ++i) {
                    assert(indices[i] < n);
                    const XslUtxo *u = coins + indices[i];
                    for (size_t j = 0; j < indices[i]; ++j) {
                        XslOutPoint earlier = coins[j].point;
                        assert(earlier.height != u->point.height || earlier.tx_index != u->point.tx_index ||
                               earlier.out_index != u->point.out_index);
                    }
                    total += u->output.amount;
                    printf(" %" PRIu64 ":%" PRIu32 ":%" PRIu32,
                           u->point.height, u->point.tx_index, u->point.out_index);
                }
                assert(total == out.fee + out.send + out.change);
            }
            putchar('\n');
        }
        free(coins);
    }
    return 0;
}
