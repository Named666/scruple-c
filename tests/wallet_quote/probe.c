#include "wallet_quote.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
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
        XslWalletQuoteStatus status = xsl_wallet_quote(coins, n, (uint8_t)version, fixed ? &send : NULL,
                                                       rate, lower, &out);
        free(coins);
        if (status != XSL_WALLET_QUOTE_OK) {
            const unsigned char *bytes = (const unsigned char *)&out;
            for (size_t i = 0; i < sizeof out; ++i) assert(bytes[i] == 0x45);
            puts("error");
        } else {
            printf("%zu %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %zu %zu\n",
                   out.bytes, out.fee, out.send, out.change, out.absorbed, out.inputs, out.outputs);
        }
    }
    return 0;
}
