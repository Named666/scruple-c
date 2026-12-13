#include "wallet_rbf_quote.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    (void)argv;
    if (argc > 1) {
        uint64_t old, rate, floor;
        size_t before, after;
        while (scanf("%" SCNu64 " %zu %zu %" SCNu64, &old, &before, &after, &rate) == 4) {
            if (xsl_wallet_rbf_fee(old, before, after, rate, &floor) == XSL_WALLET_QUOTE_OK)
                printf("%" PRIu64 "\n", floor);
            else puts("error");
        }
        return 0;
    }
    uint64_t result = 42;
    assert(xsl_wallet_rbf_fee(341, 341, 341, 1, &result) == XSL_WALLET_QUOTE_OK && result == 682);
    assert(xsl_wallet_rbf_fee(1000, 341, 400, 1, &result) == XSL_WALLET_QUOTE_OK && result == 1574);
    assert(xsl_wallet_rbf_fee(1000, 341, 304, 1, &result) == XSL_WALLET_QUOTE_OK && result == 1304);
    assert(xsl_wallet_rbf_fee(1, 1, 2, UINT64_MAX, &result) == XSL_WALLET_QUOTE_OVERFLOW && result == 1304);
    XslOutPoint point = {1, 0, 0};
    XslOutput outputs[] = {{.version = 1, .address = {0x71}, .amount = 10000000},
                           {.version = 1, .address = {0x7a}, .amount = 89999659}};
    XslWalletQuote quote;
    assert(xsl_wallet_rbf_shrink_quote(&point, 1, 1, outputs, 2, 1, 100000000, 341, 7, &quote) ==
           XSL_WALLET_QUOTE_OK);
    assert(quote.outputs == 2 && quote.bytes == 341 && quote.send == 10000000 &&
           quote.fee == 2387 && quote.change == 89997613);
    outputs[1].amount = 5000;
    assert(xsl_wallet_rbf_shrink_quote(&point, 1, 1, outputs, 2, 1, 10005341, 339, 7, &quote) ==
           XSL_WALLET_QUOTE_OK);
    assert(quote.outputs == 1 && quote.bytes == 304 && quote.send == 10000000 &&
           quote.fee == 5341 && !quote.change && quote.absorbed == 3213);
    unsigned char saved[sizeof quote];
    memcpy(saved, &quote, sizeof quote);
    assert(xsl_wallet_rbf_shrink_quote(&point, 1, 1, outputs, 2, 1, 10005341, 339, 30, &quote) ==
           XSL_WALLET_QUOTE_INSUFFICIENT);
    assert(!memcmp(saved, &quote, sizeof quote));
    const XslOutPoint combined[] = {{1, 0, 0}, {4, 0, 0}};
    assert(xsl_wallet_rbf_extra_quote(combined, 2, 1, outputs, 1, 110000000,
                                    304, 304, 7, &quote) == XSL_WALLET_QUOTE_OK);
    assert(quote.inputs == 2 && quote.outputs == 2 && quote.bytes == 344 &&
           quote.send == 10000000 && quote.change == 99997592 && quote.fee == 2408);
    assert(xsl_wallet_rbf_extra_quote(combined, 2, 1, outputs, 1, 10002249,
                                    304, 304, 7, &quote) == XSL_WALLET_QUOTE_OK);
    assert(quote.outputs == 1 && quote.bytes == 307 && quote.fee == 2249 && quote.absorbed == 100);
    XslOutput full[64] = {{0}};
    for (size_t i = 0; i < 64; ++i) full[i] = (XslOutput){.version = 1, .amount = 5000};
    memcpy(saved, &quote, sizeof quote);
    assert(xsl_wallet_rbf_extra_quote(combined, 2, 1, full, 64, 100000000,
                                    304, 304, 7, &quote) == XSL_WALLET_QUOTE_SIZE);
    assert(!memcmp(saved, &quote, sizeof quote));
    XslUtxo original = {.point = {1, 0, 0},
        .output = {.amount = 10000304, .address_version = 1, .address_hash = {0x79}}};
    XslUtxo candidates[] = {
        {.point = {12, 0, 0}, .output = {.amount = 1000, .address_version = 1, .address_hash = {0x79}}},
        {.point = {6, 0, 0}, .output = {.amount = 100000000, .address_version = 1, .address_hash = {0x79}}},
        {.point = {4, 0, 0}, .output = {.amount = 100000000, .address_version = 1, .address_hash = {0x79}}},
        original,
    };
    size_t selected[XSL_MAX_TX_IO] = {SIZE_MAX};
    assert(xsl_wallet_rbf_select_extra(&original, 1, outputs, 1, 304, 7, candidates, 4, selected, &quote)
           == XSL_WALLET_QUOTE_OK && quote.inputs == 2 && selected[0] == 2);
    candidates[1].point = candidates[2].point;
    memcpy(saved, &quote, sizeof quote);
    assert(xsl_wallet_rbf_select_extra(&original, 1, outputs, 1, 304, 7, candidates, 4, selected, &quote)
           == XSL_WALLET_QUOTE_INVALID && selected[0] == 2 && !memcmp(saved, &quote, sizeof quote));
    candidates[0].output.amount = 1200;
    candidates[1].output.amount = 1000;
    candidates[1].point.height = 6;
    candidates[2].output.address_version = 2;
    assert(xsl_wallet_rbf_select_extra(&original, 1, outputs, 1, 304, 7, candidates, 4, selected, &quote)
           == XSL_WALLET_QUOTE_OK && quote.inputs == 3 && quote.outputs == 1 &&
              selected[0] == 0 && selected[1] == 1 && quote.fee == 2504);
    candidates[1].output.amount = 100000000;
    candidates[2].output.address_version = 1;
    const size_t full_old_bytes = 1 + 1 + 3 + 1 + 64 * (1 + XSL_HASH_SIZE + 2) +
                                  1 + 1 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES;
    original.output.amount = 320000 + full_old_bytes;
    candidates[0].output.amount = 7 * (full_old_bytes + 3) - full_old_bytes + 100; /* covers relay increment with sub-dust excess */
    candidates[1].point.height = 6;
    assert(xsl_wallet_rbf_select_extra(&original, 1, full, 64, full_old_bytes, 7, candidates, 3, selected, &quote)
           == XSL_WALLET_QUOTE_OK && quote.inputs == 2 && quote.outputs == 64 && selected[0] == 0);
    puts("Read-only RBF fees: floor, shrink, drop, preserve outputs, and deterministic extra selection passed.");
    return 0;
}
