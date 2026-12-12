/* Test-only entry point for the native wallet backend, with synthetic funds. */
#define _POSIX_C_SOURCE 200809L
#include "wallet.h"
#include "wallet_crypto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define PASS "native-wallet-fixture-only"
int main(int argc, char **argv)
{
    assert(argc == 3 || argc == 5 || argc == 7);
    XslWalletReceive first, current;
    int encrypted;
    if (!strcmp(argv[1], "create")) {
        char words[XSL_BIP39_PHRASE_MAX];
        assert(scruple_gui_wallet_create(argv[2], PASS, words, &first) == XSL_WALLET_CREATE_OK);
        unsigned spaces = 0;
        for (const char *p = words; *p; ++p) spaces += *p == ' ';
        xsl_wallet_crypto_wipe(words, sizeof words);
        assert(spaces == 23 && first.index == 0 && first.address[0]);
        struct stat st;
        assert(!stat(argv[2], &st) && (st.st_mode & 0777) == 0600);
        assert(scruple_gui_wallet_create(argv[2], PASS, words, &current) == XSL_WALLET_CREATE_EXISTS);
        assert(scruple_gui_wallet_open(argv[2], "wrong", &current, &encrypted) == XSL_WALLET_VIEW_AUTH);
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 0 && encrypted && !strcmp(current.address, first.address));
        assert(scruple_gui_wallet_receive(argv[2], "wrong", &current) == XSL_WALLET_APPEND_AUTH);
        assert(scruple_gui_wallet_receive(argv[2], PASS, &current) == XSL_WALLET_APPEND_OK);
        assert(current.index == 2 && strcmp(current.address, first.address));
    } else if (!strcmp(argv[1], "recover")) {
        char words[XSL_BIP39_PHRASE_MAX];
        uint8_t entropy[32] = {0}; /* Public deterministic recovery fixture, never user data. */
        assert(xsl_bip39_entropy_to_mnemonic(entropy, words, sizeof words));
        assert(scruple_gui_wallet_recover(argv[2], "invalid", PASS) == XSL_WALLET_CREATE_INPUT);
        assert(scruple_gui_wallet_recover(argv[2], words, PASS) == XSL_WALLET_CREATE_OK);
        assert(scruple_gui_wallet_recover(argv[2], words, PASS) == XSL_WALLET_CREATE_EXISTS);
        xsl_wallet_crypto_wipe(words, sizeof words);
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 38 && encrypted && current.address[0]);
    } else if (!strcmp(argv[1], "desktop-stale")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        XslWalletBalance b;
        assert(scruple_gui_wallet_balance(argv[2], PASS, &rpc, &b) == XSL_WALLET_BALANCE_STALE);
        assert(!b.spendable && !b.frozen && !b.pending && !b.immature);
        return 0;
    } else if (!strcmp(argv[1], "desktop-balance")) {
        assert(argc == 7);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        uint64_t expected_height = (uint64_t)strtoull(argv[5], NULL, 10);
        uint64_t spend = (uint64_t)strtoull(argv[6], NULL, 10);
        XslWalletBalance b;
        assert(scruple_gui_wallet_balance(argv[2], "wrong", &rpc, &b) == XSL_WALLET_BALANCE_LOAD);
        assert(b.wallet_error == XSL_WALLET_VIEW_AUTH);
        assert(scruple_gui_wallet_balance(argv[2], PASS, &rpc, &b) == XSL_WALLET_BALANCE_OK);
        assert(b.height == expected_height);
        assert(b.output_count == (b.height ? 1 : 0));
        assert(b.spendable == spend && b.frozen == 0 && b.pending == 0);
        assert(b.immature == (b.height == 1 ? UINT64_C(100000000) : 0));
        return 0;
    } else if (!strcmp(argv[1], "rescan") || !strcmp(argv[1], "funded-rescan")) {
        assert(argc == 5);
        XslRpcClient rpc = {argv[3], argv[4], 2000};
        XslRescanSummary summary;
        assert(scruple_gui_wallet_rescan(argv[2], "wrong", &rpc, &summary) == XSL_RESCAN_AUTH);
        assert(scruple_gui_wallet_rescan(argv[2], PASS, &rpc, &summary) == XSL_RESCAN_OK);
        if (!strcmp(argv[1], "funded-rescan")) {
            assert(summary.utxos == 1 && summary.balance == UINT64_C(100000000) && summary.highest_used == 38);
            assert(summary.derived >= XSL_WALLET_DEFAULT_GAP);
        } else assert(summary.utxos == 0 && summary.balance == 0);
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index >= 38 && encrypted && current.address[0]);
    } else {
        assert(!strcmp(argv[1], "open"));
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 2 && encrypted);
    }
    printf("%s\n", current.address);
    return 0;
}
