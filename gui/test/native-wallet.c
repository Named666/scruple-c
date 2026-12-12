/* Test-only entry point for the native wallet backend, with synthetic funds. */
#define _POSIX_C_SOURCE 200809L
#include "wallet.h"
#include "wallet_crypto.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#define PASS "native-wallet-fixture-only"
int main(int argc, char **argv)
{
    assert(argc == 3);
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
    } else {
        assert(!strcmp(argv[1], "open"));
        assert(scruple_gui_wallet_open(argv[2], PASS, &current, &encrypted) == XSL_WALLET_VIEW_OK);
        assert(current.index == 2 && encrypted);
    }
    printf("%s\n", current.address);
    return 0;
}
