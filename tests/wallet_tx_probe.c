#include "wallet_tx.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void print_hex(const uint8_t *data, size_t n)
{
    for (size_t i = 0; i < n; ++i) printf("%02x", (unsigned)data[i]);
    putchar('\n');
}

static int hex32(const char *text, uint8_t dst[static 32])
{
    if (strlen(text) != 64) return 0;
    static const char digs[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        const char *hi = strchr(digs, text[i*2]), *lo = strchr(digs, text[i*2+1]);
        if (!hi || !lo) return 0;
        dst[i] = (uint8_t)((hi - digs) * 16 + (lo - digs));
    }
    return 1;
}

static void reject(XslWalletTxPlan *plan, XslWalletTxStatus expected)
{
    XslWalletSignedTx out = {0};
    assert(xsl_wallet_sign_tx(plan, &out) == expected);
    assert(!out.raw && !out.size);
}

int main(int argc, char **argv)
{
    uint8_t pub[2][XSL_SQISIGN_KEY_BYTES], sec[2][XSL_SQISIGN_SECRET_KEY_BYTES];
    XslHash hashes[2];
    for (unsigned i = 0; i < 2; ++i) {
        uint8_t seed[32];
        memset(seed, 0x42 + (int)i, sizeof seed);
        if (!xsl_sqi_keypair_from_seed(seed, pub[i], sec[i])) return 1;
        xsl_address_hash_sqisign(pub[i], hashes[i]);
    }
    if (argc == 2 && !strcmp(argv[1], "addresses")) {
        print_hex(hashes[0], 32);
        print_hex(hashes[1], 32);
        return 0;
    }
    if (argc != 5) return 2;

    XslUtxo coins[3] = {0};
    for (size_t i = 0; i < 3; ++i) {
        XslUtxo *coin = &coins[2 - i];
        coin->point.height = i + 1;
        if (!hex32(argv[i + 2], coin->output.creating_txid)) return 2;
        memcpy(coin->output.address_hash, hashes[i % 2], 32);
        coin->output.amount = XSL_BLOCK_SUBSIDY;
        coin->output.address_version = 1;
        coin->coinbase = 1;
    }
    XslOutput outputs[2] = {{.amount = 149995000, .version = 2}, {.amount = 149995000, .version = 1}};
    memset(outputs[0].address, 0x81, 32);
    memset(outputs[1].address, 0x19, 32);
    XslWalletTxKey keys[] = {{pub[1], sec[1]}, {pub[0], sec[0]}};
    XslWalletTxPlan p = {XSL_DEVNET, 5, coins, 3, outputs, 2, keys, 2, 10000};
    if (!strcmp(argv[1], "reject")) {
        p.fee += 1;
        reject(&p, XSL_WALLET_TX_FEE);
        p.fee -= 1;
        outputs[0].amount += p.fee - 1;
        p.fee = 1;
        reject(&p, XSL_WALLET_TX_FEE);
        p.fee = 10000;
        outputs[0].amount = 149995000;
        outputs[1].amount += outputs[0].amount - 4999;
        outputs[0].amount = 4999;
        reject(&p, XSL_WALLET_TX_POLICY);
        outputs[0].amount = outputs[1].amount = 149995000;
        p.next_height = 4;
        reject(&p, XSL_WALLET_TX_POLICY);
        p.next_height = 5;
        p.key_count = 1;
        reject(&p, XSL_WALLET_TX_OWNER);
        p.key_count = 2;
        uint64_t before = coins[0].output.amount;
        coins[0].output.amount = UINT64_MAX;
        reject(&p, XSL_WALLET_TX_INVALID);
        coins[0].output.amount = before;
        coins[0].output.address_version = 2;
        reject(&p, XSL_WALLET_TX_OWNER);
        coins[0].output.address_version = 1;
        XslOutPoint saved = coins[0].point;
        coins[0].point = coins[2].point;
        reject(&p, XSL_WALLET_TX_INVALID);
        coins[0].point = saved;
        keys[0].secret_key = sec[0];
        reject(&p, XSL_WALLET_TX_CRYPTO);
        puts("refusal cases passed");
    } else {
        XslWalletSignedTx tx = {0};
        if (strcmp(argv[1], "sign")) return 2;
        XslWalletTxStatus r = xsl_wallet_sign_tx(&p, &tx);
        if (r != XSL_WALLET_TX_OK) { fprintf(stderr, "wallet transaction failed: %d\n", r); return 1; }
        print_hex(tx.raw, tx.size);
        print_hex(tx.ids.txid, 32);
        print_hex(tx.ids.wtxid, 32);
        print_hex(tx.sighash, 32);
        xsl_wallet_signed_tx_free(&tx);
    }
    for (size_t i = 0; i < 2; ++i) xsl_sqi_secret_key_wipe(sec[i]);
    return 0;
}
