#define _POSIX_C_SOURCE 200809L
#include "wallet_pending.h"
#include "wallet_lock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *password(void *ctx)
{
    (void)ctx;
    return getenv("SCRUPLE_PASSPHRASE");
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    char raw[2 * XSL_MAX_TRANSACTION_BYTES + 2];
    if (!fgets(raw, sizeof raw, stdin)) return 2;
    size_t n = strlen(raw);
    if (!n || raw[n - 1] != '\n' || !(n % 2)) return 2;
    raw[--n] = 0;
    unsigned char bytes[XSL_MAX_TRANSACTION_BYTES];
    if (!xsl_wallet_unhex(raw, n, bytes)) return 2;
    XslWalletSignedTx tx = {.raw = bytes, .size = n / 2};
    if (xsl_tx_ids(tx.raw, tx.size, &tx.ids) != XSL_WIRE_OK) return 2;
    XslWalletPendingPayment payment = {
        .version = 2, .amount = 149995000, .fee = 10000, .timestamp = 1701000000
    };
    memset(payment.hash, 0x81, sizeof payment.hash);
    XslWalletLock lock;
    if (xsl_wallet_lock_acquire(argv[1], &lock) != XSL_WALLET_LOCK_OK) return 2;
    XslWalletDocument doc;
    if (xsl_wallet_document_load(argv[1], 1, password, NULL, &doc) != XSL_WALLET_VIEW_OK) return 2;
    XslWalletPendingResult result = xsl_wallet_reserve_spend(argv[1], &doc, &tx, &payment);
    xsl_wallet_document_wipe(&doc);
    xsl_wallet_lock_release(&lock);
    printf("%d\n", result);
    return 0;
}
