#include "wallet_payout.h"
#include "wallet_document.h"

#include <string.h>

XslWalletViewResult xsl_wallet_mining_payout(const char *path, XslNetwork network,
                                            XslWalletPassphrase pass, void *ctx,
                                            char out[static XSL_ADDRESS_TEXT_MAX])
{
    XslWalletDocument doc;
    XslWalletViewResult result = xsl_wallet_document_load(path, 1, pass, ctx, &doc);
    if (result != XSL_WALLET_VIEW_OK) return result;
    static const char *const names[] = {"keys", "master_seed_hex", "mnemonic_entropy_hex"};
    XslJsonView f[3], row;
    XslJsonArray keys;
    XslWalletPublicKey key;
    XslHash payout;
    int found = 0, receive = 0;
    result = XSL_WALLET_VIEW_INVALID;
    if (!xsl_json_fields(doc.payload, names, f, 3) || !xsl_json_array(f[0], &keys) ||
        !xsl_wallet_read_hd(f[1], f[2], NULL)) goto done;
    int next;
    while ((next = xsl_json_next(&keys, &row)) > 0) {
        if (!xsl_wallet_read_key(row, &key, 1)) goto done;
        int change = key.indexed && (key.index & 1);
        if (!found || (!receive && !change)) {
            memcpy(payout, key.hash, sizeof payout);
            found = 1;
            receive = !change;
        }
    }
    if (next < 0) goto done;
    if (!found) {
        result = XSL_WALLET_VIEW_NO_KEY;
        goto done;
    }
    char address[XSL_ADDRESS_TEXT_MAX];
    if (xsl_address_format_bech32m(network, 1, payout, address, sizeof address)) {
        memcpy(out, address, strlen(address) + 1);
        result = XSL_WALLET_VIEW_OK;
    }
done:
    xsl_wallet_document_wipe(&doc);
    return result;
}
