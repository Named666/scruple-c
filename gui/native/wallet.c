#include "wallet.h"
#include "wallet_crypto.h"
#include "wallet_document.h"

#include <openssl/rand.h>
#include <string.h>

static const char *passphrase(void *ctx)
{
    return *(const char *const *)ctx;
}

XslWalletCreateResult scruple_gui_wallet_create(const char *path, const char *password,
    char phrase[static XSL_BIP39_PHRASE_MAX], XslWalletReceive *receive)
{
    uint8_t entropy[32];
    XslWalletReceive first = {0};
    XslWalletCreateResult status = XSL_WALLET_CREATE_CRYPTO;
    if (RAND_priv_bytes(entropy, sizeof entropy) == 1)
        status = xsl_wallet_create(path, entropy, sizeof entropy, 1, password,
                                   phrase, first.address);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    if (status == XSL_WALLET_CREATE_OK) *receive = first;
    return status;
}

XslWalletViewResult scruple_gui_wallet_open(const char *path, const char *password,
    XslWalletReceive *receive, int *encrypted)
{
    XslWalletDocument doc;
    XslWalletViewResult status = xsl_wallet_document_load(path, 1, passphrase, &password, &doc);
    if (status != XSL_WALLET_VIEW_OK) return status;
    static const char *const names[] = {"keys"};
    XslJsonView keys, row;
    XslJsonArray list;
    XslWalletReceive latest = {0};
    status = XSL_WALLET_VIEW_INVALID;
    if (xsl_json_fields(doc.payload, names, &keys, 1) && xsl_json_array(keys, &list)) {
        int next;
        uint32_t pos = 0;
        while ((next = xsl_json_next(&list, &row)) > 0) {
            XslWalletPublicKey key = {0};
            if (!xsl_wallet_read_key(row, &key, 1)) { next = -1; break; }
            if (!key.indexed || !(key.index % 2)) {
                uint32_t index = key.indexed ? key.index : pos;
                if (!latest.address[0] || index >= latest.index) {
                    latest.index = index;
                    strcpy(latest.address, key.address);
                }
            }
            ++pos;
        }
        if (!next) {
            *receive = latest;
            *encrypted = doc.encrypted;
            status = XSL_WALLET_VIEW_OK;
        }
    }
    xsl_wallet_document_wipe(&doc);
    return status;
}

XslWalletAppendResult scruple_gui_wallet_receive(const char *path, const char *password,
    XslWalletReceive *receive)
{
    return xsl_wallet_append_receive(path, passphrase, &password, receive);
}


XslWalletCreateResult scruple_gui_wallet_recover(const char *path, const char *mnemonic,
    const char *password)
{
    uint8_t entropy[32];
    size_t entropy_len;
    char canonical[XSL_BIP39_PHRASE_MAX], address[XSL_ADDRESS_TEXT_MAX];
    XslWalletCreateResult status = XSL_WALLET_CREATE_INPUT;
    if (xsl_bip39_mnemonic_to_entropy_n(mnemonic, entropy, &entropy_len))
        status = xsl_wallet_create(path, entropy, entropy_len, XSL_WALLET_DEFAULT_GAP,
                                   password, canonical, address);
    xsl_wallet_crypto_wipe(canonical, sizeof canonical);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    return status;
}

XslRescanResult scruple_gui_wallet_rescan(const char *path, const char *password,
    const XslRpcClient *rpc, XslRescanSummary *summary)
{
    return xsl_wallet_rescan(path, passphrase, &password, rpc, XSL_WALLET_DEFAULT_GAP, summary);
}

XslWalletBalanceResult scruple_gui_wallet_balance(const char *path, const char *password,
    const XslRpcClient *rpc, XslWalletBalance *balance)
{
    return xsl_wallet_balance_desktop(path, passphrase, &password, rpc, balance);
}
