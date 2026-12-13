#include "wallet.h"
#include "wallet_crypto.h"
#include "wallet_document.h"

#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

static const char *passphrase(void *ctx)
{
    return *(const char *const *)ctx;
}

static XslWalletCreateResult create_wallet(const char *path, const char *password,
    char phrase[static XSL_BIP39_PHRASE_MAX], XslWalletReceive *receive, const XslWalletLock *lease)
{
    uint8_t entropy[32];
    XslWalletReceive first = {0};
    XslWalletCreateResult status = XSL_WALLET_CREATE_CRYPTO;
    if (RAND_priv_bytes(entropy, sizeof entropy) == 1)
        status = lease ? xsl_wallet_create_leased(path, entropy, sizeof entropy, 1, password,
                                                  phrase, first.address, lease)
                       : xsl_wallet_create(path, entropy, sizeof entropy, 1, password,
                                           phrase, first.address);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    if (status == XSL_WALLET_CREATE_OK) *receive = first;
    return status;
}


XslWalletCreateResult scruple_gui_wallet_create(const char *path, const char *password,
    char phrase[static XSL_BIP39_PHRASE_MAX], XslWalletReceive *receive)
{
    return create_wallet(path, password, phrase, receive, NULL);
}

XslWalletCreateResult scruple_gui_wallet_create_leased(const char *path, const char *password,
    char phrase[static XSL_BIP39_PHRASE_MAX], XslWalletReceive *receive, const XslWalletLock *lease)
{
    return lease ? create_wallet(path, password, phrase, receive, lease) : XSL_WALLET_CREATE_INPUT;
}


XslWalletCreateResult scruple_gui_wallet_create_byoe_leased(const char *path, const char *password,
    const uint8_t entropy[static XSL_WALLET_ENTROPY_BYTES],
    char phrase[static XSL_BIP39_PHRASE_MAX], XslWalletReceive *receive, const XslWalletLock *lease)
{
    XslWalletReceive first = {0};
    XslWalletCreateResult status = xsl_wallet_create_leased(path, entropy,
        XSL_WALLET_ENTROPY_BYTES, 1, password, phrase, first.address, lease);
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

XslWalletViewResult scruple_gui_wallet_backup_read(const char *path, const char *password,
    ScrupleWalletBackup *out)
{
    if (!out) return XSL_WALLET_VIEW_INVALID;
    xsl_wallet_crypto_wipe(out, sizeof *out);
    if (!path || !*path) return XSL_WALLET_VIEW_INVALID;
    XslWalletDocument doc;
    XslWalletViewResult status = xsl_wallet_document_load(path, 1, passphrase, &password, &doc);
    if (status != XSL_WALLET_VIEW_OK) return status;
    static const char *const fields[] = {"master_seed_hex", "mnemonic_entropy_hex"};
    XslJsonView values[2];
    if (!xsl_json_fields(doc.payload, fields, values, 2) ||
        !xsl_wallet_read_recovery(values[0], values[1], out->mnemonic)) status = XSL_WALLET_VIEW_INVALID;
    else if (out->mnemonic[0]) out->kind = SCRUPLE_BACKUP_MNEMONIC;
    else if (xsl_json_null(values[0])) out->kind = SCRUPLE_BACKUP_LEGACY;
    else if (xsl_wallet_text(values[0], out->seed_hex, sizeof out->seed_hex) &&
             strlen(out->seed_hex) == sizeof out->seed_hex - 1)
        out->kind = SCRUPLE_BACKUP_LEGACY_HD;
    else status = XSL_WALLET_VIEW_INVALID;
    if (status != XSL_WALLET_VIEW_OK) xsl_wallet_crypto_wipe(out, sizeof *out);
    xsl_wallet_document_wipe(&doc);
    return status;
}

XslWalletViewResult scruple_gui_wallet_backup(const char *path, const char *password,
    char words[static XSL_BIP39_PHRASE_MAX])
{
    xsl_wallet_crypto_wipe(words, XSL_BIP39_PHRASE_MAX);
    ScrupleWalletBackup backup;
    XslWalletViewResult status = scruple_gui_wallet_backup_read(path, password, &backup);
    if (status == XSL_WALLET_VIEW_OK) {
        if (backup.kind == SCRUPLE_BACKUP_MNEMONIC) memcpy(words, backup.mnemonic, sizeof backup.mnemonic);
        else status = XSL_WALLET_VIEW_NO_KEY;
    }
    xsl_wallet_crypto_wipe(&backup, sizeof backup);
    return status;
}

XslWalletAppendResult scruple_gui_wallet_receive(const char *path, const char *password,
    XslWalletReceive *receive)
{
    return xsl_wallet_append_receive(path, passphrase, &password, receive);
}


static XslWalletCreateResult recover_wallet(const char *path, const char *mnemonic,
    const char *password, const XslWalletLock *lease)
{
    uint8_t entropy[32];
    size_t entropy_len;
    char canonical[XSL_BIP39_PHRASE_MAX], address[XSL_ADDRESS_TEXT_MAX];
    XslWalletCreateResult status = XSL_WALLET_CREATE_INPUT;
    if (xsl_bip39_mnemonic_to_entropy_n(mnemonic, entropy, &entropy_len))
        status = lease ? xsl_wallet_create_leased(path, entropy, entropy_len,
                         XSL_WALLET_DEFAULT_GAP, password, canonical, address, lease)
                       : xsl_wallet_create(path, entropy, entropy_len, XSL_WALLET_DEFAULT_GAP,
                                           password, canonical, address);
    xsl_wallet_crypto_wipe(canonical, sizeof canonical);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    return status;
}


XslWalletCreateResult scruple_gui_wallet_recover(const char *path, const char *mnemonic,
    const char *password)
{
    return recover_wallet(path, mnemonic, password, NULL);
}

XslWalletCreateResult scruple_gui_wallet_recover_leased(const char *path, const char *mnemonic,
    const char *password, const XslWalletLock *lease)
{
    return lease ? recover_wallet(path, mnemonic, password, lease) : XSL_WALLET_CREATE_INPUT;
}

XslRescanResult scruple_gui_wallet_rescan(const char *path, const char *password,
    const XslRpcClient *rpc, XslRescanSummary *summary)
{
    return xsl_wallet_rescan(path, passphrase, &password, rpc, XSL_WALLET_DEFAULT_GAP, summary);
}
XslRescanResult scruple_gui_wallet_rescan_leased(const char *path, const char *password,
    const XslRpcClient *rpc, XslRescanSummary *summary, const XslWalletLock *lease)
{
    return xsl_wallet_rescan_leased(path, passphrase, &password, rpc,
                                   XSL_WALLET_DEFAULT_GAP, summary, lease);
}


XslWalletBalanceResult scruple_gui_wallet_balance(const char *path, const char *password,
    const XslRpcClient *rpc, XslWalletBalance *balance)
{
    return xsl_wallet_balance_desktop(path, passphrase, &password, rpc, balance);
}


XslWalletBalanceResult scruple_gui_wallet_coins(const char *path, const char *password,
    const XslRpcClient *rpc, XslWalletCoinPage *out)
{
    return xsl_wallet_coins_desktop(path, passphrase, &password, rpc, out);
}

static int parse_xsl(const char *s, uint64_t *grains)
{
    const uint64_t unit = UINT64_C(100000000);
    uint64_t whole = 0, fraction = 0, place = unit;
    if (*s < '0' || *s > '9') return 0;
    do {
        unsigned digit = (unsigned)(*s++ - '0');
        if (whole > (UINT64_MAX - digit) / 10) return 0;
        whole = whole * 10 + digit;
    } while (*s >= '0' && *s <= '9');
    if (*s == '.') {
        ++s;
        if (*s < '0' || *s > '9') return 0;
        while (*s >= '0' && *s <= '9') {
            if (place == 1) return 0;
            fraction += (place /= 10) * (unsigned)(*s++ - '0');
        }
    }
    if (*s || whole > (UINT64_MAX - fraction) / unit) return 0;
    *grains = whole * unit + fraction;
    return *grains != 0;
}

static XslPreviewStatus payment_preview(const char *path, const char *password,
    const XslRpcClient *rpc, const char *recipient, const char *amount_xsl,
    uint64_t rate, const XslReviewedCoins *reviewed, ScruplePaymentPreview *out)
{
    int network;
    uint8_t version;
    uint64_t amount;
    XslHash address;
    *out = (ScruplePaymentPreview){0};
    if (!recipient || !xsl_address_parse(recipient, &network, &version, address) || network < 0 ||
        (amount_xsl && !parse_xsl(amount_xsl, &amount))) return XSL_PREVIEW_INVALID;
    XslWalletPreview *full = calloc(1, sizeof *full);
    if (!full) return XSL_PREVIEW_LIMIT;
    const uint64_t *value = amount_xsl ? &amount : NULL;
    XslPreviewStatus status = reviewed ? xsl_wallet_preview_selected_private(path, passphrase, &password, rpc,
        (XslNetwork)network, recipient, value, rate, 0, reviewed, full) :
        xsl_wallet_preview_private(path, passphrase, &password, rpc,
        (XslNetwork)network, recipient, value, rate, 0, full);
    out->selection = full->selection;
    if (status == XSL_PREVIEW_OK) {
        out->quote = full->quote;
        out->height = full->height;
        out->network = (XslNetwork)network;
    }
    free(full);
    return status;
}

XslPreviewStatus scruple_gui_wallet_payment_preview(const char *path, const char *password,
    const XslRpcClient *rpc, const char *recipient, const char *amount, uint64_t rate, ScruplePaymentPreview *out)
{
    return payment_preview(path, password, rpc, recipient, amount, rate, NULL, out);
}

XslPreviewStatus scruple_gui_wallet_selected_preview(const char *path, const char *password,
    const XslRpcClient *rpc, const char *recipient, const char *amount, uint64_t rate, const XslReviewedCoins *reviewed,
    ScruplePaymentPreview *out)
{
    if (!reviewed) return XSL_PREVIEW_INVALID;
    return payment_preview(path, password, rpc, recipient, amount, rate, reviewed, out);
}

XslDevnetSendStatus scruple_gui_wallet_review(const char *path, const char *password,
    const XslRpcClient *rpc, const char *recipient, const char *amount_xsl, uint64_t rate,
    XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    uint64_t amount;
    if (!amount_xsl || !parse_xsl(amount_xsl, &amount)) return XSL_DEVNET_SEND_INVALID;
    const XslDevnetPayment order = {recipient, amount, rate, UINT64_MAX};
    return xsl_wallet_review_devnet(path, passphrase, &password, rpc, &order, out, info);
}

XslDevnetSendStatus scruple_gui_wallet_confirm(XslDevnetReview *review, const char *password,
    XslDevnetSendReceipt *receipt)
{
    return xsl_wallet_confirm_devnet(review, passphrase, &password, receipt);
}

XslDevnetSendStatus scruple_gui_wallet_selected_review(const char *path, const char *password,
    const XslRpcClient *rpc, const char *recipient, const char *amount_xsl, uint64_t rate,
    const XslReviewedCoins *reviewed, XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    uint64_t amount;
    if (!reviewed || !amount_xsl || !parse_xsl(amount_xsl, &amount)) return XSL_DEVNET_SEND_INVALID;
    const XslDevnetPayment order = {recipient, amount, rate, UINT64_MAX};
    return xsl_wallet_review_selected_devnet(path, passphrase, &password, rpc, &order, reviewed, out, info);
}

XslDevnetSendStatus scruple_gui_wallet_sweep_review(const char *path, const char *password,
    const XslRpcClient *rpc, const char *recipient, uint64_t rate,
    const XslReviewedCoins *reviewed, XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    return xsl_wallet_review_sweep_devnet(path, passphrase, &password, rpc, recipient,
                                         rate, UINT64_MAX, reviewed, out, info);
}

XslDevnetSendStatus scruple_gui_wallet_confirm_leased(XslDevnetReview *review, const char *password,
    XslDevnetSendReceipt *receipt, const XslWalletLock *lease)
{
    return xsl_wallet_confirm_devnet_leased(review, passphrase, &password, receipt, lease);
}

XslWalletAppendResult scruple_gui_wallet_receive_leased(const char *path, const char *password,
    XslWalletReceive *receive, const XslWalletLock *lease)
{
    return xsl_wallet_append_receive_leased(path, passphrase, &password, receive, lease);
}

XslPendingStatus scruple_gui_wallet_observe(const char *path, const char *password,
    const XslRpcClient *rpc, const char *txid, XslPendingObservation *obs)
{
    return xsl_wallet_pending_status_private(path, txid, XSL_DEVNET, passphrase, &password, rpc, obs);
}

ScrupleReceiveStatus scruple_gui_wallet_next_receive(const char *path, const char *password,
    const XslRpcClient *rpc, XslNetwork network, ScrupleNextReceive *out)
{
    return scruple_wallet_next_receive(path, passphrase, &password, rpc, network, out);
}

ScrupleHistoryStatus scruple_gui_wallet_history(const char *path, const char *password,
    const XslRpcClient *rpc, XslNetwork network, ScrupleWalletHistory *out)
{
    return scruple_wallet_history(path, passphrase, &password, rpc, network, out);
}

ScrupleHistoryStatus scruple_gui_wallet_history_page(const char *path, const char *password,
    const XslRpcClient *rpc, XslNetwork network, ScrupleHistoryCursor cursor, ScrupleWalletHistory *out)
{
    return scruple_wallet_history_page(path, passphrase, &password, rpc, network, cursor, out);
}

ScrupleReservationStatus scruple_gui_wallet_reservations(const char *path, const char *password,
    ScrupleReservations *out)
{
    return scruple_wallet_reservations(path, passphrase, &password, out);
}
