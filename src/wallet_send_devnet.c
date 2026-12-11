#include "wallet_send_devnet.h"
#include "wallet_pending.h"
#include "wallet_rpc_coin.h"
#include "wallet_lock.h"
#include "wallet_crypto.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static void hex(const uint8_t *bytes, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2*i] = digits[bytes[i] >> 4];
        out[2*i+1] = digits[bytes[i] & 15];
    }
    out[2*n] = 0;
}

static int address(const char *text, uint8_t *version, XslHash hash)
{
    int network;
    return text && xsl_address_parse(text, &network, version, hash) && network == XSL_DEVNET;
}

typedef struct { uint64_t height; XslHash hash; } Tip;

static XslDevnetSendStatus tip(const XslRpcPin *node, Tip *out, XslRpcCallResult *error)
{
    static const char *const names[] = {"height", "tip_hash", "network"};
    XslRpcAnswer answer;
    *error = xsl_rpc_pinned_read(node, XSL_RPC_READ_INFO, 0, NULL, 0, &answer);
    if (*error != XSL_RPC_CALL_OK) return XSL_DEVNET_SEND_RPC;
    XslJsonView fields[3];
    char hash[65], network[16];
    int ok = xsl_json_fields(answer.result, names, fields, 3) &&
             xsl_wallet_text(fields[2], network, sizeof network) && !strcmp(network, "devnet") &&
             xsl_wallet_text(fields[1], hash, sizeof hash) && strlen(hash) == 64 &&
             xsl_wallet_unhex(hash, 64, out->hash) &&
             xsl_json_uint(fields[0], &out->height) && out->height != UINT64_MAX;
    xsl_rpc_answer_free(&answer);
    return ok ? XSL_DEVNET_SEND_OK : XSL_DEVNET_SEND_CHAIN;
}

static int signer(XslJsonView payload, const XslHash owner, uint8_t *pub, uint8_t *sec)
{
    static const char *const keys_name[] = {"keys"};
    static const char *const secret_name[] = {"secret_key_hex"};
    XslJsonView f[1], row;
    XslJsonArray keys;
    if (!xsl_json_fields(payload, keys_name, f, 1) || !xsl_json_array(f[0], &keys)) return 0;
    int next, found = 0;
    while ((next = xsl_json_next(&keys, &row)) > 0) {
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(row, &key, 0)) return 0;
        if (memcmp(key.hash, owner, sizeof key.hash)) continue;
        if (found || !xsl_wallet_read_key(row, &key, 1) ||
            !xsl_wallet_unhex(key.pubkey, 2 * XSL_SQISIGN_KEY_BYTES, pub) ||
            !xsl_json_fields(row, secret_name, f, 1)) return 0;
        char raw[2 * XSL_SQISIGN_SECRET_KEY_BYTES + 1] = {0};
        found = xsl_wallet_text(f[0], raw, sizeof raw) && strlen(raw) == sizeof raw - 1 &&
                xsl_wallet_unhex(raw, sizeof raw - 1, sec);
        xsl_wallet_crypto_wipe(raw, sizeof raw);
        if (!found) return 0;
    }
    return found && next == 0;
}

static XslDevnetSendStatus find_coin(const XslRpcPin *node, const XslDevnetSpend *order,
                                    const XslHash owner, XslUtxo *coin, XslRpcCallResult *error)
{
    char hash[65];
    hex(owner, 32, hash);
    const char *const keys[] = {hash};
    XslRpcAnswer answer;
    *error = xsl_rpc_pinned_read(node, XSL_RPC_READ_UTXOS, 0, keys, 1, &answer);
    if (*error != XSL_RPC_CALL_OK) return XSL_DEVNET_SEND_RPC;
    XslJsonArray array;
    XslJsonView row;
    int found = 0, next = -1;
    if (xsl_json_array(answer.result, &array)) {
        while ((next = xsl_json_next(&array, &row)) > 0) {
            XslWalletRpcCoin item;
            if (!xsl_wallet_rpc_coin(row, &item)) break;
            if (xsl_wallet_rpc_point_order(&item.point, &order->point)) continue;
            if (found || !item.mature || item.version != 1 ||
                memcmp(item.hash, owner, 32) || memcmp(item.txid, order->creating_txid, 32) ||
                item.amount != order->amount + order->fee) break;
            coin->point = item.point;
            coin->coinbase = item.coinbase;
            coin->output.amount = item.amount;
            coin->output.address_version = 1;
            memcpy(coin->output.address_hash, item.hash, 32);
            memcpy(coin->output.creating_txid, item.txid, 32);
            found = 1;
        }
    }
    xsl_rpc_answer_free(&answer);
    return found && next == 0 ? XSL_DEVNET_SEND_OK : XSL_DEVNET_SEND_COIN;
}

XslDevnetSendStatus xsl_wallet_send_devnet(const char *path, XslWalletPassphrase password,
                                          void *ctx, const XslRpcClient *client,
                                          const XslDevnetSpend *order, XslDevnetSendReceipt *out)
{
    if (!out) return XSL_DEVNET_SEND_INVALID;
    *out = (XslDevnetSendReceipt){0};
    XslHash owner;
    uint8_t version;
    XslOutput pay = {0};
    if (!path || !order || !order->point.height || order->amount < 5000 || !order->fee ||
        UINT64_MAX - order->amount < order->fee ||
        !address(order->from, &version, owner) || version != 1 ||
        !address(order->to, &pay.version, pay.address)) return XSL_DEVNET_SEND_INVALID;
    pay.amount = order->amount;

    XslWalletLock lock;
    XslWalletLockStatus locked = xsl_wallet_lock_acquire(path, &lock);
    if (locked != XSL_WALLET_LOCK_OK) return locked == XSL_WALLET_LOCK_BUSY
        ? XSL_DEVNET_SEND_BUSY : XSL_DEVNET_SEND_WALLET;
    XslWalletDocument doc = {0};
    XslWalletSignedTx tx = {0};
    uint8_t pub[XSL_SQISIGN_KEY_BYTES];
    uint8_t sec[XSL_SQISIGN_SECRET_KEY_BYTES] = {0};
    XslRpcPin *node = NULL;
    char *raw = NULL;
    XslDevnetSendStatus result = XSL_DEVNET_SEND_RPC;
    out->rpc = xsl_rpc_pin(client, &node);
    if (out->rpc != XSL_RPC_CALL_OK) goto done;
    Tip before, after;
    result = tip(node, &before, &out->rpc);
    if (result != XSL_DEVNET_SEND_OK) goto done;
    XslWalletViewResult load = xsl_wallet_document_load(path, 1, password, ctx, &doc);
    if (load != XSL_WALLET_VIEW_OK) {
        result = load == XSL_WALLET_VIEW_AUTH ? XSL_DEVNET_SEND_AUTH : XSL_DEVNET_SEND_WALLET;
        goto done;
    }
    if (!signer(doc.payload, owner, pub, sec)) { result = XSL_DEVNET_SEND_OWNER; goto done; }

    XslUtxo coin;
    result = find_coin(node, order, owner, &coin, &out->rpc);
    if (result != XSL_DEVNET_SEND_OK) goto done;
    XslWalletTxKey key = {pub, sec};
    XslWalletTxPlan plan = {XSL_DEVNET, before.height + 1, &coin, 1, &pay, 1, &key, 1, order->fee};
    XslWalletTxStatus signed_status = xsl_wallet_sign_tx(&plan, &tx);
    xsl_sqi_secret_key_wipe(sec);
    if (signed_status != XSL_WALLET_TX_OK) { result = XSL_DEVNET_SEND_SIGN; goto done; }

    raw = malloc(2 * tx.size + 1);
    if (!raw) { result = XSL_DEVNET_SEND_WALLET; goto done; }
    hex(tx.raw, tx.size, raw);
    result = tip(node, &after, &out->rpc);
    if (result != XSL_DEVNET_SEND_OK) goto done;
    if (before.height != after.height || memcmp(before.hash, after.hash, 32)) {
        result = XSL_DEVNET_SEND_CHAIN;
        goto done;
    }

    time_t now = time(NULL);
    XslWalletPendingPayment payment = {.version = pay.version, .amount = pay.amount,
        .fee = order->fee, .timestamp = now < 0 ? 0 : (uint64_t)now};
    memcpy(payment.hash, pay.address, 32);
    XslWalletPendingResult reserved = xsl_wallet_reserve_spend(path, &doc, &tx, &payment);
    if (reserved == XSL_WALLET_PENDING_FROZEN) { result = XSL_DEVNET_SEND_FROZEN; goto done; }
    if (reserved == XSL_WALLET_PENDING_RESERVED) { result = XSL_DEVNET_SEND_RESERVED; goto done; }
    if (reserved == XSL_WALLET_PENDING_UNCERTAIN) {
        hex(tx.ids.txid, 32, out->txid);
        result = XSL_DEVNET_SEND_SYNC;
        goto done;
    }
    if (reserved != XSL_WALLET_PENDING_OK) { result = XSL_DEVNET_SEND_WALLET; goto done; }

    hex(tx.ids.txid, 32, out->txid);
    out->rpc = xsl_rpc_pinned_submit(node, raw, out->txid, order->fee, 0);
    result = out->rpc == XSL_RPC_CALL_OK ? XSL_DEVNET_SEND_OK : XSL_DEVNET_SEND_RETAINED;
done:
    if (raw) xsl_wallet_crypto_wipe(raw, 2 * tx.size + 1);
    free(raw);
    xsl_sqi_secret_key_wipe(sec);
    xsl_rpc_unpin(node);
    xsl_wallet_signed_tx_free(&tx);
    xsl_wallet_document_wipe(&doc);
    xsl_wallet_lock_release(&lock);
    return result;
}
