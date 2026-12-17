#define _POSIX_C_SOURCE 200809L
#include "wallet_send_devnet.h"
#include "wallet_pending.h"
#include "wallet_rpc_coin.h"
#include "wallet_lock.h"
#include "wallet_crypto.h"
#include "wallet_payment_internal.h"
#include "wallet_write_internal.h"
#include "blake3.h"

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

static XslDevnetSendStatus send_status(XslPreviewStatus status)
{
    switch (status) {
    case XSL_PREVIEW_OK: return XSL_DEVNET_SEND_OK;
    case XSL_PREVIEW_RPC: return XSL_DEVNET_SEND_RPC;
    case XSL_PREVIEW_CHAIN:
    case XSL_PREVIEW_RESPONSE: return XSL_DEVNET_SEND_CHAIN;
    case XSL_PREVIEW_QUOTE: return XSL_DEVNET_SEND_COIN;
    default: return XSL_DEVNET_SEND_WALLET;
    }
}

static XslDevnetSendStatus finish(const char *path, const XslWalletDocument *doc,
                                  XslJsonView staged, const XslWalletSignedTx *tx,
                                  const XslOutput *output, uint64_t fee,
                                  const XslRpcPin *node, const XslWalletTip *before,
                                  XslDevnetSendReceipt *out, const XslWalletLock *lease)
{
    char *raw = malloc(2 * tx->size + 1);
    if (!raw) return XSL_DEVNET_SEND_WALLET;
    hex(tx->raw, tx->size, raw);
    XslWalletTip after;
    XslDevnetSendStatus result = send_status(xsl_wallet_read_tip(node, XSL_DEVNET, &after, &out->rpc));
    if (result != XSL_DEVNET_SEND_OK) goto done;
    if (before->height != after.height || memcmp(before->id, after.id, 32)) {
        result = XSL_DEVNET_SEND_CHAIN;
        goto done;
    }
    time_t now = time(NULL);
    XslWalletPendingPayment payment = {.version = output->version, .amount = output->amount,
        .fee = fee, .timestamp = now < 0 ? 0 : (uint64_t)now};
    memcpy(payment.hash, output->address, 32);
    if (!xsl_wallet_lock_matches(lease, path)) { result = XSL_DEVNET_SEND_WALLET; goto done; }
    XslWalletPendingResult reserved = xsl_wallet_reserve_staged_spend(path, doc, staged, tx, &payment);
    switch (reserved) {
    case XSL_WALLET_PENDING_FROZEN: result = XSL_DEVNET_SEND_FROZEN; goto done;
    case XSL_WALLET_PENDING_RESERVED: result = XSL_DEVNET_SEND_RESERVED; goto done;
    case XSL_WALLET_PENDING_UNCERTAIN:
        hex(tx->ids.txid, 32, out->txid);
        result = XSL_DEVNET_SEND_SYNC;
        goto done;
    case XSL_WALLET_PENDING_OK: break;
    default: result = XSL_DEVNET_SEND_WALLET; goto done;
    }
    hex(tx->ids.txid, 32, out->txid);
    out->rpc = xsl_rpc_pinned_submit(node, raw, out->txid, fee, 0);
    result = out->rpc == XSL_RPC_CALL_OK ? XSL_DEVNET_SEND_OK : XSL_DEVNET_SEND_RETAINED;
done:
    xsl_wallet_crypto_wipe(raw, 2 * tx->size + 1);
    free(raw);
    return result;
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
    XslDevnetSendStatus result = XSL_DEVNET_SEND_RPC;
    out->rpc = xsl_rpc_pin(client, &node);
    if (out->rpc != XSL_RPC_CALL_OK) goto done;
    XslWalletTip before;
    result = send_status(xsl_wallet_read_tip(node, XSL_DEVNET, &before, &out->rpc));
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

    result = finish(path, &doc, doc.payload, &tx, &pay, order->fee, node, &before, out, &lock);
done:
    xsl_sqi_secret_key_wipe(sec);
    xsl_rpc_unpin(node);
    xsl_wallet_signed_tx_free(&tx);
    xsl_wallet_document_wipe(&doc);
    xsl_wallet_lock_release(&lock);
    return result;
}

typedef struct {
    XslHash hash;
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES], secret_key[XSL_SQISIGN_SECRET_KEY_BYTES];
    int loaded;
} Signer;

static int signer_order(const void *a, const void *b)
{
    return memcmp(((const Signer *)a)->hash, ((const Signer *)b)->hash, 32);
}

static int load_signers(XslJsonView payload, const XslWalletPreview *plan,
                        Signer *owners, XslWalletTxKey *keys, size_t *count)
{
    for (size_t i = 0; i < plan->quote.inputs; ++i)
        memcpy(owners[i].hash, plan->selected[i].output.address_hash, 32);
    qsort(owners, plan->quote.inputs, sizeof *owners, signer_order);
    size_t n = 0;
    for (size_t i = 0; i < plan->quote.inputs; ++i)
        if (!n || signer_order(&owners[n-1], &owners[i])) {
            if (n != i) owners[n] = owners[i];
            ++n;
        }
    static const char *const keys_name[] = {"keys"}, *const secret_name[] = {"secret_key_hex"};
    XslJsonView f[1], row;
    XslJsonArray array;
    if (!xsl_json_fields(payload, keys_name, f, 1) || !xsl_json_array(f[0], &array)) return 0;
    size_t filled = 0;
    int next;
    while ((next = xsl_json_next(&array, &row)) > 0) {
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(row, &key, 0)) return 0;
        Signer probe;
        memcpy(probe.hash, key.hash, 32);
        Signer *found = bsearch(&probe, owners, n, sizeof *owners, signer_order);
        if (!found) continue;
        if (found->loaded || !xsl_wallet_unhex(key.pubkey, 2 * sizeof found->public_key, found->public_key) ||
            !xsl_json_fields(row, secret_name, f, 1)) return 0;
        char secret[2 * XSL_SQISIGN_SECRET_KEY_BYTES + 1];
        int valid = xsl_wallet_text(f[0], secret, sizeof secret) && strlen(secret) == sizeof secret - 1 &&
                    xsl_wallet_unhex(secret, sizeof secret - 1, found->secret_key);
        xsl_wallet_crypto_wipe(secret, sizeof secret);
        if (!valid) return 0;
        found->loaded = 1;
        ++filled;
    }
    if (next != 0 || filled != n) return 0;
    for (size_t i = 0; i < n; ++i)
        keys[i] = (XslWalletTxKey){owners[i].public_key, owners[i].secret_key};
    *count = n;
    return 1;
}

typedef struct {
    const XslRpcPin *node;
    XslRpcCallResult *error;
    const uint8_t *recipient; /* Keep recipient and change unambiguous. */
    struct timespec start;
} ChangeLookup;

static int used_change(void *ctx, const XslHash hash)
{
    ChangeLookup *lookup = ctx;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec - lookup->start.tv_sec >= 30) {
        *lookup->error = XSL_RPC_CALL_TIMEOUT;
        return -1;
    }
    if (lookup->recipient && !memcmp(lookup->recipient, hash, 32)) return 1;
    char candidate[65];
    hex(hash, 32, candidate);
    const char *const hashes[] = {candidate};
    XslRpcAnswer answer;
    *lookup->error = xsl_rpc_pinned_read(lookup->node, XSL_RPC_READ_SEEN, 0, hashes, 1, &answer);
    if (*lookup->error != XSL_RPC_CALL_OK) return -1;
    XslJsonArray list;
    XslJsonView row;
    int seen = -1;
    if (xsl_json_array(answer.result, &list)) {
        int n = xsl_json_next(&list, &row);
        if (!n) seen = 0;
        else if (n == 1) {
            char returned[65];
            if (xsl_wallet_text(row, returned, sizeof returned) && !strcmp(candidate, returned) &&
                xsl_json_next(&list, &row) == 0) seen = 1;
        }
    }
    xsl_rpc_answer_free(&answer);
    if (seen < 0) *lookup->error = XSL_RPC_CALL_RESPONSE;
    return seen;
}

struct XslDevnetReview {
    char *path, *endpoint, *cookie;
    char recipient[XSL_ADDRESS_TEXT_MAX];
    XslDevnetPayment order;
    XslRpcClient client;
    XslRpcPin *pin;
    XslWalletPreview plan;
    XslHash wallet;
    struct timespec deadline;
    int used, explicit_coins, sweep;
};

static void wallet_digest(const XslWalletDocument *doc, XslHash hash)
{
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, doc->file.data, doc->file.size);
    blake3_hasher_finalize(&h, hash, XSL_HASH_SIZE);
    xsl_wallet_crypto_wipe(&h, sizeof h);
}

static int plan_matches(const XslWalletPreview *a, const XslWalletPreview *b)
{
    const XslWalletQuote *x = &a->quote, *y = &b->quote;
    if (a->height != b->height || memcmp(a->tip, b->tip, XSL_HASH_SIZE) ||
        x->bytes != y->bytes || x->inputs != y->inputs || x->outputs != y->outputs ||
        x->fee != y->fee || x->send != y->send || x->change != y->change || x->absorbed != y->absorbed)
        return 0;
    for (size_t i = 0; i < x->inputs; ++i) {
        const XslUtxo *m = a->selected + i, *n = b->selected + i;
        if (xsl_wallet_rpc_point_order(&m->point, &n->point) || m->coinbase != n->coinbase ||
            m->output.amount != n->output.amount || m->output.address_version != n->output.address_version ||
            memcmp(m->output.address_hash, n->output.address_hash, XSL_HASH_SIZE) ||
            memcmp(m->output.creating_txid, n->output.creating_txid, XSL_HASH_SIZE)) return 0;
    }
    return 1;
}

void xsl_wallet_review_free(XslDevnetReview *r)
{
    if (!r) return;
    xsl_rpc_unpin(r->pin);
    free(r->path);
    free(r->endpoint);
    free(r->cookie);
    xsl_wallet_crypto_wipe(r, sizeof *r);
    free(r);
}

static XslDevnetSendStatus review_devnet(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *client, const XslDevnetPayment *order, int sweep, const XslReviewedCoins *reviewed,
    XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    if (!out || !info) return XSL_DEVNET_SEND_INVALID;
    *out = NULL;
    *info = (XslDevnetReviewInfo){0};
    uint8_t version;
    XslHash target;
    if (!path || !*path || !order || (sweep ? order->amount != 0 : order->amount < 5000) ||
        !order->rate || !order->fee_limit ||
        !client || !client->loopback || !client->cookie_path ||
        !address(order->to, &version, target)) return XSL_DEVNET_SEND_INVALID;
    XslDevnetReview *r = calloc(1, sizeof *r);
    if (!r) return XSL_DEVNET_SEND_WALLET;
    XslWalletDocument doc = {0};
    XslDevnetSendStatus status = XSL_DEVNET_SEND_WALLET;
    r->path = strdup(path);
    r->endpoint = strdup(client->loopback);
    r->cookie = strdup(client->cookie_path);
    if (!r->path || !r->endpoint || !r->cookie ||
        !xsl_address_format_bech32m(XSL_DEVNET, version, target, r->recipient, sizeof r->recipient))
        goto done;
    r->order = *order;
    r->order.to = r->recipient;
    r->client = (XslRpcClient){r->endpoint, r->cookie, client->timeout_ms};
    if (xsl_rpc_pin(&r->client, &r->pin) != XSL_RPC_CALL_OK) {
        status = XSL_DEVNET_SEND_RPC;
        goto done;
    }
    XslWalletViewResult load = xsl_wallet_document_load(path, 1, password, ctx, &doc);
    if (load != XSL_WALLET_VIEW_OK) {
        status = load == XSL_WALLET_VIEW_AUTH ? XSL_DEVNET_SEND_AUTH : XSL_DEVNET_SEND_WALLET;
        goto done;
    }
    r->explicit_coins = reviewed != NULL;
    r->sweep = sweep;
    const uint64_t *amount = sweep ? NULL : &r->order.amount;
    status = send_status(reviewed ? xsl_wallet_select_reviewed_live(doc.payload, r->pin, XSL_DEVNET,
                             version, amount, r->order.rate, 0, reviewed, &r->plan)
                         : xsl_wallet_select_live(doc.payload, r->pin, XSL_DEVNET, version,
                             amount, r->order.rate, 0, &r->plan));
    if (status != XSL_DEVNET_SEND_OK) goto done;
    if (r->plan.quote.fee > r->order.fee_limit) {
        status = XSL_DEVNET_SEND_FEE_LIMIT;
        goto done;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &r->deadline)) {
        status = XSL_DEVNET_SEND_REVIEW_CHANGED;
        goto done;
    }
    r->deadline.tv_sec += 120;
    wallet_digest(&doc, r->wallet);
    memcpy(info->recipient, r->recipient, sizeof info->recipient);
    info->quote = r->plan.quote;
    info->height = r->plan.height;
    *out = r;
    r = NULL;
done:
    xsl_wallet_document_wipe(&doc);
    xsl_wallet_review_free(r);
    return status;
}

XslDevnetSendStatus xsl_wallet_review_devnet(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *client, const XslDevnetPayment *order,
    XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    return review_devnet(path, password, ctx, client, order, 0, NULL, out, info);
}

XslDevnetSendStatus xsl_wallet_review_selected_devnet(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *client, const XslDevnetPayment *order,
    const XslReviewedCoins *coins, XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    if (!coins) {
        if (out) *out = NULL;
        if (info) *info = (XslDevnetReviewInfo){0};
        return XSL_DEVNET_SEND_INVALID;
    }
    return review_devnet(path, password, ctx, client, order, 0, coins, out, info);
}

XslDevnetSendStatus xsl_wallet_review_sweep_devnet(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *client, const char *recipient, uint64_t rate, uint64_t fee_limit,
    const XslReviewedCoins *coins, XslDevnetReview **out, XslDevnetReviewInfo *info)
{
    const XslDevnetPayment order = {recipient, 0, rate, fee_limit};
    return review_devnet(path, password, ctx, client, &order, 1, coins, out, info);
}

static XslDevnetSendStatus pay_devnet(const char *path, XslWalletPassphrase password,
                                     void *ctx, const XslRpcClient *client,
                                     const XslDevnetPayment *order,
                                     XslDevnetSendReceipt *out, XslWalletQuote *quote,
                                     const XslDevnetReview *review, const XslWalletLock *lease)
{
    if (!out || !quote) return XSL_DEVNET_SEND_INVALID;
    *out = (XslDevnetSendReceipt){0};
    *quote = (XslWalletQuote){0};
    XslOutput outputs[2] = {{0}, {0}};
    const int sweep = review && review->sweep;
    if (!path || !order || (sweep ? order->amount != 0 : order->amount < 5000) ||
        !order->rate || !order->fee_limit ||
        !address(order->to, &outputs[0].version, outputs[0].address)) return XSL_DEVNET_SEND_INVALID;
    XslWalletLock lock;
    int owns_lock = !lease;
    if (owns_lock) {
        XslWalletLockStatus locked = xsl_wallet_lock_acquire(path, &lock);
        if (locked != XSL_WALLET_LOCK_OK) return locked == XSL_WALLET_LOCK_BUSY
            ? XSL_DEVNET_SEND_BUSY : XSL_DEVNET_SEND_WALLET;
        lease = &lock;
    } else if (!xsl_wallet_lock_matches(lease, path)) {
        return XSL_DEVNET_SEND_WALLET;
    }
    XslRpcPin *owned_pin = NULL;
    const XslRpcPin *node = review ? review->pin : NULL;
    XslWalletDocument doc = {0};
    XslWalletBytes staged = {0};
    XslWalletSignedTx tx = {0};
    XslWalletPreview plan = {0};
    Signer *owners = NULL;
    XslWalletTxKey *keys = NULL;
    XslDevnetSendStatus result = XSL_DEVNET_SEND_RPC;
    if (!node) {
        out->rpc = xsl_rpc_pin(client, &owned_pin);
        if (out->rpc != XSL_RPC_CALL_OK) goto done;
        node = owned_pin;
    }
    XslWalletViewResult load = xsl_wallet_document_load(path, 1, password, ctx, &doc);
    if (load != XSL_WALLET_VIEW_OK) {
        result = load == XSL_WALLET_VIEW_AUTH ? XSL_DEVNET_SEND_AUTH : XSL_DEVNET_SEND_WALLET;
        goto done;
    }
    if (review) {
        XslHash current_wallet;
        wallet_digest(&doc, current_wallet);
        int same = !memcmp(current_wallet, review->wallet, sizeof current_wallet);
        xsl_wallet_crypto_wipe(current_wallet, sizeof current_wallet);
        if (!same) { result = XSL_DEVNET_SEND_REVIEW_CHANGED; goto done; }
    }
    const uint64_t *amount = sweep ? NULL : &order->amount;
    if (review && review->explicit_coins) {
        char tip[65];
        hex(review->plan.tip, XSL_HASH_SIZE, tip);
        const XslReviewedCoins reviewed = {review->plan.selected, review->plan.quote.inputs,
                                           review->plan.height, tip};
        result = send_status(xsl_wallet_select_reviewed_live(doc.payload, node, XSL_DEVNET,
            outputs[0].version, amount, order->rate, 0, &reviewed, &plan));
    } else {
        result = send_status(xsl_wallet_select_live(doc.payload, node, XSL_DEVNET, outputs[0].version,
            amount, order->rate, 0, &plan));
    }
    out->rpc = plan.rpc;
    if (result != XSL_DEVNET_SEND_OK) {
        if (review && (result == XSL_DEVNET_SEND_COIN || result == XSL_DEVNET_SEND_CHAIN))
            result = XSL_DEVNET_SEND_REVIEW_CHANGED;
        goto done;
    }
    if (review && !plan_matches(&review->plan, &plan)) {
        result = XSL_DEVNET_SEND_REVIEW_CHANGED;
        goto done;
    }
    *quote = plan.quote;
    if (quote->fee > order->fee_limit) { result = XSL_DEVNET_SEND_FEE_LIMIT; goto done; }

    XslJsonView payment_payload = doc.payload;
    outputs[0].amount = quote->send;
    if (quote->change) {
        outputs[1].version = 1;
        outputs[1].amount = quote->change;
        ChangeLookup lookup = {.node = node, .error = &out->rpc,
                               .recipient = outputs[0].version == 1 ? outputs[0].address : NULL};
        if (clock_gettime(CLOCK_MONOTONIC, &lookup.start) ||
            !xsl_wallet_stage_change(doc.payload, used_change, &lookup, &staged, outputs[1].address)) {
            result = out->rpc == XSL_RPC_CALL_OK ? XSL_DEVNET_SEND_CHANGE : XSL_DEVNET_SEND_RPC;
            goto done;
        }
        payment_payload = xsl_wallet_span(staged.data, staged.size);
    }
    owners = calloc(quote->inputs, sizeof *owners);
    keys = calloc(quote->inputs, sizeof *keys);
    size_t n;
    if (!owners || !keys) { result = XSL_DEVNET_SEND_WALLET; goto done; }
    if (!load_signers(doc.payload, &plan, owners, keys, &n)) { result = XSL_DEVNET_SEND_OWNER; goto done; }
    XslWalletTxPlan inputs = {XSL_DEVNET, plan.height + 1, plan.selected, quote->inputs,
                               outputs, quote->change ? 2u : 1u, keys, n, quote->fee};
    if (xsl_wallet_sign_tx(&inputs, &tx) != XSL_WALLET_TX_OK || tx.size != quote->bytes) {
        result = XSL_DEVNET_SEND_SIGN;
        goto done;
    }
    xsl_wallet_crypto_wipe(owners, quote->inputs * sizeof *owners);
    XslWalletTip before = {.height = plan.height};
    memcpy(before.id, plan.tip, 32);
    result = finish(path, &doc, payment_payload, &tx, outputs, quote->fee, node, &before, out, lease);
done:
    if (owners) xsl_wallet_crypto_wipe(owners, quote->inputs * sizeof *owners);
    free(owners);
    free(keys);
    xsl_wallet_signed_tx_free(&tx);
    xsl_wallet_bytes_wipe(staged);
    xsl_wallet_document_wipe(&doc);
    xsl_rpc_unpin(owned_pin);
    if (owns_lock) xsl_wallet_lock_release(&lock);
    return result;
}


XslDevnetSendStatus xsl_wallet_pay_devnet(const char *path, XslWalletPassphrase password,
                                         void *ctx, const XslRpcClient *client,
                                         const XslDevnetPayment *order,
                                         XslDevnetSendReceipt *out, XslWalletQuote *quote)
{
    return pay_devnet(path, password, ctx, client, order, out, quote, NULL, NULL);
}

static XslDevnetSendStatus confirm_devnet(XslDevnetReview *review, XslWalletPassphrase password,
    void *ctx, XslDevnetSendReceipt *out, const XslWalletLock *lease)
{
    if (!out) return XSL_DEVNET_SEND_INVALID;
    *out = (XslDevnetSendReceipt){0};
    if (!review || review->used) return XSL_DEVNET_SEND_REVIEW_CHANGED;
    review->used = 1;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec > review->deadline.tv_sec ||
        (now.tv_sec == review->deadline.tv_sec && now.tv_nsec >= review->deadline.tv_nsec))
        return XSL_DEVNET_SEND_REVIEW_CHANGED;
    XslWalletQuote quote;
    return pay_devnet(review->path, password, ctx, NULL, &review->order, out, &quote, review, lease);
}

XslDevnetSendStatus xsl_wallet_confirm_devnet(XslDevnetReview *review,
    XslWalletPassphrase password, void *ctx, XslDevnetSendReceipt *out)
{
    return confirm_devnet(review, password, ctx, out, NULL);
}

XslDevnetSendStatus xsl_wallet_confirm_devnet_leased(XslDevnetReview *review,
    XslWalletPassphrase password, void *ctx, XslDevnetSendReceipt *out,
    const XslWalletLock *lease)
{
    if (!lease) {
        if (out) *out = (XslDevnetSendReceipt){0};
        return XSL_DEVNET_SEND_INVALID;
    }
    return confirm_devnet(review, password, ctx, out, lease);
}
