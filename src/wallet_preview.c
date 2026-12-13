#include "wallet_payment_internal.h"
#include "wallet_document.h"
#include "wallet_rpc_coin.h"
#include "network_internal.h"

#include <stdlib.h>
#include <string.h>

enum { MAX_KEYS = 8192, HASH_BATCH = 1000, MAX_ROWS = 250000 };
typedef struct { XslOutPoint *points; size_t count, cap; } Locks;
typedef struct { XslUtxo *coins; size_t count, cap, received; } Coins;

static int hash_order(const void *a, const void *b) { return memcmp(a, b, XSL_HASH_SIZE); }
static int point_order(const void *a, const void *b) { return xsl_wallet_rpc_point_order(a, b); }
static int coin_order(const void *a, const void *b)
{
    const XslUtxo *x = a, *y = b;
    return point_order(&x->point, &y->point);
}

static void *grow(void *old, size_t *capacity, size_t element)
{
    size_t n = *capacity ? 2 * *capacity : 32;
    if (n > MAX_ROWS) n = MAX_ROWS;
    if (n <= *capacity) return NULL;
    void *p = realloc(old, n * element);
    if (p) *capacity = n;
    return p;
}

static XslPreviewStatus load_public(XslJsonView payload, XslHash *keys, size_t *count, Locks *locks)
{
    static const char *const names[] = {"keys", "frozen_outpoints", "pending_spent"};
    XslJsonView fields[3], entry;
    XslJsonArray list;
    if (!xsl_json_fields(payload, names, fields, 3) || !xsl_json_array(fields[0], &list))
        return XSL_PREVIEW_WALLET;
    int next;
    while ((next = xsl_json_next(&list, &entry)) > 0) {
        if (*count == MAX_KEYS) return XSL_PREVIEW_LIMIT;
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(entry, &key, 1)) return XSL_PREVIEW_WALLET;
        memcpy(keys[(*count)++], key.hash, XSL_HASH_SIZE);
    }
    if (next < 0) return XSL_PREVIEW_WALLET;
    qsort(keys, *count, sizeof *keys, hash_order);
    size_t unique = 0;
    for (size_t i = 0; i < *count; ++i)
        if (!unique || hash_order(keys[i], keys[unique - 1])) {
            if (unique != i) memcpy(keys[unique], keys[i], XSL_HASH_SIZE);
            ++unique;
        }
    *count = unique;
    for (size_t i = 1; i < 3; ++i) {
        if (!fields[i].start) continue;
        if (!xsl_json_array(fields[i], &list)) return XSL_PREVIEW_WALLET;
        while ((next = xsl_json_next(&list, &entry)) > 0) {
            if (locks->count == locks->cap) {
                XslOutPoint *p = grow(locks->points, &locks->cap, sizeof *locks->points);
                if (!p) return XSL_PREVIEW_LIMIT;
                locks->points = p;
            }
            if (!xsl_wallet_rpc_point(entry, &locks->points[locks->count++]))
                return XSL_PREVIEW_WALLET;
        }
        if (next < 0) return XSL_PREVIEW_WALLET;
    }
    if (locks->count) qsort(locks->points, locks->count, sizeof *locks->points, point_order);
    return XSL_PREVIEW_OK;
}

XslPreviewStatus xsl_wallet_read_tip(const XslRpcPin *pin, XslNetwork network, XslWalletTip *tip,
                                  XslRpcCallResult *error)
{
    static const char *const names[] = {"height", "tip_hash", "network"};
    static const char *const network_names[] = {"mainnet", "testnet", "devnet"};
    if ((unsigned)network > XSL_DEVNET) return XSL_PREVIEW_INVALID;
    XslRpcAnswer answer;
    *error = xsl_rpc_pinned_read(pin, XSL_RPC_READ_INFO, 0, NULL, 0, &answer);
    if (*error != XSL_RPC_CALL_OK) return XSL_PREVIEW_RPC;
    XslJsonView f[3];
    char hash[65], name[16];
    int ok = xsl_json_fields(answer.result, names, f, 3) &&
             xsl_json_uint(f[0], &tip->height) && tip->height < UINT64_MAX &&
             xsl_wallet_text(f[1], hash, sizeof hash) && strlen(hash) == 64 &&
             xsl_wallet_unhex(hash, 64, tip->id) && xsl_wallet_text(f[2], name, sizeof name);
    xsl_rpc_answer_free(&answer);
    return !ok ? XSL_PREVIEW_RESPONSE : strcmp(name, network_names[network]) ? XSL_PREVIEW_CHAIN
                                                                            : XSL_PREVIEW_OK;
}

static XslPreviewStatus append_coins(XslJsonView result, Coins *set, const Locks *locks,
                                     const void *keys, size_t count, uint64_t height, unsigned maturity)
{
    XslJsonArray array;
    XslJsonView row;
    if (!xsl_json_array(result, &array)) return XSL_PREVIEW_RESPONSE;
    int next;
    while ((next = xsl_json_next(&array, &row)) > 0) {
        XslWalletRpcCoin coin;
        if (set->received++ == MAX_ROWS) return XSL_PREVIEW_LIMIT;
        if (!xsl_wallet_rpc_coin(row, &coin) || !coin.point.height || coin.point.height > height ||
            !bsearch(coin.hash, keys, count, sizeof(XslHash), hash_order) ||
            !coin.amount) return XSL_PREVIEW_RESPONSE;
        int mature = !coin.coinbase || height + 1 - coin.point.height >= maturity;
        if (coin.mature != mature) return XSL_PREVIEW_RESPONSE;
        if (!mature || coin.version != 1 || (locks->count && bsearch(&coin.point, locks->points, locks->count,
                                               sizeof *locks->points, point_order))) continue;
        if (set->count == set->cap) {
            XslUtxo *p = grow(set->coins, &set->cap, sizeof *set->coins);
            if (!p) return XSL_PREVIEW_LIMIT;
            set->coins = p;
        }
        XslUtxo *u = &set->coins[set->count++];
        *u = (XslUtxo){.point = coin.point, .coinbase = coin.coinbase};
        u->output.amount = coin.amount;
        u->output.address_version = coin.version;
        memcpy(u->output.address_hash, coin.hash, XSL_HASH_SIZE);
        memcpy(u->output.creating_txid, coin.txid, XSL_HASH_SIZE);
    }
    return next == 0 ? XSL_PREVIEW_OK : XSL_PREVIEW_RESPONSE;
}

static XslPreviewStatus fetch(const XslRpcPin *pin, XslHash *keys, size_t count, const XslWalletTip *tip,
                              unsigned maturity, const Locks *locks, Coins *coins,
                              XslRpcCallResult *error)
{
    static const char digits[] = "0123456789abcdef";
    char hex[HASH_BATCH][65];
    const char *refs[HASH_BATCH];
    for (size_t at = 0; at < count;) {
        size_t n = count - at < HASH_BATCH ? count - at : HASH_BATCH;
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = 0; j < XSL_HASH_SIZE; ++j) {
                uint8_t b = keys[at + i][j];
                hex[i][2*j] = digits[b >> 4];
                hex[i][2*j + 1] = digits[b & 15];
            }
            hex[i][64] = 0;
            refs[i] = hex[i];
        }
        XslRpcAnswer answer;
        *error = xsl_rpc_pinned_read(pin, XSL_RPC_READ_UTXOS, 0, refs, n, &answer);
        if (*error != XSL_RPC_CALL_OK) return XSL_PREVIEW_RPC;
        XslPreviewStatus r = append_coins(answer.result, coins, locks, keys + at, n,
                                          tip->height, maturity);
        xsl_rpc_answer_free(&answer);
        if (r != XSL_PREVIEW_OK) return r;
        at += n;
    }
    if (!coins->count) return XSL_PREVIEW_OK;
    qsort(coins->coins, coins->count, sizeof *coins->coins, coin_order);
    for (size_t i = 1; i < coins->count; ++i)
        if (!coin_order(coins->coins + i - 1, coins->coins + i)) return XSL_PREVIEW_RESPONSE;
    return XSL_PREVIEW_OK;
}

static int same_coin(const XslUtxo *a, const XslUtxo *b)
{
    return !coin_order(a, b) && a->coinbase == b->coinbase &&
        a->output.address_version == b->output.address_version &&
        a->output.amount == b->output.amount &&
        !hash_order(a->output.address_hash, b->output.address_hash) &&
        !hash_order(a->output.creating_txid, b->output.creating_txid);
}

static XslPreviewStatus quote_reviewed(const Coins *coins, const XslReviewedCoins *selection,
    uint8_t version, const uint64_t *amount, uint64_t rate, uint64_t floor, XslWalletPreview *out)
{
    XslUtxo chosen[XSL_REVIEWED_COIN_MAX];
    size_t count = 0;
    for (size_t i = 0; i < selection->count; ++i) {
        const XslUtxo *requested = &selection->coins[i];
        const XslUtxo *live = coins->count ?
            bsearch(requested, coins->coins, coins->count, sizeof *live, coin_order) : NULL;
        if (!live || !same_coin(requested, live)) {
            out->selection = XSL_WALLET_QUOTE_INSUFFICIENT;
            return XSL_PREVIEW_QUOTE;
        }
        int duplicate = 0;
        for (size_t j = 0; j < count; ++j)
            if (!coin_order(&chosen[j], live)) { duplicate = 1; break; }
        if (!duplicate) chosen[count++] = *live;
    }
    qsort(chosen, count, sizeof *chosen, coin_order);
    out->selection = xsl_wallet_quote(chosen, count, version, amount, rate, floor, &out->quote);
    if (out->selection != XSL_WALLET_QUOTE_OK) return XSL_PREVIEW_QUOTE;
    memcpy(out->selected, chosen, count * sizeof *chosen);
    return XSL_PREVIEW_OK;
}

static XslPreviewStatus select_live(XslJsonView payload, const XslRpcPin *pin,
                                        XslNetwork network, uint8_t version, const uint64_t *amount,
                                        uint64_t rate, uint64_t floor, const XslReviewedCoins *reviewed,
                                        XslWalletPreview *out)
{
    const XslNetworkParams *params = xsl_network_params(network);
    if (!params) return XSL_PREVIEW_INVALID;
    XslHash *keys = malloc(MAX_KEYS * sizeof *keys);
    size_t count = 0;
    Locks locks = {0};
    Coins coins = {0};
    XslPreviewStatus r = keys ? load_public(payload, keys, &count, &locks) : XSL_PREVIEW_LIMIT;
    if (r != XSL_PREVIEW_OK) goto done;
    if (!count) {
        out->selection = XSL_WALLET_QUOTE_INSUFFICIENT;
        r = XSL_PREVIEW_QUOTE;
        goto done;
    }
    XslWalletTip first, last;
    r = xsl_wallet_read_tip(pin, network, &first, &out->rpc);
    if (r != XSL_PREVIEW_OK) goto done;
    if (reviewed) {
        XslHash hash;
        if (!xsl_wallet_unhex(reviewed->tip_hash, 64, hash) ||
            first.height != reviewed->height || hash_order(first.id, hash)) {
            r = XSL_PREVIEW_CHAIN;
            goto done;
        }
    }
    r = fetch(pin, keys, count, &first, params->coinbase_maturity, &locks, &coins, &out->rpc);
    if (r != XSL_PREVIEW_OK) goto done;
    r = xsl_wallet_read_tip(pin, network, &last, &out->rpc);
    if (r != XSL_PREVIEW_OK) goto done;
    if (first.height != last.height || hash_order(first.id, last.id)) { r = XSL_PREVIEW_CHAIN; goto done; }
    if (reviewed) {
        r = quote_reviewed(&coins, reviewed, version, amount, rate, floor, out);
        if (r != XSL_PREVIEW_OK) goto done;
    } else {
        size_t picked[XSL_MAX_TX_IO];
        out->selection = coins.count ? xsl_wallet_select(coins.coins, coins.count, version, amount, rate,
                                                    floor, picked, &out->quote)
                                 : XSL_WALLET_QUOTE_INSUFFICIENT;
        if (out->selection != XSL_WALLET_QUOTE_OK) { r = XSL_PREVIEW_QUOTE; goto done; }
        for (size_t i = 0; i < out->quote.inputs; ++i) out->selected[i] = coins.coins[picked[i]];
    }
    out->height = first.height;
    memcpy(out->tip, first.id, XSL_HASH_SIZE);
done:
    free(coins.coins);
    free(locks.points);
    free(keys);
    return r;
}

XslPreviewStatus xsl_wallet_select_live(XslJsonView payload, const XslRpcPin *pin,
    XslNetwork network, uint8_t version, const uint64_t *amount, uint64_t rate, uint64_t floor,
    XslWalletPreview *out)
{
    return select_live(payload, pin, network, version, amount, rate, floor, NULL, out);
}

XslPreviewStatus xsl_wallet_select_reviewed_live(XslJsonView payload, const XslRpcPin *pin,
    XslNetwork network, uint8_t version, const uint64_t *amount, uint64_t rate, uint64_t floor,
    const XslReviewedCoins *reviewed, XslWalletPreview *out)
{
    if (!out || !reviewed || !reviewed->coins || !reviewed->count ||
        reviewed->count > XSL_REVIEWED_COIN_MAX || !xsl_rpc_client_hash(reviewed->tip_hash))
        return XSL_PREVIEW_INVALID;
    return select_live(payload, pin, network, version, amount, rate, floor, reviewed, out);
}

static XslPreviewStatus preview(const char *path, XslWalletPassphrase password, void *ctx,
                                   const XslRpcClient *rpc, XslNetwork network, const char *recipient,
                                   const uint64_t *amount, uint64_t rate, uint64_t floor,
                                   XslWalletPreview *out, int private_only, const XslReviewedCoins *reviewed)
{
    XslHash recipient_hash;
    uint8_t version;
    int recipient_network;
    if (!out || !path || !xsl_network_params(network) || !recipient ||
        !xsl_address_parse(recipient, &recipient_network, &version, recipient_hash) ||
        recipient_network != (int)network) return XSL_PREVIEW_INVALID;
    *out = (XslWalletPreview){0};
    XslWalletDocument doc;
    out->wallet = xsl_wallet_document_load(path, private_only, password, ctx, &doc);
    if (out->wallet != XSL_WALLET_VIEW_OK) return XSL_PREVIEW_WALLET;
    XslRpcPin *pin = NULL;
    out->rpc = xsl_rpc_pin(rpc, &pin);
    XslPreviewStatus r = XSL_PREVIEW_RPC;
    if (out->rpc == XSL_RPC_CALL_OK) {
        r = reviewed ? xsl_wallet_select_reviewed_live(doc.payload, pin, network, version, amount,
                                       rate, floor, reviewed, out)
                     : xsl_wallet_select_live(doc.payload, pin, network, version, amount, rate, floor, out);
    }
    xsl_rpc_unpin(pin);
    xsl_wallet_document_wipe(&doc);
    return r;
}


XslPreviewStatus xsl_wallet_preview(const char *path, XslWalletPassphrase password, void *ctx,
                                   const XslRpcClient *rpc, XslNetwork network, const char *recipient,
                                   const uint64_t *amount, uint64_t rate, uint64_t floor,
                                   XslWalletPreview *out)
{
    return preview(path, password, ctx, rpc, network, recipient, amount, rate, floor, out, 0, NULL);
}

XslPreviewStatus xsl_wallet_preview_private(const char *path, XslWalletPassphrase password, void *ctx,
                                           const XslRpcClient *rpc, XslNetwork network, const char *recipient,
                                           const uint64_t *amount, uint64_t rate, uint64_t floor,
                                           XslWalletPreview *out)
{
    return preview(path, password, ctx, rpc, network, recipient, amount, rate, floor, out, 1, NULL);
}


XslPreviewStatus xsl_wallet_preview_selected_private(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *rpc, XslNetwork network, const char *recipient, const uint64_t *amount,
    uint64_t rate, uint64_t floor, const XslReviewedCoins *reviewed, XslWalletPreview *out)
{
    if (!reviewed || !reviewed->coins || !reviewed->count ||
        reviewed->count > XSL_REVIEWED_COIN_MAX || !xsl_rpc_client_hash(reviewed->tip_hash))
        return XSL_PREVIEW_INVALID;
    return preview(path, password, ctx, rpc, network, recipient, amount, rate, floor, out, 1, reviewed);
}
