#include "wallet_balance.h"
#include "wallet_document.h"
#include "wallet_rpc_coin.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { HASH_BATCH = 1000, MAX_COINS = 250000, MAX_STATUSES = 100000 };
enum { MATURE = 1, FROZEN = 2, PENDING = 4, LIVE_HISTORY = 8, DEAD_HISTORY = 16 };

typedef struct {
    XslOutPoint point;
    uint64_t amount;
    XslHash txid, hash;
    uint8_t version;
    int coinbase;
    unsigned flags;
    size_t order;
} Coin;

typedef struct { Coin *coins; size_t count, capacity; } Coins;
typedef struct { char id[65]; int blocked; } TxStatus;

static int order_coin(const void *a, const void *b)
{
    const Coin *x = a, *y = b;
    int c = xsl_wallet_rpc_point_order(&x->point, &y->point);
    return c ? c : (x->order > y->order) - (x->order < y->order);
}

static int coin_key(const void *a, const void *b)
{
    const Coin *coin = b;
    return xsl_wallet_rpc_point_order(a, &coin->point);
}

static Coin *find_coin(Coins *coins, const XslOutPoint *p)
{
    return coins->count ? bsearch(p, coins->coins, coins->count, sizeof *coins->coins, coin_key) : NULL;
}

static void *grow(void *p, size_t *capacity, size_t limit, size_t element_size)
{
    size_t next = !*capacity ? 64 : *capacity * 2;
    if (next > limit) next = limit;
    if (next <= *capacity) return NULL;
    void *q = realloc(p, next * element_size);
    if (q) *capacity = next;
    return q;
}

static void hash_text(const XslHash hash, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(XslHash); ++i) {
        out[2*i] = hex[hash[i] >> 4];
        out[2*i+1] = hex[hash[i] & 15];
    }
    out[64] = 0;
}

static int hash_order(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static XslWalletBalanceResult receive_coins(XslJsonView result, Coins *set,
                                            const char *const hashes[], size_t count)
{
    XslJsonArray it;
    XslJsonView row;
    if (!xsl_json_array(result, &it)) return XSL_WALLET_BALANCE_RESPONSE;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        XslWalletRpcCoin wire;
        if (!xsl_wallet_rpc_coin(row, &wire)) return XSL_WALLET_BALANCE_RESPONSE;
        char encoded[65];
        hash_text(wire.hash, encoded);
        const char *key = encoded;
        if (!bsearch(&key, hashes, count, sizeof *hashes, hash_order))
            return XSL_WALLET_BALANCE_RESPONSE;
        Coin c = {.point = wire.point, .amount = wire.amount,
                  .version = wire.version, .coinbase = wire.coinbase};
        memcpy(c.txid, wire.txid, sizeof c.txid);
        memcpy(c.hash, wire.hash, sizeof c.hash);
        if (set->count == set->capacity) {
            Coin *p = grow(set->coins, &set->capacity, MAX_COINS, sizeof *p);
            if (!p) return XSL_WALLET_BALANCE_RESOURCES;
            set->coins = p;
        }
        c.flags = wire.mature ? MATURE : 0;
        c.order = set->count;
        set->coins[set->count++] = c;
    }
    return next < 0 ? XSL_WALLET_BALANCE_RESPONSE : XSL_WALLET_BALANCE_OK;
}

static XslWalletBalanceResult fetch(const XslRpcClient *rpc, const XslRpcPin *pin, XslJsonView key_list,
                                    Coins *coins, XslRpcCallResult *error)
{
    XslJsonArray keys;
    if (!xsl_json_array(key_list, &keys)) return XSL_WALLET_BALANCE_INVALID;
    XslJsonArray validate = keys;
    XslJsonView row;
    int next;
    /* Validate the wallet before disclosing any public address hashes. */
    while ((next = xsl_json_next(&validate, &row)) > 0) {
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(row, &key, 1)) return XSL_WALLET_BALANCE_INVALID;
    }
    if (next < 0) return XSL_WALLET_BALANCE_INVALID;
    char hashes[HASH_BATCH][65];
    const char *refs[HASH_BATCH];
    int requested = 0;
    do {
        size_t n = 0;
        while (n < HASH_BATCH && (next = xsl_json_next(&keys, &row)) > 0) {
            XslWalletPublicKey key;
            if (!xsl_wallet_read_key(row, &key, 0)) return XSL_WALLET_BALANCE_INVALID;
            hash_text(key.hash, hashes[n]);
            refs[n] = hashes[n];
            ++n;
        }
        if (next < 0) return XSL_WALLET_BALANCE_INVALID;
        if (n) {
            XslRpcAnswer answer;
            requested = 1;
            *error = pin ? xsl_rpc_pinned_read(pin, XSL_RPC_READ_UTXOS, 0, refs, n, &answer) :
                           xsl_rpc_client_read(rpc, XSL_RPC_READ_UTXOS, 0, refs, n, &answer);
            if (*error != XSL_RPC_CALL_OK) return XSL_WALLET_BALANCE_RPC;
            qsort(refs, n, sizeof *refs, hash_order);
            XslWalletBalanceResult result = receive_coins(answer.result, coins, refs, n);
            xsl_rpc_answer_free(&answer);
            if (result != XSL_WALLET_BALANCE_OK) return result;
        }
    } while (next > 0);
    if (coins->count) {
        qsort(coins->coins, coins->count, sizeof *coins->coins, order_coin);
        size_t n = 1;
        for (size_t i = 1; i < coins->count; ++i) {
            const Coin *a = &coins->coins[n - 1], *b = &coins->coins[i];
            if (xsl_wallet_rpc_point_order(&a->point, &b->point)) coins->coins[n++] = *b;
            else if (a->amount != b->amount || a->version != b->version || a->coinbase != b->coinbase ||
                     a->flags != b->flags || memcmp(a->hash, b->hash, sizeof a->hash) ||
                     memcmp(a->txid, b->txid, sizeof a->txid)) return XSL_WALLET_BALANCE_RESPONSE;
        }
        coins->count = n;
    }
    return requested ? XSL_WALLET_BALANCE_OK : XSL_WALLET_BALANCE_EMPTY;
}

static int flags(XslJsonView points, Coins *coins, unsigned flag, size_t *total, size_t *live)
{
    *total = *live = 0;
    if (!points.start) return 1;
    XslJsonArray it;
    XslJsonView row;
    if (!xsl_json_array(points, &it)) return 0;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        XslOutPoint p;
        if (!xsl_wallet_rpc_point(row, &p)) return 0;
        Coin *coin = find_coin(coins, &p);
        ++*total;
        if (coin) {
            ++*live;
            coin->flags |= flag;
        }
    }
    return next == 0;
}

static int status_order(const void *a, const void *b)
{
    const TxStatus *x = a, *y = b;
    return strcmp(x->id, y->id);
}

static XslWalletBalanceResult read_statuses(XslJsonView statuses, TxStatus **out, size_t *n)
{
    if (!statuses.start) return XSL_WALLET_BALANCE_OK;
    XslJsonMembers it;
    XslJsonView key, value;
    if (!xsl_json_members(statuses, &it)) return XSL_WALLET_BALANCE_INVALID;
    size_t cap = 0;
    int next;
    while ((next = xsl_json_member_next(&it, &key, &value)) > 0) {
        TxStatus entry = {{0}, 0};
        char status[128];
        if (!xsl_wallet_text(key, entry.id, sizeof entry.id) || strlen(entry.id) != 64 ||
            !xsl_wallet_text(value, status, sizeof status)) return XSL_WALLET_BALANCE_INVALID;
        entry.blocked = !strcmp(status, "dropped_reorg") || !strncmp(status, "replaced:", 9);
        if (*n == cap) {
            TxStatus *p = grow(*out, &cap, MAX_STATUSES, sizeof *p);
            if (!p) return XSL_WALLET_BALANCE_RESOURCES;
            *out = p;
        }
        (*out)[(*n)++] = entry;
    }
    if (next < 0) return XSL_WALLET_BALANCE_INVALID;
    if (*n) qsort(*out, *n, sizeof **out, status_order);
    for (size_t i = 1; i < *n; ++i)
        if (!status_order(*out + i - 1, *out + i)) return XSL_WALLET_BALANCE_INVALID;
    return XSL_WALLET_BALANCE_OK;
}

static int classify_history(XslJsonView history, const TxStatus *statuses, size_t n, Coins *coins)
{
    static const char *const names[] = {"txid_hex", "confirmed", "spent_outpoints"};
    if (!history.start) return 1;
    XslJsonArray it;
    XslJsonView row, f[COUNT(names)];
    if (!xsl_json_array(history, &it)) return 0;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        TxStatus key = {{0}, 0};
        size_t total, live;
        int confirmed;
        if (!xsl_json_fields(row, names, f, COUNT(f)) ||
            !flags(f[2], coins, 0, &total, &live)) return 0;
        if (!live) continue;
        if (!xsl_wallet_text(f[0], key.id, sizeof key.id) || strlen(key.id) != 64 ||
            !xsl_json_bool(f[1], &confirmed)) return 0;
        const TxStatus *status = n ? bsearch(&key, statuses, n, sizeof *statuses, status_order) : NULL;
        /* Rust keeps a pending lock if any still-pending transaction uses
         * it with all inputs live; partial spends are dead, even after a reorg. */
        unsigned flag = live < total || (!confirmed && status && status->blocked)
                      ? DEAD_HISTORY : confirmed ? 0 : LIVE_HISTORY;
        if (flag && !flags(f[2], coins, flag, &total, &live)) return 0;
    }
    return next == 0;
}

static void add(uint64_t *target, uint64_t value)
{
    *target = UINT64_MAX - *target < value ? UINT64_MAX : *target + value;
}

typedef struct { uint64_t height; char hash[65]; } Tip;

static XslWalletBalanceResult read_tip(const XslRpcPin *pin, Tip *tip, XslRpcCallResult *error)
{
    static const char *const names[] = {"height", "tip_hash"};
    XslRpcAnswer answer;
    *error = xsl_rpc_pinned_read(pin, XSL_RPC_READ_INFO, 0, NULL, 0, &answer);
    if (*error != XSL_RPC_CALL_OK) return XSL_WALLET_BALANCE_RPC;
    XslJsonView f[COUNT(names)];
    int ok = xsl_json_fields(answer.result, names, f, COUNT(names)) &&
             xsl_json_uint(f[0], &tip->height) && xsl_wallet_text(f[1], tip->hash, sizeof tip->hash) &&
             xsl_rpc_client_hash(tip->hash);
    xsl_rpc_answer_free(&answer);
    return ok ? XSL_WALLET_BALANCE_OK : XSL_WALLET_BALANCE_RESPONSE;
}

static int display_order(const void *a, const void *b)
{
    const XslOutPoint *x = &((const Coin *)a)->point, *y = &((const Coin *)b)->point;
    if (x->height != y->height) return x->height > y->height ? -1 : 1;
    if (x->tx_index != y->tx_index) return x->tx_index > y->tx_index ? -1 : 1;
    return (x->out_index > y->out_index) - (x->out_index < y->out_index);
}

static int coins_page(Coins *coins, XslJsonView labels, const Tip *tip, XslWalletCoinPage *out)
{
    if (coins->count) qsort(coins->coins, coins->count, sizeof *coins->coins, display_order);
    size_t count = coins->count < XSL_WALLET_COIN_ROWS ? coins->count : XSL_WALLET_COIN_ROWS;
    char keys[XSL_WALLET_COIN_ROWS][48];
    const char *names[XSL_WALLET_COIN_ROWS];
    XslJsonView values[XSL_WALLET_COIN_ROWS] = {{0}};
    for (size_t i = 0; i < count; ++i) {
        XslOutPoint point = coins->coins[i].point;
        if (point.height > tip->height) return 0;
        int n = snprintf(keys[i], sizeof keys[i], "%" PRIu64 ":%" PRIu32 ":%" PRIu32,
                         point.height, point.tx_index, point.out_index);
        if (n < 0 || (size_t)n >= sizeof keys[i]) return 0;
        names[i] = keys[i];
    }
    if (labels.start && !xsl_json_fields(labels, names, values, count)) return 0;
    for (size_t i = 0; i < count; ++i) {
        const Coin *coin = &coins->coins[i];
        XslWalletCoinRow *row = &out->rows[i];
        row->point = coin->point;
        row->amount = coin->amount;
        uint64_t age = tip->height - coin->point.height;
        row->confirmations = age == UINT64_MAX ? age : age + 1;
        row->address_version = coin->version;
        row->coinbase = coin->coinbase;
        row->mature = !!(coin->flags & MATURE);
        row->frozen = !!(coin->flags & FROZEN);
        row->pending = !!(coin->flags & PENDING);
        row->selectable = row->mature && !row->frozen && !row->pending;
        memcpy(row->address_hash, coin->hash, sizeof row->address_hash);
        memcpy(row->creating_txid, coin->txid, sizeof row->creating_txid);
        if (values[i].start) {
            size_t len;
            if (!xsl_rpc_json_text(&values[i], NULL, 0, &len)) return 0;
            row->label_too_long = len >= sizeof row->label;
            if (!row->label_too_long && (!xsl_wallet_text(values[i], row->label, sizeof row->label) ||
                                         strlen(row->label) != len)) return 0;
        }
    }
    out->count = count;
    out->total = coins->count;
    out->height = tip->height;
    memcpy(out->tip, tip->hash, sizeof out->tip);
    return 1;
}

static XslWalletBalanceResult wallet_balance(const char *path, XslWalletPassphrase pass, void *ctx,
                                              const XslRpcClient *rpc, XslWalletBalance *out, int desktop,
                                              XslWalletCoinPage *page)
{
    static const char *const names[] = {"keys", "pending_spent", "frozen_outpoints",
        "tx_history", "tx_statuses", "master_seed_hex", "mnemonic_entropy_hex", "labels"};
    XslJsonView f[COUNT(names)];
    XslWalletDocument doc;
    *out = (XslWalletBalance){0};
    out->wallet_error = xsl_wallet_document_load(path, desktop, pass, ctx, &doc);
    if (out->wallet_error != XSL_WALLET_VIEW_OK) return XSL_WALLET_BALANCE_LOAD;
    Coins coins = {0};
    XslRpcPin *pin = NULL;
    Tip initial, final;
    TxStatus *statuses = NULL;
    size_t total, live, n = 0;
    XslWalletBalanceResult r = XSL_WALLET_BALANCE_INVALID;
    if (!xsl_json_fields(doc.payload, names, f, COUNT(f)) ||
        !xsl_wallet_read_hd(f[5], f[6], NULL)) goto done;
    r = read_statuses(f[4], &statuses, &n);
    if (r != XSL_WALLET_BALANCE_OK) goto done;
    if (desktop) {
        out->rpc_error = xsl_rpc_pin(rpc, &pin);
        if (out->rpc_error != XSL_RPC_CALL_OK) { r = XSL_WALLET_BALANCE_RPC; goto done; }
        r = read_tip(pin, &initial, &out->rpc_error);
        if (r != XSL_WALLET_BALANCE_OK) goto done;
    }
    r = fetch(rpc, pin, f[0], &coins, &out->rpc_error);
    if (r != XSL_WALLET_BALANCE_OK && !(desktop && r == XSL_WALLET_BALANCE_EMPTY)) goto done;
    if (desktop) {
        r = read_tip(pin, &final, &out->rpc_error);
        if (r != XSL_WALLET_BALANCE_OK) goto done;
        if (initial.height != final.height || strcmp(initial.hash, final.hash)) {
            r = XSL_WALLET_BALANCE_STALE;
            goto done;
        }
        out->height = initial.height;
    }
    if (!flags(f[1], &coins, PENDING, &total, &live) || !flags(f[2], &coins, FROZEN, &total, &live) ||
        !classify_history(f[3], statuses, n, &coins)) {
        r = XSL_WALLET_BALANCE_INVALID;
        goto done;
    }
    if (page && !coins_page(&coins, f[7], &initial, page)) {
        r = XSL_WALLET_BALANCE_INVALID;
        goto done;
    }
    out->output_count = coins.count;
    for (size_t i = 0; i < coins.count; ++i) {
        const Coin *c = &coins.coins[i];
        if ((c->flags & PENDING) && (!(c->flags & DEAD_HISTORY) || (c->flags & LIVE_HISTORY)))
            add(&out->pending, c->amount);
        else if ((c->flags & FROZEN) && (!desktop || (c->flags & MATURE))) add(&out->frozen, c->amount);
        else if (c->flags & MATURE) {
            add(&out->spendable, c->amount);
            ++out->spendable_count;
        } else add(&out->immature, c->amount);
    }
done:
    xsl_rpc_unpin(pin);
    free(statuses);
    free(coins.coins);
    xsl_wallet_document_wipe(&doc);
    return r;
}


XslWalletBalanceResult xsl_wallet_balance(const char *path, XslWalletPassphrase pass, void *ctx,
                                          const XslRpcClient *rpc, XslWalletBalance *out)
{
    return wallet_balance(path, pass, ctx, rpc, out, 0, NULL);
}

XslWalletBalanceResult xsl_wallet_balance_desktop(const char *path, XslWalletPassphrase pass, void *ctx,
                                                  const XslRpcClient *rpc, XslWalletBalance *out)
{
    return wallet_balance(path, pass, ctx, rpc, out, 1, NULL);
}

XslWalletBalanceResult xsl_wallet_coins_desktop(const char *path, XslWalletPassphrase pass,
    void *ctx, const XslRpcClient *rpc, XslWalletCoinPage *out)
{
    *out = (XslWalletCoinPage){0};
    XslWalletBalance balance;
    XslWalletBalanceResult result = wallet_balance(path, pass, ctx, rpc, &balance, 1, out);
    if (result != XSL_WALLET_BALANCE_OK) *out = (XslWalletCoinPage){0};
    out->wallet_error = balance.wallet_error;
    out->rpc_error = balance.rpc_error;
    return result;
}
