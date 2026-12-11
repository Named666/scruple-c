#include "wallet_balance.h"
#include "wallet_document.h"
#include "wire.h"

#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { HASH_BATCH = 1000, MAX_COINS = 250000, MAX_STATUSES = 100000 };
enum { MATURE = 1, FROZEN = 2, PENDING = 4, LIVE_HISTORY = 8, DEAD_HISTORY = 16 };

typedef struct {
    XslOutPoint point;
    uint64_t amount;
    unsigned flags;
    size_t order;
} Coin;

typedef struct { Coin *coins; size_t count, capacity; } Coins;
typedef struct { char id[65]; int blocked; } TxStatus;

static int order_point(const XslOutPoint *a, const XslOutPoint *b)
{
    if (a->height != b->height) return a->height < b->height ? -1 : 1;
    if (a->tx_index != b->tx_index) return a->tx_index < b->tx_index ? -1 : 1;
    return (a->out_index > b->out_index) - (a->out_index < b->out_index);
}

static int order_coin(const void *a, const void *b)
{
    const Coin *x = a, *y = b;
    int c = order_point(&x->point, &y->point);
    return c ? c : (x->order > y->order) - (x->order < y->order);
}

static int coin_key(const void *a, const void *b)
{
    const Coin *coin = b;
    return order_point(a, &coin->point);
}

static int point(XslJsonView row, XslOutPoint *p)
{
    static const char *const names[] = {"height", "tx_index", "out_index"};
    XslJsonView f[COUNT(names)];
    return xsl_json_fields(row, names, f, COUNT(f)) && xsl_json_uint(f[0], &p->height)
        && xsl_wallet_u32(f[1], &p->tx_index) && xsl_wallet_u32(f[2], &p->out_index);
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

static XslWalletBalanceResult receive_coins(XslJsonView result, Coins *set)
{
    static const char *const names[] = {"outpoint", "utxo", "mature"};
    static const char *const utxo_names[] = {"output"};
    static const char *const output_names[] = {"amount"};
    XslJsonArray it;
    XslJsonView row, f[COUNT(names)], u[1], o[1];
    if (!xsl_json_array(result, &it)) return XSL_WALLET_BALANCE_RESPONSE;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        Coin c = {0};
        int mature;
        if (!xsl_json_fields(row, names, f, COUNT(f)) || !point(f[0], &c.point) ||
            !xsl_json_fields(f[1], utxo_names, u, 1) ||
            !xsl_json_fields(u[0], output_names, o, 1) || !xsl_json_uint(o[0], &c.amount) ||
            !xsl_json_bool(f[2], &mature)) return XSL_WALLET_BALANCE_RESPONSE;
        if (set->count == set->capacity) {
            Coin *p = grow(set->coins, &set->capacity, MAX_COINS, sizeof *p);
            if (!p) return XSL_WALLET_BALANCE_RESOURCES;
            set->coins = p;
        }
        c.flags = mature ? MATURE : 0;
        c.order = set->count;
        set->coins[set->count++] = c;
    }
    return next < 0 ? XSL_WALLET_BALANCE_RESPONSE : XSL_WALLET_BALANCE_OK;
}

static XslWalletBalanceResult fetch(const XslRpcClient *rpc, XslJsonView key_list,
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
            static const char hex[] = "0123456789abcdef";
            XslWalletPublicKey key;
            if (!xsl_wallet_read_key(row, &key, 0)) return XSL_WALLET_BALANCE_INVALID;
            for (size_t j = 0; j < sizeof key.hash; ++j) {
                hashes[n][2*j] = hex[key.hash[j] >> 4];
                hashes[n][2*j+1] = hex[key.hash[j] & 15];
            }
            hashes[n][64] = 0;
            refs[n] = hashes[n];
            ++n;
        }
        if (next < 0) return XSL_WALLET_BALANCE_INVALID;
        if (n) {
            XslRpcAnswer answer;
            requested = 1;
            *error = xsl_rpc_client_read(rpc, XSL_RPC_READ_UTXOS, 0, refs, n, &answer);
            if (*error != XSL_RPC_CALL_OK) return XSL_WALLET_BALANCE_RPC;
            XslWalletBalanceResult result = receive_coins(answer.result, coins);
            xsl_rpc_answer_free(&answer);
            if (result != XSL_WALLET_BALANCE_OK) return result;
        }
    } while (next > 0);
    if (coins->count) {
        qsort(coins->coins, coins->count, sizeof *coins->coins, order_coin);
        size_t n = 1;
        for (size_t i = 1; i < coins->count; ++i)
            if (order_point(&coins->coins[n - 1].point, &coins->coins[i].point))
                coins->coins[n++] = coins->coins[i];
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
        if (!point(row, &p)) return 0;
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

XslWalletBalanceResult xsl_wallet_balance(const char *path, XslWalletPassphrase pass, void *ctx,
                                          const XslRpcClient *rpc, XslWalletBalance *out)
{
    static const char *const names[] = {"keys", "pending_spent", "frozen_outpoints",
        "tx_history", "tx_statuses", "master_seed_hex", "mnemonic_entropy_hex"};
    XslJsonView f[COUNT(names)];
    XslWalletDocument doc;
    *out = (XslWalletBalance){0};
    out->wallet_error = xsl_wallet_document_load(path, 0, pass, ctx, &doc);
    if (out->wallet_error != XSL_WALLET_VIEW_OK) return XSL_WALLET_BALANCE_LOAD;
    Coins coins = {0};
    TxStatus *statuses = NULL;
    size_t total, live, n = 0;
    XslWalletBalanceResult r = XSL_WALLET_BALANCE_INVALID;
    if (!xsl_json_fields(doc.payload, names, f, COUNT(f)) ||
        !xsl_wallet_read_hd(f[5], f[6], NULL)) goto done;
    r = read_statuses(f[4], &statuses, &n);
    if (r != XSL_WALLET_BALANCE_OK) goto done;
    r = fetch(rpc, f[0], &coins, &out->rpc_error);
    if (r != XSL_WALLET_BALANCE_OK) goto done;
    if (!flags(f[1], &coins, PENDING, &total, &live) || !flags(f[2], &coins, FROZEN, &total, &live) ||
        !classify_history(f[3], statuses, n, &coins)) {
        r = XSL_WALLET_BALANCE_INVALID;
        goto done;
    }
    for (size_t i = 0; i < coins.count; ++i) {
        const Coin *c = &coins.coins[i];
        if ((c->flags & PENDING) && (!(c->flags & DEAD_HISTORY) || (c->flags & LIVE_HISTORY)))
            add(&out->pending, c->amount);
        else if (c->flags & FROZEN) add(&out->frozen, c->amount);
        else if (c->flags & MATURE) {
            add(&out->spendable, c->amount);
            ++out->spendable_count;
        } else add(&out->immature, c->amount);
    }
done:
    free(statuses);
    free(coins.coins);
    xsl_wallet_document_wipe(&doc);
    return r;
}
