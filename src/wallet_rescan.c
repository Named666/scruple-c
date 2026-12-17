#include "wallet_rescan.h"
#include "wallet_scan.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_lock.h"
#include "wallet_rpc_coin.h"
#include "wallet_write_internal.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

enum { BATCH = 1000, LIMIT_KEYS = XSL_SCAN_MAX_INDEX + 1, LIMIT_COINS = 250000 };

typedef struct {
    XslJsonView json;
    uint8_t hash[32];
    uint32_t index; /* UINT32_MAX for unindexed legacy records */
    size_t order;
    XslWalletBytes generated;
    int seen;
} Address;

typedef struct {
    Address *addr;
    XslWalletRpcCoin *coins;
    size_t used, derived, coins_len, coins_cap;
    uint8_t seed[64];
    const XslRpcClient *rpc;
    XslRescanResult failure;
    XslRpcCallResult rpc_error;
} Scan;

static void hex(const uint8_t *hash, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        out[2*i] = digits[hash[i] >> 4];
        out[2*i+1] = digits[hash[i] & 15];
    }
    out[64] = 0;
}

static int address_match(Address *a, size_t n, const uint8_t *hash)
{
    int found = 0;
    for (size_t i = 0; i < n; ++i)
        if (!memcmp(a[i].hash, hash, 32)) { a[i].seen = 1; found = 1; }
    return found;
}

static int add_coin(Scan *s, XslWalletRpcCoin coin)
{
    if (s->coins_len == s->coins_cap) {
        if (s->coins_cap == LIMIT_COINS) return 0;
        size_t cap = s->coins_cap ? s->coins_cap * 2 : 128;
        if (cap > LIMIT_COINS) cap = LIMIT_COINS;
        XslWalletRpcCoin *p = realloc(s->coins, cap * sizeof *p);
        if (!p) return 0;
        s->coins = p;
        s->coins_cap = cap;
    }
    s->coins[s->coins_len++] = coin;
    return 1;
}

static int query(Scan *s, size_t first)
{
    for (; first < s->used;) {
        size_t n = s->used - first < BATCH ? s->used - first : BATCH;
        Address *addr = s->addr + first;
        char hashes[BATCH][65];
        const char *args[BATCH];
        for (size_t i = 0; i < n; ++i) { hex(addr[i].hash, hashes[i]); args[i] = hashes[i]; }
        for (unsigned q = 0; q < 2; ++q) {
            XslRpcAnswer answer;
            s->rpc_error = xsl_rpc_client_read(s->rpc, q ? XSL_RPC_READ_SEEN : XSL_RPC_READ_UTXOS,
                                              0, args, n, &answer);
            if (s->rpc_error != XSL_RPC_CALL_OK) { s->failure = XSL_RESCAN_RPC; return 0; }
            XslJsonArray array;
            int next = -1;
            XslJsonView row;
            s->failure = XSL_RESCAN_INVALID;
            if (xsl_json_array(answer.result, &array)) while ((next = xsl_json_next(&array, &row)) > 0) {
                if (q) {
                    char str[65];
                    uint8_t hash[32];
                    if (!xsl_wallet_text(row, str, sizeof str) || strlen(str) != 64 ||
                        !xsl_wallet_unhex(str, 64, hash) || !address_match(addr, n, hash)) break;
                } else {
                    XslWalletRpcCoin coin;
                    if (!xsl_wallet_rpc_coin(row, &coin) || !address_match(addr, n, coin.hash)) break;
                    if (!add_coin(s, coin)) { s->failure = XSL_RESCAN_LIMIT; break; }
                }
            }
            xsl_rpc_answer_free(&answer);
            if (next) return 0;
        }
        first += n;
    }
    return 1;
}

static int append_batch(void *opaque, const uint32_t *indices, size_t n, unsigned char *flags)
{
    Scan *s = opaque;
    size_t first = s->used;
    for (size_t i = 0; i < n; ++i) {
        if (s->used == LIMIT_KEYS) { s->failure = XSL_RESCAN_LIMIT; return 0; }
        Address *a = &s->addr[s->used];
        a->order = s->used++;
        a->index = indices[i];
        a->generated.size = XSL_WALLET_RECORD_MAX + 1;
        a->generated.data = malloc(a->generated.size);
        if (!a->generated.data) { s->failure = XSL_RESCAN_LIMIT; return 0; }
        char address[XSL_ADDRESS_TEXT_MAX];
        size_t bytes = xsl_wallet_make_record(s->seed, a->index, (char *)a->generated.data,
                                              a->generated.size, address);
        if (!bytes || !xsl_wallet_unhex(address + 5, 64, a->hash)) {
            s->failure = XSL_RESCAN_INVALID;
            return 0;
        }
        a->json = xsl_wallet_span(a->generated.data, bytes);
        ++s->derived;
    }
    if (!query(s, first)) return 0;
    for (size_t i = first; i < s->used; ++i) {
        Address *a = &s->addr[i];
        flags[a->index] = (unsigned char)(XSL_SCAN_PRESENT | (a->seen ? XSL_SCAN_SEEN : 0));
    }
    return 1;
}

static int address_order(const void *a, const void *b)
{
    const Address *x = a, *y = b;
    if (x->index != y->index) return x->index < y->index ? -1 : 1;
    return (x->order > y->order) - (x->order < y->order);
}

static int coin_order(const void *a, const void *b)
{
    const XslWalletRpcCoin *x = a, *y = b;
    return xsl_wallet_rpc_point_order(&x->point, &y->point);
}

static int read_keys(Scan *s, XslJsonView keys)
{
    XslJsonArray array;
    XslJsonView row;
    if (!xsl_json_array(keys, &array)) return 0;
    int next;
    while ((next = xsl_json_next(&array, &row)) > 0) {
        if (s->used == LIMIT_KEYS) { s->failure = XSL_RESCAN_LIMIT; return 0; }
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(row, &key, 1)) return 0;
        Address *a = &s->addr[s->used];
        a->order = s->used++;
        a->json = row;
        memcpy(a->hash, key.hash, sizeof a->hash);
        a->index = key.indexed ? key.index : UINT32_MAX;
        if (key.indexed && key.index > XSL_SCAN_MAX_INDEX) {
            s->failure = XSL_RESCAN_LIMIT;
            return 0;
        }
    }
    return next == 0;
}

static const char *const fields[] = {
    "master_seed_hex", "mnemonic_entropy_hex", "keys",
    "next_index", "next_receive_index", "next_change_index"
};

static int write_payload(XslJsonView payload, XslJsonView f[static 6],
                         Scan *s, const XslScanCursors *c, XslWalletBytes *out)
{
    qsort(s->addr, s->used, sizeof *s->addr, address_order);
    XslWalletBytes keys = {0};
    keys.size = 2;
    for (size_t i = 0; i < s->used; ++i) {
        XslJsonView row = s->addr[i].json;
        size_t extra = (size_t)(row.end - row.start) + (i != 0);
        if (extra > XSL_WALLET_FILE_MAX - keys.size) return 0;
        keys.size += extra;
    }
    keys.data = malloc(keys.size);
    if (!keys.data) return 0;
    size_t at = 0;
    keys.data[at++] = '[';
    for (size_t i = 0; i < s->used; ++i) {
        if (i) keys.data[at++] = ',';
        XslJsonView row = s->addr[i].json;
        size_t n = (size_t)(row.end - row.start);
        memcpy(keys.data + at, row.start, n);
        at += n;
    }
    keys.data[at++] = ']';
    XslWalletEdit edits[5] = {{f[2], xsl_wallet_span(keys.data, at)}};
    char number[3][16], missing[128];
    size_t edits_len = 1, missing_len = 0;
    uint32_t cursors[] = {c->receive > c->change ? c->receive : c->change, c->receive, c->change};
    int ok = 0;
    for (size_t i = 0; i < 3; ++i) {
        int n = snprintf(number[i], sizeof number[i], "%" PRIu32, cursors[i]);
        if (n < 0 || (size_t)n >= sizeof number[i]) goto done;
        if (f[i + 3].start)
            edits[edits_len++] = (XslWalletEdit){f[i + 3], xsl_wallet_span(number[i], (size_t)n)};
        else {
            int m = snprintf(missing + missing_len, sizeof missing - missing_len,
                             ",\"%s\":%s", fields[i + 3], number[i]);
            if (m < 0 || (size_t)m >= sizeof missing - missing_len) goto done;
            missing_len += (size_t)m;
        }
    }
    if (missing_len)
        edits[edits_len++] = (XslWalletEdit){xsl_wallet_span(payload.end - 1, 0),
                                           xsl_wallet_span(missing, missing_len)};
    ok = xsl_wallet_edit(payload, edits, edits_len, out);
done:
    xsl_wallet_bytes_wipe(keys);
    return ok;
}

XslRescanResult xsl_wallet_rescan_leased(const char *path, XslWalletPassphrase pass, void *ctx,
                                const XslRpcClient *rpc, uint32_t gap, XslRescanSummary *out,
                                const XslWalletLock *lease)
{
    *out = (XslRescanSummary){.highest_used = -1};
    if (gap > XSL_SCAN_MAX_GAP) return XSL_RESCAN_LIMIT;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_RESCAN_IO;
    XslWalletDocument doc;
    XslWalletBytes payload = {0}, file = {0};
    Scan s = {.rpc = rpc, .failure = XSL_RESCAN_INVALID};
    XslWalletViewResult load = xsl_wallet_document_load(path, 1, pass, ctx, &doc);
    XslJsonView f[6];
    XslScanCursors c = {.highest_used = -1};
    if (load != XSL_WALLET_VIEW_OK) {
        s.failure = load == XSL_WALLET_VIEW_AUTH ? XSL_RESCAN_AUTH :
                    load == XSL_WALLET_VIEW_INVALID ? XSL_RESCAN_INVALID : XSL_RESCAN_IO;
        goto done;
    }
    if (!xsl_json_fields(doc.payload, fields, f, 6) || !xsl_wallet_read_hd(f[0], f[1], s.seed)) goto done;
    s.addr = calloc(LIMIT_KEYS, sizeof *s.addr);
    if (!s.addr) { s.failure = XSL_RESCAN_LIMIT; goto done; }
    if (!read_keys(&s, f[2]) || !query(&s, 0)) goto done;
    if (!xsl_json_null(f[0])) {
        unsigned char flags[LIMIT_KEYS] = {0};
        for (size_t i = 0; i < s.used; ++i)
            if (s.addr[i].index != UINT32_MAX)
                flags[s.addr[i].index] = (unsigned char)(XSL_SCAN_PRESENT | (s.addr[i].seen ? XSL_SCAN_SEEN : 0));
        s.failure = XSL_RESCAN_INVALID;
        if (!xsl_wallet_scan_indices(flags, gap, append_batch, &s, &c)) goto done;
    }
    if (s.coins_len) qsort(s.coins, s.coins_len, sizeof *s.coins, coin_order);
    for (size_t i = 0; i < s.coins_len; ++i) {
        const XslWalletRpcCoin *coin = &s.coins[i];
        if (i && !coin_order(coin - 1, coin)) {
            if ((coin - 1)->amount != coin->amount || memcmp((coin - 1)->hash, coin->hash, 32)) {
                s.failure = XSL_RESCAN_INVALID;
                goto done;
            }
            continue;
        }
        ++out->utxos;
        out->balance = UINT64_MAX - out->balance < coin->amount ? UINT64_MAX : out->balance + coin->amount;
    }
    if (!xsl_json_null(f[0]) &&
        (!write_payload(doc.payload, f, &s, &c, &payload) ||
         !xsl_wallet_edit_envelope(&doc, payload, &file) ||
         !xsl_wallet_lock_matches(lease, path) ||
         xsl_wallet_file_replace_private_0600(path, file.data, file.size, &doc.identity) != XSL_WALLET_FILE_OK)) {
        s.failure = XSL_RESCAN_IO;
        goto done;
    }
    out->addresses = s.used;
    out->derived = s.derived;
    out->highest_used = c.highest_used;
    s.failure = XSL_RESCAN_OK;
done:
    out->rpc_error = s.rpc_error;
    for (size_t i = 0; i < s.used; ++i) xsl_wallet_bytes_wipe(s.addr[i].generated);
    xsl_wallet_crypto_wipe(s.seed, sizeof s.seed);
    free(s.addr);
    free(s.coins);
    xsl_wallet_bytes_wipe(payload);
    xsl_wallet_bytes_wipe(file);
    xsl_wallet_document_wipe(&doc);
    return s.failure;
}

XslRescanResult xsl_wallet_rescan(const char *path, XslWalletPassphrase pass, void *ctx,
                                const XslRpcClient *rpc, uint32_t gap, XslRescanSummary *out)
{
    *out = (XslRescanSummary){.highest_used = -1};
    if (gap > XSL_SCAN_MAX_GAP) return XSL_RESCAN_LIMIT;
    XslWalletLock lock;
    XslWalletLockStatus locked = xsl_wallet_lock_acquire(path, &lock);
    if (locked != XSL_WALLET_LOCK_OK) return locked == XSL_WALLET_LOCK_BUSY ? XSL_RESCAN_BUSY : XSL_RESCAN_IO;
    XslRescanResult result = xsl_wallet_rescan_leased(path, pass, ctx, rpc, gap, out, &lock);
    xsl_wallet_lock_release(&lock);
    return result;
}
