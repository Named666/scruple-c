#include "mempool.h"
#include "block_internal.h"
#include "network_internal.h"
#include "wire_internal.h"
#include "blake3.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/types.h>

enum { ALT_WITNESS_LIMIT = 2 };

typedef struct {
    XslHash txid, wtxid, alternate[ALT_WITNESS_LIMIT];
    size_t alternate_count;
    uint8_t *bytes;
    size_t size;
    uint64_t fee, received_at;
    XslOutPoint *inputs;
    size_t input_count;
    XslBlockDelta *delta;
} Entry;

typedef struct {
    uint8_t key[32];
    size_t value;
} TxSlot;

typedef struct {
    XslOutPoint key;
    size_t value;
} InputSlot;

struct XslMempool {
    XslNetwork network;
    size_t max_bytes, bytes, len, cap, input_count;
    uint64_t ttl;
    uint8_t hash_key[32];
    Entry *entries;
    TxSlot *tx_index;
    size_t tx_slots;
    InputSlot *input_index;
    size_t input_slots;
};

static int point_equal(const XslOutPoint *a, const XslOutPoint *b)
{
    return a->height == b->height && a->tx_index == b->tx_index &&
           a->out_index == b->out_index;
}

static size_t next_power_two(size_t n)
{
    size_t p = 8;
    while (p < n) {
        if (p > SIZE_MAX / 2) return 0;
        p *= 2;
    }
    return p;
}

static void encode_point(const XslOutPoint *p, uint8_t out[16])
{
    for (size_t i = 0; i < 8; ++i) out[i] = (uint8_t)(p->height >> (8 * i));
    for (size_t i = 0; i < 4; ++i) {
        out[8 + i] = (uint8_t)(p->tx_index >> (8 * i));
        out[12 + i] = (uint8_t)(p->out_index >> (8 * i));
    }
}

static size_t hash_key(const XslMempool *pool, const uint8_t *key, size_t len, size_t slots)
{
    blake3_hasher h;
    uint8_t digest[32];
    blake3_hasher_init_keyed(&h, pool->hash_key);
    blake3_hasher_update(&h, key, len);
    blake3_hasher_finalize(&h, digest, sizeof digest);
    uint64_t n = 0;
    for (size_t i = 0; i < sizeof n; ++i) n |= (uint64_t)digest[i] << (8 * i);
    return (size_t)n & (slots - 1);
}

static size_t find_tx(const XslMempool *pool, const XslHash id)
{
    if (!pool->tx_slots) return SIZE_MAX;
    size_t i = hash_key(pool, id, 32, pool->tx_slots);
    for (size_t n = 0; n < pool->tx_slots; ++n) {
        const TxSlot *s = &pool->tx_index[i];
        if (!s->value) return SIZE_MAX;
        if (memcmp(s->key, id, 32) == 0) return s->value - 1;
        i = (i + 1) & (pool->tx_slots - 1);
    }
    return SIZE_MAX;
}

static size_t find_input(const XslMempool *pool, const XslOutPoint *point)
{
    if (!pool->input_slots) return SIZE_MAX;
    uint8_t encoded[16];
    encode_point(point, encoded);
    size_t i = hash_key(pool, encoded, sizeof encoded, pool->input_slots);
    for (size_t n = 0; n < pool->input_slots; ++n) {
        const InputSlot *s = &pool->input_index[i];
        if (!s->value) return SIZE_MAX;
        if (point_equal(&s->key, point)) return s->value - 1;
        i = (i + 1) & (pool->input_slots - 1);
    }
    return SIZE_MAX;
}

static int add_tx_slot(XslMempool *pool, size_t entry)
{
    Entry *e = &pool->entries[entry];
    size_t i = hash_key(pool, e->txid, 32, pool->tx_slots);
    while (pool->tx_index[i].value) i = (i + 1) & (pool->tx_slots - 1);
    memcpy(pool->tx_index[i].key, e->txid, 32);
    pool->tx_index[i].value = entry + 1;
    return 1;
}

static int add_input_slot(XslMempool *pool, size_t entry, const XslOutPoint *point)
{
    uint8_t encoded[16];
    encode_point(point, encoded);
    size_t i = hash_key(pool, encoded, sizeof encoded, pool->input_slots);
    while (pool->input_index[i].value) {
        if (point_equal(&pool->input_index[i].key, point)) return 0;
        i = (i + 1) & (pool->input_slots - 1);
    }
    pool->input_index[i].key = *point;
    pool->input_index[i].value = entry + 1;
    return 1;
}

static void rebuild_indexes(XslMempool *pool)
{
    memset(pool->tx_index, 0, pool->tx_slots * sizeof *pool->tx_index);
    memset(pool->input_index, 0, pool->input_slots * sizeof *pool->input_index);
    pool->input_count = 0;
    for (size_t i = 0; i < pool->len; ++i) {
        (void)add_tx_slot(pool, i);
        for (size_t j = 0; j < pool->entries[i].input_count; ++j) {
            (void)add_input_slot(pool, i, &pool->entries[i].inputs[j]);
            ++pool->input_count;
        }
    }
}

static int reserve(XslMempool *pool, size_t entries, size_t inputs)
{
    if (entries > (SIZE_MAX - 8) / 2 || inputs > (SIZE_MAX - 8) / 2) return 0;
    size_t tx_slots = next_power_two(entries * 2 + 8);
    size_t input_slots = next_power_two(inputs * 2 + 8);
    if (!tx_slots || !input_slots) return 0;
    TxSlot *new_tx = NULL;
    InputSlot *new_inputs = NULL;
    if (tx_slots != pool->tx_slots) {
        if (tx_slots > SIZE_MAX / sizeof *new_tx) return 0;
        new_tx = calloc(tx_slots, sizeof *new_tx);
        if (!new_tx) return 0;
    }
    if (input_slots != pool->input_slots) {
        if (input_slots > SIZE_MAX / sizeof *new_inputs) {
            free(new_tx);
            return 0;
        }
        new_inputs = calloc(input_slots, sizeof *new_inputs);
        if (!new_inputs) {
            free(new_tx);
            return 0;
        }
    }
    Entry *new_entries = NULL;
    size_t new_cap = pool->cap;
    if (entries > pool->cap) {
        new_cap = pool->cap ? pool->cap : 16;
        while (new_cap < entries) {
            if (new_cap > SIZE_MAX / 2) {
                free(new_tx); free(new_inputs);
                return 0;
            }
            new_cap *= 2;
        }
        if (new_cap > SIZE_MAX / sizeof *new_entries) {
            free(new_tx); free(new_inputs);
            return 0;
        }
        new_entries = realloc(pool->entries, new_cap * sizeof *new_entries);
        if (!new_entries) {
            free(new_tx); free(new_inputs);
            return 0;
        }
    }
    if (new_entries) {
        pool->entries = new_entries;
        pool->cap = new_cap;
    }
    if (new_tx) {
        free(pool->tx_index);
        pool->tx_index = new_tx;
        pool->tx_slots = tx_slots;
    }
    if (new_inputs) {
        free(pool->input_index);
        pool->input_index = new_inputs;
        pool->input_slots = input_slots;
    }
    return 1;
}

static void entry_clear(Entry *e)
{
    free(e->bytes);
    free(e->inputs);
    xsl_block_delta_free(e->delta);
    memset(e, 0, sizeof *e);
}

static void remove_index(XslMempool *pool, size_t index)
{
    Entry *e = &pool->entries[index];
    pool->bytes -= e->size;
    pool->input_count -= e->input_count;
    entry_clear(e);
    if (index + 1 != pool->len) {
        pool->entries[index] = pool->entries[pool->len - 1];
        memset(&pool->entries[pool->len - 1], 0, sizeof pool->entries[0]);
    }
    --pool->len;
    rebuild_indexes(pool);
}

static int random_key(uint8_t key[32])
{
    size_t done = 0;
    while (done < 32) {
        ssize_t n = getrandom(key + done, 32 - done, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        done += (size_t)n;
    }
    return 1;
}

XslMempool *xsl_mempool_new(XslNetwork network, size_t max_bytes, uint64_t ttl)
{
    XslMempool *pool = calloc(1, sizeof *pool);
    if (!pool) return NULL;
    pool->network = network;
    pool->max_bytes = max_bytes;
    pool->ttl = ttl;
    if (!random_key(pool->hash_key) || !reserve(pool, 0, 0)) {
        xsl_mempool_free(pool);
        return NULL;
    }
    return pool;
}

void xsl_mempool_free(XslMempool *pool)
{
    if (!pool) return;
    for (size_t i = 0; i < pool->len; ++i) entry_clear(&pool->entries[i]);
    free(pool->entries);
    free(pool->tx_index);
    free(pool->input_index);
    memset(pool->hash_key, 0, sizeof pool->hash_key);
    free(pool);
}

static int rate_less(const Entry *a, const Entry *b)
{
    __extension__ typedef unsigned __int128 U128;
    return (U128)a->fee * (b->size ? b->size : 1) <
           (U128)b->fee * (a->size ? a->size : 1);
}

static int victim_before(const Entry *a, const Entry *b)
{
    if (rate_less(a, b)) return 1;
    if (rate_less(b, a)) return 0;
    if (a->size != b->size) return a->size > b->size;
    return memcmp(a->txid, b->txid, 32) < 0;
}

/* Own the verified delta on every return. The caller holds its pool lock. */
static XslMempoolStatus insert_verified(XslMempool *pool, const XslTxIds *ids,
                                        const uint8_t *bytes, size_t len,
                                        const XslOutPoint *inputs, size_t input_count,
                                        XslBlockDelta *delta, uint64_t now, uint64_t *out_fee)
{
    __extension__ typedef unsigned __int128 U128;
    if (len > SIZE_MAX - pool->bytes) {
        xsl_block_delta_free(delta);
        return XSL_MEMPOOL_FULL;
    }
    size_t need = pool->bytes + len;
    size_t excess = need > pool->max_bytes ? need - pool->max_bytes : 0;
    size_t *victims = NULL, victim_count = 0, freed = 0;
    uint8_t *selected = NULL;
    if (excess) {
        if (pool->len > SIZE_MAX / sizeof *victims) {
            xsl_block_delta_free(delta);
            return XSL_MEMPOOL_BACKEND;
        }
        victims = malloc(pool->len * sizeof *victims);
        selected = calloc(pool->len, 1);
        if (!victims || !selected) {
            free(victims); free(selected); xsl_block_delta_free(delta);
            return XSL_MEMPOOL_BACKEND;
        }
        while (freed < excess) {
            size_t best = SIZE_MAX;
            for (size_t i = 0; i < pool->len; ++i) {
                Entry *e = &pool->entries[i];
                if (selected[i] || (U128)e->fee * (len ? len : 1) >=
                                   (U128)(xsl_block_fees(delta)) * (e->size ? e->size : 1))
                    continue;
                if (best == SIZE_MAX || victim_before(e, &pool->entries[best])) best = i;
            }
            if (best == SIZE_MAX) {
                free(victims); free(selected); xsl_block_delta_free(delta);
                return XSL_MEMPOOL_FULL;
            }
            selected[best] = 1;
            victims[victim_count++] = best;
            freed = freed > SIZE_MAX - pool->entries[best].size ? SIZE_MAX :
                    freed + pool->entries[best].size;
        }
    }

    size_t remaining_inputs = pool->input_count;
    for (size_t i = 0; i < victim_count; ++i)
        remaining_inputs -= pool->entries[victims[i]].input_count;
    if (input_count > SIZE_MAX - remaining_inputs ||
        !reserve(pool, pool->len - victim_count + 1, remaining_inputs + input_count)) {
        free(victims); free(selected); xsl_block_delta_free(delta);
        return XSL_MEMPOOL_BACKEND;
    }

    uint8_t *copy = malloc(len);
    XslOutPoint *owned_inputs = input_count ?
        malloc(input_count * sizeof *owned_inputs) : NULL;
    if (!copy || (input_count && !owned_inputs)) {
        free(copy); free(owned_inputs); free(victims); free(selected);
        xsl_block_delta_free(delta);
        return XSL_MEMPOOL_BACKEND;
    }
    memcpy(copy, bytes, len);
    if (input_count) memcpy(owned_inputs, inputs, input_count * sizeof *owned_inputs);

    for (size_t i = 1; i < victim_count; ++i) {
        size_t value = victims[i], j = i;
        while (j && victims[j - 1] < value) {
            victims[j] = victims[j - 1];
            --j;
        }
        victims[j] = value;
    }
    for (size_t i = 0; i < victim_count; ++i)
        remove_index(pool, victims[i]);
    Entry *e = &pool->entries[pool->len];
    memset(e, 0, sizeof *e);
    memcpy(e->txid, ids->txid, 32); memcpy(e->wtxid, ids->wtxid, 32);
    e->bytes = copy; e->size = len; e->fee = xsl_block_fees(delta);
    e->received_at = now; e->inputs = owned_inputs; e->input_count = input_count;
    e->delta = delta;
    ++pool->len; pool->bytes += len; pool->input_count += input_count;
    rebuild_indexes(pool);
    free(victims); free(selected);
    *out_fee = e->fee;
    return XSL_MEMPOOL_ACCEPTED;
}

XslMempoolStatus xsl_mempool_add(XslMempool *pool, const uint8_t *bytes, size_t len,
                                 uint64_t height, uint64_t now, XslUtxoLookup lookup,
                                 void *utxo_ctx, XslVerifySignature verify, void *sig_ctx,
                                 XslBlockStatus *validation, XslHash out_id, uint64_t *out_fee)
{
    if (validation) *validation = XSL_BLOCK_BACKEND;
    if (!pool || !bytes || !len || !height || !lookup || !out_id || !out_fee)
        return XSL_MEMPOOL_BACKEND;
    if (len > pool->max_bytes) return XSL_MEMPOOL_FULL;

    XslTxIds ids;
    if (xsl_tx_ids(bytes, len, &ids) != XSL_WIRE_OK) {
        if (validation) *validation = XSL_BLOCK_WIRE;
        return XSL_MEMPOOL_INVALID;
    }
    memcpy(out_id, ids.txid, 32);
    size_t known = find_tx(pool, ids.txid);
    if (known != SIZE_MAX) {
        Entry *e = &pool->entries[known];
        if (memcmp(ids.wtxid, e->wtxid, 32) == 0) {
            *out_fee = e->fee;
            if (validation) *validation = XSL_BLOCK_OK;
            return XSL_MEMPOOL_ALREADY_KNOWN;
        }
        for (size_t i = 0; i < e->alternate_count; ++i) {
            if (memcmp(ids.wtxid, e->alternate[i], 32) == 0) {
                *out_fee = e->fee;
                if (validation) *validation = XSL_BLOCK_OK;
                return XSL_MEMPOOL_ALREADY_KNOWN;
            }
        }
        if (e->alternate_count >= ALT_WITNESS_LIMIT) return XSL_MEMPOOL_INVALID;
    }

    XslOutPoint inputs[XSL_MAX_TX_IO];
    XslOutput outputs[XSL_MAX_TX_IO];
    XslWireAuth auth[XSL_MAX_TX_IO];
    XslTxFields fields = {inputs, outputs, auth};
    XslTxWire tx;
    if (xsl_read_tx_fields(bytes, len, &fields, &tx) != XSL_WIRE_OK) {
        if (validation) *validation = XSL_BLOCK_WIRE;
        return XSL_MEMPOOL_INVALID;
    }
    if (known == SIZE_MAX) {
        for (size_t i = 0; i < tx.input_count; ++i) {
            if (find_input(pool, &inputs[i]) != SIZE_MAX) return XSL_MEMPOOL_CONFLICT;
        }
    }
    XslBlockDelta *delta = NULL;
    XslBlockStatus status = xsl_validate_mempool_tx(pool->network, bytes, len, height,
        lookup, utxo_ctx, verify, sig_ctx, &delta);
    if (validation) *validation = status;
    if (status != XSL_BLOCK_OK) return status == XSL_BLOCK_BACKEND ?
        XSL_MEMPOOL_BACKEND : XSL_MEMPOOL_INVALID;

    if (known != SIZE_MAX) {
        Entry *e = &pool->entries[known];
        memcpy(e->alternate[e->alternate_count++], ids.wtxid, 32);
        *out_fee = e->fee;
        xsl_block_delta_free(delta);
        return XSL_MEMPOOL_ALREADY_KNOWN;
    }

    return insert_verified(pool, &ids, bytes, len, inputs, tx.input_count, delta, now, out_fee);
}

static int expired(const XslMempool *pool, const Entry *entry, uint64_t now)
{
    return now >= entry->received_at && now - entry->received_at >= pool->ttl;
}

int xsl_mempool_prune(XslMempool *pool, uint64_t now, uint64_t next_height,
                      XslUtxoLookup lookup, void *view, size_t *removed)
{
    *removed = 0;
    if (!pool || !pool->len) return 1;

    unsigned char *invalid = NULL;
    if (lookup) {
        const XslNetworkParams *params = xsl_network_params(pool->network);
        if (!params) return 0;
        invalid = calloc(pool->len, 1);
        if (!invalid) return 0;
        /* Validate the entire plan before altering indexes. A storage error
         * means we don't know whether the prior contents are still valid. */
        for (size_t i = 0; i < pool->len; ++i) {
            const Entry *e = &pool->entries[i];
            if (expired(pool, e, now)) { invalid[i] = 1; continue; }
            size_t count;
            const XslUtxo *spent = xsl_block_spent(e->delta, &count);
            int valid = xsl_spent_inputs_current(spent, count, next_height,
                                                 params->coinbase_maturity, lookup, view);
            if (valid < 0) { free(invalid); return 0; }
            invalid[i] = !valid;
        }
    }

    size_t kept = 0;
    for (size_t i = 0; i < pool->len; ++i) {
        Entry *e = &pool->entries[i];
        if (invalid ? invalid[i] : expired(pool, e, now)) {
            pool->bytes -= e->size;
            entry_clear(e);
        } else {
            if (kept != i) {
                pool->entries[kept] = *e;
                memset(e, 0, sizeof *e);
            }
            ++kept;
        }
    }
    free(invalid);
    *removed = pool->len - kept;
    if (*removed) {
        pool->len = kept;
        rebuild_indexes(pool);
    }
    return 1;
}

size_t xsl_mempool_prune_expired(XslMempool *pool, uint64_t now)
{
    size_t removed;
    (void)xsl_mempool_prune(pool, now, 0, NULL, NULL, &removed);
    return removed;
}

int xsl_mempool_remove(XslMempool *pool, const XslHash id)
{
    if (!pool || !id) return 0;
    size_t i = find_tx(pool, id);
    if (i == SIZE_MAX) return 0;
    remove_index(pool, i);
    return 1;
}

int xsl_mempool_remove_spender(XslMempool *pool, const XslOutPoint *point)
{
    if (!pool || !point) return 0;
    size_t i = find_input(pool, point);
    if (i == SIZE_MAX) return 0;
    remove_index(pool, i);
    return 1;
}

size_t xsl_mempool_count(const XslMempool *pool) { return pool ? pool->len : 0; }
size_t xsl_mempool_bytes(const XslMempool *pool) { return pool ? pool->bytes : 0; }

int xsl_mempool_get(const XslMempool *pool, size_t index, XslMempoolTx *out)
{
    if (!pool || !out || index >= pool->len) return 0;
    const Entry *e = &pool->entries[index];
    memcpy(out->txid, e->txid, 32); memcpy(out->wtxid, e->wtxid, 32);
    out->bytes = e->bytes; out->size = e->size; out->fee = e->fee;
    out->received_at = e->received_at; out->delta = e->delta;
    return 1;
}

void xsl_mempool_snapshot_clear(XslMempoolSnapshot *snapshot)
{
    free(snapshot->raw);
    free(snapshot->spent);
    *snapshot = (XslMempoolSnapshot){0};
}

int xsl_mempool_snapshot(const XslMempool *pool, const XslHash txid, uint64_t now,
                         XslMempoolSnapshot *out)
{
    *out = (XslMempoolSnapshot){0};
    size_t index = find_tx(pool, txid);
    if (index == SIZE_MAX) return 0;
    const Entry *entry = &pool->entries[index];
    if (expired(pool, entry, now)) return 0;
    size_t count;
    const XslUtxo *spent = xsl_block_spent(entry->delta, &count);
    out->raw = malloc(entry->size);
    out->spent = count ? malloc(count * sizeof *spent) : NULL;
    if (!out->raw || (count && !out->spent)) {
        xsl_mempool_snapshot_clear(out);
        return -1;
    }
    memcpy(out->raw, entry->bytes, entry->size);
    if (count) memcpy(out->spent, spent, count * sizeof *spent);
    out->size = entry->size;
    out->spent_count = count;
    out->fee = entry->fee;
    return 1;
}

struct XslMempoolPreflight {
    uint8_t *bytes;
    size_t size;
    XslTxIds ids;
    XslTxCheck *check;
    XslBlockDelta *verified;
};

void xsl_mempool_preflight_free(XslMempoolPreflight *preflight)
{
    if (!preflight) return;
    xsl_tx_check_free(preflight->check);
    xsl_block_delta_free(preflight->verified);
    free(preflight->bytes);
    free(preflight);
}

XslMempoolStatus xsl_mempool_preflight(XslNetwork net, const uint8_t *bytes, size_t size,
                                       uint64_t next_height, XslUtxoLookup lookup, void *ctx,
                                       XslBlockStatus *validation, XslMempoolPreflight **out)
{
    *out = NULL;
    *validation = XSL_BLOCK_BACKEND;
    if (size > XSL_MAX_TRANSACTION_BYTES) {
        *validation = XSL_BLOCK_SIZE;
        return XSL_MEMPOOL_INVALID;
    }
    XslMempoolPreflight *p = calloc(1, sizeof *p);
    if (!p) return XSL_MEMPOOL_BACKEND;
    XslMempoolStatus status = XSL_MEMPOOL_BACKEND;
    if (!(p->bytes = malloc(size ? size : 1))) goto fail;
    memcpy(p->bytes, bytes, size);
    p->size = size;
    if (xsl_tx_ids(p->bytes, size, &p->ids) != XSL_WIRE_OK) {
        *validation = XSL_BLOCK_WIRE;
        status = XSL_MEMPOOL_INVALID;
        goto fail;
    }
    *validation = xsl_tx_check_prepare(net, p->bytes, size, next_height, lookup, ctx, &p->check);
    if (*validation == XSL_BLOCK_OK) { *out = p; return XSL_MEMPOOL_ACCEPTED; }
    if (*validation != XSL_BLOCK_BACKEND) status = XSL_MEMPOOL_INVALID;
fail:
    xsl_mempool_preflight_free(p);
    return status;
}

XslMempoolStatus xsl_mempool_verify(XslMempoolPreflight *p, XslVerifySignature verify,
                                    void *ctx, XslBlockStatus *validation)
{
    if (!p->verified) *validation = xsl_tx_check_verify(p->check, verify, ctx, &p->verified);
    else *validation = XSL_BLOCK_OK;
    return *validation == XSL_BLOCK_OK ? XSL_MEMPOOL_ACCEPTED :
           *validation == XSL_BLOCK_BACKEND ? XSL_MEMPOOL_BACKEND : XSL_MEMPOOL_INVALID;
}

XslMempoolStatus xsl_mempool_commit(XslMempool *pool, XslMempoolPreflight *p,
                                    uint64_t now, XslBlockStatus *validation,
                                    XslHash out_id, uint64_t *out_fee)
{
    *validation = XSL_BLOCK_BACKEND;
    if (!p->verified) return XSL_MEMPOOL_BACKEND;
    *validation = XSL_BLOCK_OK;
    memcpy(out_id, p->ids.txid, XSL_HASH_SIZE);
    size_t known = find_tx(pool, p->ids.txid);
    if (known != SIZE_MAX) {
        Entry *e = &pool->entries[known];
        *out_fee = e->fee;
        if (!memcmp(e->wtxid, p->ids.wtxid, XSL_HASH_SIZE)) return XSL_MEMPOOL_ALREADY_KNOWN;
        for (size_t i = 0; i < e->alternate_count; ++i)
            if (!memcmp(e->alternate[i], p->ids.wtxid, XSL_HASH_SIZE))
                return XSL_MEMPOOL_ALREADY_KNOWN;
        if (e->alternate_count == ALT_WITNESS_LIMIT) {
            *validation = XSL_BLOCK_POLICY;
            return XSL_MEMPOOL_INVALID;
        }
        memcpy(e->alternate[e->alternate_count++], p->ids.wtxid, XSL_HASH_SIZE);
        return XSL_MEMPOOL_ALREADY_KNOWN;
    }
    size_t count;
    const XslUtxo *spent = xsl_block_spent(p->verified, &count);
    XslOutPoint inputs[XSL_MAX_TX_IO];
    for (size_t i = 0; i < count; ++i) {
        inputs[i] = spent[i].point;
        if (find_input(pool, &inputs[i]) != SIZE_MAX) return XSL_MEMPOOL_CONFLICT;
    }
    if (p->size > pool->max_bytes) return XSL_MEMPOOL_FULL;
    XslBlockDelta *delta = p->verified;
    p->verified = NULL;
    return insert_verified(pool, &p->ids, p->bytes, p->size, inputs, count, delta, now, out_fee);
}

static int current_entry(const XslMempool *pool, const Entry *entry, uint64_t now,
                         uint64_t next_height, uint8_t maturity, XslUtxoLookup lookup, void *view,
                         size_t *spent_count)
{
    if (expired(pool, entry, now)) return 0;
    const XslUtxo *spent = xsl_block_spent(entry->delta, spent_count);
    return xsl_spent_inputs_current(spent, *spent_count, next_height, maturity, lookup, view);
}

int xsl_mempool_visit_outputs(const XslMempool *pool, uint64_t now, uint64_t next_height,
                              XslUtxoLookup lookup, void *view,
                              XslMempoolOutputVisitor visit, void *context)
{
    const XslNetworkParams *params = xsl_network_params(pool->network);
    if (!params) return 0;
    for (size_t i = 0; i < pool->len; ++i) {
        const Entry *entry = &pool->entries[i];
        size_t spent_count;
        int valid = current_entry(pool, entry, now, next_height, params->coinbase_maturity,
                                  lookup, view, &spent_count);
        if (valid < 0) return 0;
        if (!valid) continue;
        size_t count;
        const XslUtxo *outputs = xsl_block_created(entry->delta, &count);
        for (size_t j = 0; j < count; ++j) visit(context, outputs[j].output.address_hash);
    }
    return 1;
}

static int compare_entries_by_txid(const void *a, const void *b)
{
    const Entry *const *left = a, *const *right = b;
    return memcmp((*left)->txid, (*right)->txid, XSL_HASH_SIZE);
}

int xsl_mempool_visit_history(const XslMempool *pool, uint64_t now, uint64_t next_height,
                              XslUtxoLookup lookup, void *view,
                              XslMempoolHistoryVisitor visit, void *context)
{
    const XslNetworkParams *params = xsl_network_params(pool->network);
    if (!params) return 0;
    if (!pool->len) return 1;
    if (pool->len > SIZE_MAX / sizeof(Entry *)) return 0;
    const Entry **entries = malloc(pool->len * sizeof *entries);
    if (!entries) return 0;
    for (size_t i = 0; i < pool->len; ++i) entries[i] = &pool->entries[i];
    qsort(entries, pool->len, sizeof *entries, compare_entries_by_txid);
    int ok = 1;
    for (size_t i = 0; i < pool->len; ++i) {
        const Entry *e = entries[i];
        size_t n;
        int valid = current_entry(pool, e, now, next_height, params->coinbase_maturity, lookup, view, &n);
        if (valid < 0) { ok = 0; break; }
        if (!valid) continue;
        const XslUtxo *spent = xsl_block_spent(e->delta, &n);
        int action = visit(context, e->bytes, e->size, spent, n);
        if (action <= 0) { ok = action == 0; break; }
    }
    free(entries);
    return ok;
}

int xsl_mempool_summarize(const XslMempool *pool, uint64_t now, uint64_t next_height,
                          XslUtxoLookup lookup, void *view, XslMempoolSummary **rows,
                          size_t *count, size_t *bytes)
{
    if (rows) *rows = NULL;
    *count = *bytes = 0;
    const XslNetworkParams *params = xsl_network_params(pool->network);
    if (!params) return 0;
    XslMempoolSummary *summaries = NULL;
    if (rows && pool->len) {
        if (pool->len > SIZE_MAX / sizeof *summaries) return 0;
        summaries = malloc(pool->len * sizeof *summaries);
        if (!summaries) return 0;
    }
    size_t n = 0, total = 0;
    for (size_t i = 0; i < pool->len; ++i) {
        const Entry *e = &pool->entries[i];
        size_t spent_count;
        int valid = current_entry(pool, e, now, next_height, params->coinbase_maturity,
                                  lookup, view, &spent_count);
        if (valid < 0) { free(summaries); return 0; }
        if (!valid) continue;
        if (summaries) {
            XslMempoolSummary *summary = &summaries[n];
            memcpy(summary->txid, e->txid, XSL_HASH_SIZE);
            summary->fee = e->fee;
            summary->bytes = e->size;
            summary->inputs = spent_count;
            (void)xsl_block_created(e->delta, &summary->outputs);
        }
        ++n;
        total += e->size;
    }
    *count = n;
    *bytes = total;
    if (rows) *rows = summaries;
    return 1;
}
