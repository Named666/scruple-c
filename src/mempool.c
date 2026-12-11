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

enum { ALT_WITNESS_LIMIT = 2, SUPERSEDED_MAX = 8192 };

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

typedef struct {
    XslDsProofSummary warning;
    XslUtxo *spent;
    size_t spent_count;
} StoredProof;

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
    XslHash *superseded;
    size_t superseded_count, superseded_next;
    StoredProof *proofs;
    size_t proof_count;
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
    free(pool->superseded);
    for (size_t i = 0; i < pool->proof_count; ++i) free(pool->proofs[i].spent);
    free(pool->proofs);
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

typedef struct {
    uint8_t *remove;
    size_t bytes, inputs, removals;
} InsertPlan;

/* Plan exactly once, without mutation, before accepting a replacement or
 * emitting alerts for invalid owner signatures. */
static XslMempoolStatus plan_insert(const XslMempool *pool, size_t len, uint64_t fee,
                                     const size_t *replaced, size_t replaced_count, InsertPlan *plan)
{
    __extension__ typedef unsigned __int128 U128;
    uint8_t *remove = NULL;
    size_t remaining = pool->bytes, remaining_inputs = pool->input_count;
    size_t removals = replaced_count;
    for (size_t i = 0; i < replaced_count; ++i) {
        remaining -= pool->entries[replaced[i]].size;
        remaining_inputs -= pool->entries[replaced[i]].input_count;
    }
    if (len > pool->max_bytes) return XSL_MEMPOOL_FULL;
    if (replaced_count || remaining > pool->max_bytes - len) {
        remove = calloc(pool->len, 1);
        if (!remove) return XSL_MEMPOOL_BACKEND;
        for (size_t i = 0; i < replaced_count; ++i) remove[replaced[i]] = 1;
        while (remaining > pool->max_bytes - len) {
            size_t best = SIZE_MAX;
            for (size_t i = 0; i < pool->len; ++i) {
                Entry *e = &pool->entries[i];
                if (remove[i] || (U128)e->fee * len >= (U128)fee * e->size) continue;
                if (best == SIZE_MAX || victim_before(e, &pool->entries[best])) best = i;
            }
            if (best == SIZE_MAX) { free(remove); return XSL_MEMPOOL_FULL; }
            remove[best] = 1;
            remaining -= pool->entries[best].size;
            remaining_inputs -= pool->entries[best].input_count;
            ++removals;
        }
    }
    *plan = (InsertPlan){remove, remaining, remaining_inputs, removals};
    return XSL_MEMPOOL_ACCEPTED;
}

/* Own the plan and verified delta on every return. Replaced entries and
 * capacity victims are removed only once all allocations succeed. */
static XslMempoolStatus apply_insert(XslMempool *pool, const XslTxIds *ids,
                                     const uint8_t *bytes, size_t len,
                                     const XslOutPoint *inputs, size_t input_count,
                                     XslBlockDelta *delta, uint64_t now, uint64_t *out_fee,
                                     InsertPlan plan)
{
    uint8_t *remove = plan.remove, *copy;
    XslOutPoint *owned_inputs;
    size_t remaining = plan.bytes, remaining_inputs = plan.inputs, removals = plan.removals;
    copy = malloc(len);
    owned_inputs = input_count ? malloc(input_count * sizeof *owned_inputs) : NULL;
    if (!copy || (input_count && !owned_inputs) || input_count > SIZE_MAX - remaining_inputs ||
        !reserve(pool, pool->len - removals + 1, remaining_inputs + input_count)) goto fail;
    memcpy(copy, bytes, len);
    if (input_count) memcpy(owned_inputs, inputs, input_count * sizeof *owned_inputs);

    size_t kept = 0;
    for (size_t i = 0; i < pool->len; ++i) {
        Entry *e = &pool->entries[i];
        if (remove && remove[i]) entry_clear(e);
        else {
            if (kept != i) {
                pool->entries[kept] = *e;
                memset(e, 0, sizeof *e);
            }
            ++kept;
        }
    }
    Entry *e = &pool->entries[kept];
    *e = (Entry){.bytes = copy, .size = len, .fee = xsl_block_fees(delta), .received_at = now,
                 .inputs = owned_inputs, .input_count = input_count, .delta = delta};
    memcpy(e->txid, ids->txid, XSL_HASH_SIZE);
    memcpy(e->wtxid, ids->wtxid, XSL_HASH_SIZE);
    pool->len = kept + 1;
    pool->bytes = remaining + len;
    pool->input_count = remaining_inputs + input_count;
    rebuild_indexes(pool);
    free(remove);
    *out_fee = e->fee;
    return XSL_MEMPOOL_ACCEPTED;

fail:
    free(remove);
    free(copy);
    free(owned_inputs);
    xsl_block_delta_free(delta);
    return XSL_MEMPOOL_BACKEND;
}

static XslMempoolStatus insert_verified(XslMempool *pool, const XslTxIds *ids,
                                        const uint8_t *bytes, size_t len,
                                        const XslOutPoint *inputs, size_t input_count,
                                        XslBlockDelta *delta, uint64_t now, uint64_t *out_fee)
{
    InsertPlan plan;
    XslMempoolStatus status = plan_insert(pool, len, xsl_block_fees(delta), NULL, 0, &plan);
    if (status != XSL_MEMPOOL_ACCEPTED) {
        xsl_block_delta_free(delta);
        return status;
    }
    return apply_insert(pool, ids, bytes, len, inputs, input_count, delta, now, out_fee, plan);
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

static int is_superseded(const XslMempool *pool, const XslHash txid)
{
    for (size_t i = 0; i < pool->superseded_count; ++i)
        if (!memcmp(pool->superseded[i], txid, XSL_HASH_SIZE)) return 1;
    return 0;
}

static void remember_superseded(XslMempool *pool, const XslHash txid)
{
    if (is_superseded(pool, txid)) return;
    memcpy(pool->superseded[pool->superseded_next], txid, XSL_HASH_SIZE);
    pool->superseded_next = (pool->superseded_next + 1) % SUPERSEDED_MAX;
    if (pool->superseded_count < SUPERSEDED_MAX) ++pool->superseded_count;
}

static int expired(const XslMempool *pool, const Entry *entry, uint64_t now)
{
    return now >= entry->received_at && now - entry->received_at >= pool->ttl;
}

int xsl_mempool_prune(XslMempool *pool, uint64_t now, uint64_t next_height,
                      XslUtxoLookup lookup, void *view, size_t *removed)
{
    *removed = 0;
    if (!pool || (!pool->len && !pool->proof_count)) return 1;

    uint8_t stale_proof[XSL_MAX_DSPROOFS];
    if (lookup && pool->proof_count) {
        const XslNetworkParams *params = xsl_network_params(pool->network);
        if (!params) return 0;
        for (size_t i = 0; i < pool->proof_count; ++i) {
            const StoredProof *proof = &pool->proofs[i];
            int state = xsl_spent_inputs_current(proof->spent, proof->spent_count, next_height,
                                                  params->coinbase_maturity, lookup, view);
            if (state < 0) return 0;
            stale_proof[i] = !state;
        }
    }

    unsigned char *invalid = NULL;
    if (lookup && pool->len) {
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
    if (lookup) {
        size_t save = 0;
        for (size_t i = 0; i < pool->proof_count; ++i) {
            if (stale_proof[i]) free(pool->proofs[i].spent);
            else pool->proofs[save++] = pool->proofs[i];
        }
        pool->proof_count = save;
    }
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
    out->double_spend_detected = xsl_mempool_has_dsproof(pool, txid);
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

typedef struct {
    XslHash old_txid, address;
    uint8_t version;
    int verdict;
    XslWireAuth auth;
} BumpProof;

struct XslMempoolBump {
    XslMempoolPreflight *tx;
    uint8_t *bundle;
    BumpProof proofs[XSL_MAX_RBF_SHRINK_PROOFS];
    size_t proof_count;
    int verified;
};

void xsl_mempool_bump_free(XslMempoolBump *bump)
{
    if (!bump) return;
    xsl_mempool_preflight_free(bump->tx);
    free(bump->bundle);
    free(bump);
}

XslMempoolStatus xsl_mempool_bump_prepare(XslNetwork net, const uint8_t *raw, size_t len,
                                          uint64_t height, XslUtxoLookup lookup, void *ctx,
                                          XslBlockStatus *validation, XslMempoolBump **out)
{
    *out = NULL;
    *validation = XSL_BLOCK_SIZE;
    if (len > XSL_MAX_TX_BUMP_BYTES) return XSL_MEMPOOL_INVALID;
    *validation = XSL_BLOCK_BACKEND;
    XslMempoolBump *b = calloc(1, sizeof *b);
    if (!b) return XSL_MEMPOOL_BACKEND;
    XslMempoolStatus status = XSL_MEMPOOL_BACKEND;
    b->bundle = malloc(len ? len : 1);
    if (!b->bundle) goto fail;
    if (len) memcpy(b->bundle, raw, len);
    XslTxBumpWire wire;
    if (xsl_tx_bump_inspect(b->bundle, len, &wire) != XSL_WIRE_OK) {
        *validation = XSL_BLOCK_WIRE;
        status = XSL_MEMPOOL_INVALID;
        goto fail;
    }
    status = xsl_mempool_preflight(net, b->bundle, wire.tx_len, height, lookup, ctx,
                                   validation, &b->tx);
    if (status != XSL_MEMPOOL_ACCEPTED) goto fail;
    for (size_t i = 0; i < wire.proof_count; ++i) {
        BumpProof *proof = &b->proofs[i];
        if (xsl_read_auth_fields(wire.proofs[i].auth, wire.proofs[i].auth_len,
                                 &proof->auth) != XSL_WIRE_OK) {
            *validation = XSL_BLOCK_WIRE;
            status = XSL_MEMPOOL_INVALID;
            goto fail;
        }
        proof->version = proof->auth.version;
        memcpy(proof->old_txid, wire.proofs[i].old_txid, XSL_HASH_SIZE);
        xsl_wire_auth_hash(&proof->auth, proof->address);
    }
    b->proof_count = wire.proof_count;
    *out = b;
    return XSL_MEMPOOL_ACCEPTED;
fail:
    xsl_mempool_bump_free(b);
    return status;
}

static int verify_proof(const BumpProof *proof, const XslHash new_id,
                        XslVerifySignature verify, void *ctx)
{
    const XslWireAuth *a = &proof->auth;
    XslHash digest;
    xsl_rbf_shrink_sighash(proof->old_txid, new_id, digest);
    if (!verify) return -1;
    if (a->version == 1) return verify(ctx, a->keys, digest, a->signatures);
    for (size_t i = 0; i < a->threshold; ++i) {
        const uint8_t *pair = a->signatures + i * (1 + XSL_SQISIGN_SIG_BYTES);
        int result = verify(ctx, a->keys + pair[0] * XSL_SQISIGN_KEY_BYTES, digest, pair + 1);
        if (result != 1) return result;
    }
    return 1;
}

XslMempoolStatus xsl_mempool_bump_verify(XslMempoolBump *bump, XslVerifySignature verify,
                                         void *ctx, XslBlockStatus *validation)
{
    XslMempoolStatus status = xsl_mempool_verify(bump->tx, verify, ctx, validation);
    if (status != XSL_MEMPOOL_ACCEPTED) return status;
    for (size_t i = 0; i < bump->proof_count; ++i)
        bump->proofs[i].verdict = verify_proof(&bump->proofs[i], bump->tx->ids.txid, verify, ctx);
    bump->verified = 1;
    return XSL_MEMPOOL_ACCEPTED;
}

typedef struct { XslOutput key; size_t count; } BumpOutput;

static int compare_bump_outputs(const void *a, const void *b)
{
    const XslOutput *x = &((const BumpOutput *)a)->key, *y = &((const BumpOutput *)b)->key;
    if (x->version != y->version) return x->version < y->version ? -1 : 1;
    int address = memcmp(x->address, y->address, XSL_HASH_SIZE);
    if (address) return address;
    return (x->amount > y->amount) - (x->amount < y->amount);
}

static BumpOutput bump_output(const XslUtxo *coin)
{
    BumpOutput out = {.key = {.amount = coin->output.amount, .version = coin->output.address_version},
                      .count = 1};
    memcpy(out.key.address, coin->output.address_hash, XSL_HASH_SIZE);
    return out;
}

static const BumpProof *owned_by(const XslMempoolBump *bump, const XslHash old,
                                  const XslOutput *output)
{
    for (size_t i = 0; i < bump->proof_count; ++i) {
        const BumpProof *p = &bump->proofs[i];
        if (p->version == output->version &&
            !memcmp(p->old_txid, old, XSL_HASH_SIZE) &&
            !memcmp(p->address, output->address, XSL_HASH_SIZE)) return p;
    }
    return NULL;
}

enum { BUMP_MISSING = 1, BUMP_BAD_SIG = 2, BUMP_SIG_BACKEND = 4 };
static size_t record_local_proof(XslMempool *, const XslTxIds *, const XslUtxo *,
                                  const XslBlockDelta *, XslDsProofSummary *);

static XslMempoolStatus bump_policy(const XslMempool *pool, const XslMempoolBump *bump,
                                    const size_t *replaced, size_t n, XslRbfOutcome *out,
                                    uint8_t *claims, uint8_t *errors)
{
    __extension__ typedef unsigned __int128 U128;
    const XslMempoolPreflight *tx = bump->tx;
    uint64_t fee = xsl_block_fees(tx->verified), total_old = 0;
    for (size_t i = 0; i < n; ++i) {
        const Entry *old = &pool->entries[replaced[i]];
        if ((U128)fee * old->size < ((U128)old->fee + old->size) * tx->size) {
            out->rejection = XSL_RBF_RATE;
            return XSL_MEMPOOL_INVALID;
        }
        total_old = old->fee > UINT64_MAX - total_old ? UINT64_MAX : total_old + old->fee;
    }
    if (tx->size > UINT64_MAX - total_old) out->minimum_fee = UINT64_MAX;
    else out->minimum_fee = total_old + tx->size;
    if (fee < out->minimum_fee) {
        out->fee = fee;
        out->rejection = XSL_RBF_ABSOLUTE;
        return XSL_MEMPOOL_INVALID;
    }

    /* Consume each exact output occurrence at most once across every
     * conflicted transaction, in first-conflicting-input order. */
    BumpOutput available[XSL_MAX_TX_IO];
    size_t count, distinct = 0;
    const XslUtxo *outputs = xsl_block_created(tx->verified, &count);
    for (size_t i = 0; i < count; ++i) available[i] = bump_output(&outputs[i]);
    qsort(available, count, sizeof *available, compare_bump_outputs);
    for (size_t i = 0; i < count; ++i) {
        if (distinct && !compare_bump_outputs(&available[distinct - 1], &available[i]))
            ++available[distinct - 1].count;
        else available[distinct++] = available[i];
    }
    for (size_t j = 0; j < n; ++j) {
        const Entry *old = &pool->entries[replaced[j]];
        outputs = xsl_block_created(old->delta, &count);
        for (size_t i = 0; i < count; ++i) {
            BumpOutput key = bump_output(&outputs[i]);
            BumpOutput *match = bsearch(&key, available, distinct, sizeof *available,
                                        compare_bump_outputs);
            if (match && match->count) { --match->count; continue; }
            const BumpProof *proof = owned_by(bump, old->txid, &key.key);
            if (!proof) claims[j] |= BUMP_MISSING;
            else if (proof->verdict < 0) claims[j] |= BUMP_SIG_BACKEND;
            else if (proof->verdict != 1) claims[j] |= BUMP_BAD_SIG;
        }
        *errors |= claims[j];
    }
    return XSL_MEMPOOL_ACCEPTED;
}

XslMempoolStatus xsl_mempool_bump_commit(XslMempool *pool, XslMempoolBump *bump,
                                         uint64_t now, XslRbfOutcome *out,
                                         XslDsProofSummary *alerts, size_t alert_cap)
{
    *out = (XslRbfOutcome){.validation = XSL_BLOCK_BACKEND};
    XslMempoolPreflight *tx = bump->tx;
    if (!bump->verified || !tx->verified) return XSL_MEMPOOL_BACKEND;
    out->bytes = tx->size;
    memcpy(out->txid, tx->ids.txid, XSL_HASH_SIZE);
    out->validation = XSL_BLOCK_OK;
    if (tx->size > pool->max_bytes) return XSL_MEMPOOL_FULL;
    if (find_tx(pool, out->txid) != SIZE_MAX)
        return xsl_mempool_commit(pool, tx, now, &out->validation, out->txid, &out->fee);

    size_t count, n = 0, replaced[XSL_MAX_TX_IO];
    size_t claim_at[XSL_MAX_TX_IO];
    XslOutPoint inputs[XSL_MAX_TX_IO];
    /* The verified delta's public spend list follows wire order. */
    const XslUtxo *spent = xsl_block_spent(tx->verified, &count);
    for (size_t i = 0; i < count; ++i) {
        inputs[i] = spent[i].point;
        size_t pos = find_input(pool, &inputs[i]);
        claim_at[i] = SIZE_MAX;
        if (pos == SIZE_MAX) continue;
        size_t j = 0;
        for (; j < n; ++j) if (replaced[j] == pos) break;
        claim_at[i] = j;
        if (j == n) replaced[n++] = pos;
    }
    if (!n) return xsl_mempool_commit(pool, tx, now, &out->validation, out->txid, &out->fee);
    uint8_t claims[XSL_MAX_TX_IO] = {0}, errors = 0;
    XslMempoolStatus policy = bump_policy(pool, bump, replaced, n, out, claims, &errors);
    if (policy != XSL_MEMPOOL_ACCEPTED) return policy;
    /* Rust rejects missing owner authorization before capacity planning.
     * A matched but invalid signature is actionable only after capacity. */
    uint8_t targeted = BUMP_MISSING;
    InsertPlan plan = {0};
    if (!(errors & BUMP_MISSING)) {
        policy = plan_insert(pool, tx->size, xsl_block_fees(tx->verified), replaced, n, &plan);
        if (policy != XSL_MEMPOOL_ACCEPTED) return policy;
        targeted = BUMP_BAD_SIG;
    }
    if (errors & targeted) {
        free(plan.remove);
        out->rejection = targeted == BUMP_MISSING ? XSL_RBF_OWNER : XSL_RBF_PROOF_SIGNATURE;
        if (!is_superseded(pool, tx->ids.txid)) {
            for (size_t i = 0; i < count && out->alert_count < alert_cap; ++i) {
                if (claim_at[i] != SIZE_MAX && (claims[claim_at[i]] & targeted))
                    out->alert_count += record_local_proof(pool, &tx->ids, &spent[i],
                                                           tx->verified, &alerts[out->alert_count]);
            }
        }
        return XSL_MEMPOOL_INVALID;
    }
    if (errors & BUMP_SIG_BACKEND) { free(plan.remove); return XSL_MEMPOOL_BACKEND; }

    if (!pool->superseded) {
        pool->superseded = malloc(SUPERSEDED_MAX * sizeof *pool->superseded);
        if (!pool->superseded) { free(plan.remove); return XSL_MEMPOOL_BACKEND; }
    }
    for (size_t i = 0; i < n; ++i)
        memcpy(out->replaced[i], pool->entries[replaced[i]].txid, XSL_HASH_SIZE);
    XslBlockDelta *delta = tx->verified;
    tx->verified = NULL;
    policy = apply_insert(pool, &tx->ids, tx->bytes, tx->size, inputs, count, delta,
                          now, &out->fee, plan);
    if (policy == XSL_MEMPOOL_ACCEPTED) {
        out->replaced_count = n;
        for (size_t i = 0; i < n; ++i) remember_superseded(pool, out->replaced[i]);
    }
    return policy;
}

struct XslPendingDsProof {
    XslDsProofSummary warning;
    uint8_t *bytes;
    XslTxCheck *check;
    XslBlockDelta *verified;
    XslOutPoint inputs[XSL_MAX_TX_IO];
    size_t input_count;
    int declared;
};

void xsl_mempool_dsproof_free(XslPendingDsProof *proof)
{
    if (!proof) return;
    xsl_tx_check_free(proof->check);
    xsl_block_delta_free(proof->verified);
    free(proof->bytes);
    free(proof);
}

static XslMempoolStatus prepare_proof_spend(XslNetwork network, const uint8_t *raw, size_t len,
                                             uint64_t height, XslUtxoLookup lookup, void *view,
                                             const XslDsProofWire *declared, XslPendingDsProof **out)
{
    *out = NULL;
    XslTxIds ids;
    if (len > XSL_MAX_TRANSACTION_BYTES || xsl_tx_ids(raw, len, &ids) != XSL_WIRE_OK ||
        (declared && !memcmp(declared->original_id, ids.txid, XSL_HASH_SIZE))) return XSL_MEMPOOL_INVALID;
    XslOutPoint inputs[XSL_MAX_TX_IO];
    XslTxFields fields = {.inputs = inputs};
    XslTxWire tx;
    if (xsl_read_tx_fields(raw, len, &fields, &tx) != XSL_WIRE_OK || tx.is_coinbase)
        return XSL_MEMPOOL_INVALID;
    if (declared) {
        size_t i = 0;
        for (; i < tx.input_count; ++i) if (point_equal(&declared->point, &inputs[i])) break;
        if (i == tx.input_count) return XSL_MEMPOOL_INVALID;
        XslUtxo coin;
        int live = lookup(view, &declared->point, &coin);
        if (live <= 0) return live == 0 ? XSL_MEMPOOL_ALREADY_KNOWN : XSL_MEMPOOL_BACKEND;
    }

    XslPendingDsProof *pending = calloc(1, sizeof *pending);
    if (!pending) return XSL_MEMPOOL_BACKEND;
    pending->bytes = malloc(len);
    if (!pending->bytes) { xsl_mempool_dsproof_free(pending); return XSL_MEMPOOL_BACKEND; }
    memcpy(pending->bytes, raw, len);
    memcpy(pending->inputs, inputs, tx.input_count * sizeof *inputs);
    pending->input_count = tx.input_count;
    pending->declared = declared != NULL;
    if (declared) {
        pending->warning.point = declared->point;
        memcpy(pending->warning.original_id, declared->original_id, XSL_HASH_SIZE);
    }
    memcpy(pending->warning.conflicting_id, ids.txid, XSL_HASH_SIZE);
    XslBlockStatus status = xsl_tx_check_prepare_consensus(network, pending->bytes, len,
                                                           height, lookup, view, &pending->check);
    if (status != XSL_BLOCK_OK) {
        xsl_mempool_dsproof_free(pending);
        return status == XSL_BLOCK_BACKEND ? XSL_MEMPOOL_BACKEND : XSL_MEMPOOL_INVALID;
    }
    *out = pending;
    return XSL_MEMPOOL_ACCEPTED;
}

XslMempoolStatus xsl_mempool_dsproof_prepare(XslNetwork network, const uint8_t *raw, size_t len,
                                            uint64_t height, XslUtxoLookup lookup, void *view,
                                            XslPendingDsProof **out)
{
    *out = NULL;
    XslDsProofWire proof;
    if (len > XSL_MAX_DSPROOF_BYTES || xsl_dsproof_inspect(raw, len, &proof) != XSL_WIRE_OK)
        return XSL_MEMPOOL_INVALID;
    return prepare_proof_spend(network, proof.conflicting_tx, proof.tx_len, height,
                                lookup, view, &proof, out);
}

XslMempoolStatus xsl_mempool_dsproof_prepare_tx(XslNetwork network, const uint8_t *raw, size_t len,
                                               uint64_t height, XslUtxoLookup lookup, void *view,
                                               XslPendingDsProof **out)
{
    return prepare_proof_spend(network, raw, len, height, lookup, view, NULL, out);
}

XslMempoolStatus xsl_mempool_dsproof_verify(XslPendingDsProof *pending, XslVerifySignature verify,
                                          void *ctx)
{
    if (pending->verified) return XSL_MEMPOOL_ACCEPTED;
    XslBlockStatus result = xsl_tx_check_verify(pending->check, verify, ctx, &pending->verified);
    if (result == XSL_BLOCK_OK) return XSL_MEMPOOL_ACCEPTED;
    return result == XSL_BLOCK_BACKEND ? XSL_MEMPOOL_BACKEND : XSL_MEMPOOL_INVALID;
}

static int has_proof_at(const XslMempool *pool, const XslOutPoint *point)
{
    for (size_t i = 0; i < pool->proof_count; ++i)
        if (point_equal(&pool->proofs[i].warning.point, point)) return 1;
    return 0;
}

int xsl_mempool_dsproof_wants(const XslMempool *pool, const XslPendingDsProof *pending)
{
    if (!pending->declared) return 0;
    const XslDsProofSummary *warning = &pending->warning;
    size_t spender = find_input(pool, &warning->point);
    return spender != SIZE_MAX &&
           !memcmp(pool->entries[spender].txid, warning->original_id, XSL_HASH_SIZE) &&
           !is_superseded(pool, warning->conflicting_id) && !has_proof_at(pool, &warning->point);
}

static XslMempoolStatus record_proof(XslMempool *pool, const XslDsProofSummary *warning,
                                     const XslBlockDelta *verified)
{
    size_t count;
    const XslUtxo *spent = xsl_block_spent(verified, &count);
    if (!count || count > XSL_MAX_TX_IO) return XSL_MEMPOOL_BACKEND;
    XslUtxo *copy = malloc(count * sizeof *copy);
    if (!copy) return XSL_MEMPOOL_BACKEND;
    if (!pool->proofs) {
        pool->proofs = calloc(XSL_MAX_DSPROOFS, sizeof *pool->proofs);
        if (!pool->proofs) { free(copy); return XSL_MEMPOOL_BACKEND; }
    }
    memcpy(copy, spent, count * sizeof *copy);
    if (pool->proof_count == XSL_MAX_DSPROOFS) {
        free(pool->proofs[0].spent);
        --pool->proof_count;
        memmove(pool->proofs, pool->proofs + 1, pool->proof_count * sizeof *pool->proofs);
    }
    pool->proofs[pool->proof_count++] = (StoredProof){*warning, copy, count};
    return XSL_MEMPOOL_ACCEPTED;
}

XslMempoolStatus xsl_mempool_dsproof_commit(XslMempool *pool, const XslPendingDsProof *pending)
{
    if (!pending->verified) return XSL_MEMPOOL_BACKEND;
    if (!xsl_mempool_dsproof_wants(pool, pending)) return XSL_MEMPOOL_ALREADY_KNOWN;
    return record_proof(pool, &pending->warning, pending->verified);
}

static const Entry *conflicting_entry(const XslMempool *pool, const XslOutPoint *point,
                                       const XslHash candidate)
{
    size_t owner = find_input(pool, point);
    if (owner == SIZE_MAX || !memcmp(pool->entries[owner].txid, candidate, XSL_HASH_SIZE)) return NULL;
    return &pool->entries[owner];
}

static size_t record_local_proof(XslMempool *pool, const XslTxIds *ids, const XslUtxo *spent,
                                  const XslBlockDelta *verified, XslDsProofSummary *out)
{
    const Entry *old = conflicting_entry(pool, &spent->point, ids->txid);
    if (!old || has_proof_at(pool, &spent->point)) return 0;
    XslDsProofSummary warning = {.point = spent->point};
    memcpy(warning.original_id, old->txid, XSL_HASH_SIZE);
    memcpy(warning.conflicting_id, ids->txid, XSL_HASH_SIZE);
    if (record_proof(pool, &warning, verified) != XSL_MEMPOOL_ACCEPTED) return 0;
    *out = warning;
    return 1;
}

size_t xsl_mempool_dsproof_candidates(const XslMempool *pool, const XslPendingDsProof *pending,
                                      int *conflict)
{
    *conflict = 0;
    if (pending->declared) return 0;
    const uint8_t *id = pending->warning.conflicting_id;
    int suppressed = is_superseded(pool, id);
    size_t n = 0;
    for (size_t i = 0; i < pending->input_count; ++i) {
        const XslOutPoint *point = &pending->inputs[i];
        if (!conflicting_entry(pool, point, id)) continue;
        *conflict = 1;
        if (!suppressed && !has_proof_at(pool, point)) ++n;
    }
    return n;
}

size_t xsl_mempool_dsproof_commit_local(XslMempool *pool, const XslPendingDsProof *pending,
                                        XslDsProofSummary *out, size_t cap)
{
    if (!pending->verified || pending->declared || is_superseded(pool, pending->warning.conflicting_id))
        return 0;
    XslDsProofSummary warning = pending->warning;
    size_t count = 0;
    for (size_t i = 0; count < cap && i < pending->input_count; ++i) {
        warning.point = pending->inputs[i];
        const Entry *old = conflicting_entry(pool, &warning.point, warning.conflicting_id);
        if (!old || has_proof_at(pool, &warning.point)) continue;
        memcpy(warning.original_id, old->txid, XSL_HASH_SIZE);
        if (record_proof(pool, &warning, pending->verified) != XSL_MEMPOOL_ACCEPTED) break;
        out[count++] = warning;
    }
    return count;
}

size_t xsl_mempool_dsproofs(const XslMempool *pool, XslDsProofSummary *out, size_t cap)
{
    size_t n = pool->proof_count < cap ? pool->proof_count : cap;
    for (size_t i = 0; i < n; ++i) out[i] = pool->proofs[i].warning;
    return pool->proof_count;
}

int xsl_mempool_has_dsproof(const XslMempool *pool, const XslHash txid)
{
    size_t entry = find_tx(pool, txid);
    for (size_t i = 0; i < pool->proof_count; ++i) {
        const XslDsProofSummary *proof = &pool->proofs[i].warning;
        if (!memcmp(proof->original_id, txid, XSL_HASH_SIZE) ||
            (entry != SIZE_MAX && find_input(pool, &proof->point) == entry)) return 1;
    }
    return 0;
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
