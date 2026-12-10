#include "block_internal.h"
#include "network_internal.h"
#include "wire_internal.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    XslUtxo *items;
    size_t len, cap;
} Coins;

struct XslBlockDelta {
    Coins spent, created;
    uint64_t fees;
};

typedef struct { uint8_t version; XslHash hash; } Owner;
typedef struct {
    const uint8_t *key, *signature;
    XslHash digest;
} SigJob;

struct XslTxCheck {
    uint64_t height, coinbase_amount;
    uint8_t maturity;
    size_t tx_index;
    XslBlockStatus status;
    XslUtxoLookup lookup;
    void *utxo_ctx;
    XslBlockDelta *delta;
    XslHash *ids;
    SigJob *jobs;
    size_t jobs_len, jobs_cap;
    /* Single reusable workspace; these arrays do not scale with block tx count. */
    XslOutPoint inputs[XSL_MAX_TX_IO];
    XslOutput outputs[XSL_MAX_TX_IO];
    XslWireAuth auth[XSL_MAX_TX_IO];
    XslSpentOutput spent[XSL_MAX_TX_IO];
    Owner owners[XSL_MAX_TX_IO];
};
typedef XslTxCheck Check;

static int point_cmp(const XslOutPoint *p, const XslOutPoint *q)
{
    if (p->height != q->height) return p->height < q->height ? -1 : 1;
    if (p->tx_index != q->tx_index) return p->tx_index < q->tx_index ? -1 : 1;
    if (p->out_index != q->out_index) return p->out_index < q->out_index ? -1 : 1;
    return 0;
}

static int owner_cmp(const void *a, const void *b)
{
    const Owner *p = a, *q = b;
    if (p->version != q->version) return p->version < q->version ? -1 : 1;
    return memcmp(p->hash, q->hash, XSL_HASH_SIZE);
}

static int output_cmp(const XslOutput *p, const XslOutput *q)
{
    if (p->version != q->version) return p->version < q->version ? -1 : 1;
    int c = memcmp(p->address, q->address, XSL_HASH_SIZE);
    if (c) return c;
    return (p->amount > q->amount) - (p->amount < q->amount);
}

static int coin_cmp(const void *a, const void *b)
{
    const XslUtxo *p = a, *q = b;
    return point_cmp(&p->point, &q->point);
}

static int id_cmp(const void *a, const void *b)
{
    return memcmp(a, b, XSL_HASH_SIZE);
}

static int add_amount(uint64_t *sum, uint64_t n)
{
    if (n > UINT64_MAX - *sum) return 0;
    *sum += n;
    return 1;
}

/* Caller requests one extra element only after used == cap. */
static void *enlarge(void *items, size_t *cap, size_t width)
{
    if (*cap > SIZE_MAX / 2) return NULL;
    size_t next = *cap ? *cap * 2 : 16;
    if (next > SIZE_MAX / width) return NULL;
    void *p = realloc(items, next * width);
    if (p) *cap = next;
    return p;
}

static int append_coin(Coins *list, const XslUtxo *coin)
{
    if (list->len == list->cap) {
        XslUtxo *p = enlarge(list->items, &list->cap, sizeof *p);
        if (!p) return 0;
        list->items = p;
    }
    list->items[list->len++] = *coin;
    return 1;
}

static int append_job(Check *c, const uint8_t *key, const uint8_t *sig, const XslHash digest)
{
    if (c->jobs_len == c->jobs_cap) {
        SigJob *p = enlarge(c->jobs, &c->jobs_cap, sizeof *p);
        if (!p) return 0;
        c->jobs = p;
    }
    SigJob *job = &c->jobs[c->jobs_len++];
    job->key = key;
    job->signature = sig;
    memcpy(job->digest, digest, XSL_HASH_SIZE);
    return 1;
}

static XslBlockStatus resolve_spend(Check *c, const XslTxWire *tx, uint64_t total_out)
{
    uint64_t total_in = 0;
    for (size_t i = 0; i < tx->input_count; ++i) {
        const XslOutPoint *point = &c->inputs[i];
        if (i && point_cmp(&c->inputs[i-1], point) >= 0) return XSL_BLOCK_TX_RULE;
        if (point->height >= c->height) return XSL_BLOCK_SPENT;
        if (!c->lookup) return XSL_BLOCK_BACKEND;
        XslUtxo coin;
        int found = c->lookup(c->utxo_ctx, point, &coin);
        if (found < 0) return XSL_BLOCK_BACKEND;
        if (!found) return XSL_BLOCK_SPENT;
        if (found != 1) return XSL_BLOCK_BACKEND;
        uint64_t maturity = point->height > UINT64_MAX - c->maturity ?
                            UINT64_MAX : point->height + c->maturity;
        if (coin.coinbase && c->height < maturity) return XSL_BLOCK_SPENT;
        if ((coin.output.address_version != 1 && coin.output.address_version != 2) ||
            !add_amount(&total_in, coin.output.amount)) return XSL_BLOCK_TX_RULE;
        coin.point = *point;
        c->spent[i] = coin.output;
        c->owners[i].version = coin.output.address_version;
        memcpy(c->owners[i].hash, coin.output.address_hash, XSL_HASH_SIZE);
        if (!append_coin(&c->delta->spent, &coin)) return XSL_BLOCK_BACKEND;
    }
    if (total_in < total_out || !add_amount(&c->delta->fees, total_in - total_out))
        return XSL_BLOCK_TX_RULE;

    qsort(c->owners, tx->input_count, sizeof c->owners[0], owner_cmp);
    size_t i = 0;
    for (size_t a = 0; a < tx->auth_count; ++a) {
        Owner actual = {c->auth[a].version, {0}};
        xsl_wire_auth_hash(&c->auth[a], actual.hash);
        if (i == tx->input_count || owner_cmp(&actual, &c->owners[i]) != 0) return XSL_BLOCK_TX_RULE;
        do { ++i; } while (i < tx->input_count && owner_cmp(&actual, &c->owners[i]) == 0);
    }
    return i == tx->input_count ? XSL_BLOCK_OK : XSL_BLOCK_TX_RULE;
}

static XslBlockStatus stage_tx(Check *c, const uint8_t *data, size_t len)
{
    XslTxFields fields = {c->inputs, c->outputs, c->auth};
    XslTxWire tx;
    if (xsl_read_tx_fields(data, len, &fields, &tx) != XSL_WIRE_OK) return XSL_BLOCK_WIRE;
    int coinbase = c->tx_index == 0;
    if (tx.is_coinbase != coinbase || (coinbase && tx.height != c->height))
        return XSL_BLOCK_COINBASE;
    if (!coinbase && (len > XSL_MAX_TRANSACTION_BYTES || !tx.input_count ||
                      !tx.auth_count || tx.auth_count > tx.input_count)) return XSL_BLOCK_TX_RULE;

    uint64_t total_out = 0;
    if (!tx.output_count) return coinbase ? XSL_BLOCK_COINBASE : XSL_BLOCK_TX_RULE;
    for (size_t i = 0; i < tx.output_count; ++i) {
        const XslOutput *o = &c->outputs[i];
        if ((o->version != 1 && o->version != 2) || o->amount < 1 ||
            !add_amount(&total_out, o->amount) ||
            (!coinbase && i && output_cmp(&c->outputs[i-1], o) > 0))
            return coinbase ? XSL_BLOCK_COINBASE : XSL_BLOCK_TX_RULE;
    }

    if (coinbase) c->coinbase_amount = total_out;
    else {
        XslBlockStatus status = resolve_spend(c, &tx, total_out);
        if (status != XSL_BLOCK_OK) return status;
        XslHash digest;
        xsl_wire_spend_sighash(data, tx.body_len, c->spent, tx.input_count, digest);
        for (size_t i = 0; i < tx.auth_count; ++i) {
            const XslWireAuth *a = &c->auth[i];
            if (a->version == 1) {
                if (!append_job(c, a->keys, a->signatures, digest)) return XSL_BLOCK_BACKEND;
            } else {
                for (size_t j = 0; j < a->threshold; ++j) {
                    const uint8_t *pair = a->signatures + j * (1 + XSL_SQISIGN_SIG_BYTES);
                    const uint8_t *key = a->keys + pair[0] * XSL_SQISIGN_KEY_BYTES;
                    if (!append_job(c, key, pair + 1, digest)) return XSL_BLOCK_BACKEND;
                }
            }
        }
    }

    xsl_wire_txid(data, tx.body_len, c->ids[c->tx_index]);
    for (size_t i = 0; i < tx.output_count; ++i) {
        XslUtxo coin = {0};
        coin.point = (XslOutPoint){c->height, (uint32_t)c->tx_index, (uint32_t)i};
        coin.coinbase = coinbase;
        memcpy(coin.output.creating_txid, c->ids[c->tx_index], XSL_HASH_SIZE);
        memcpy(coin.output.address_hash, c->outputs[i].address, XSL_HASH_SIZE);
        coin.output.address_version = c->outputs[i].version;
        coin.output.amount = c->outputs[i].amount;
        if (!append_coin(&c->delta->created, &coin)) return XSL_BLOCK_BACKEND;
    }
    return XSL_BLOCK_OK;
}

static void visit(void *ctx, const uint8_t *data, size_t body_len, size_t len)
{
    Check *c = ctx;
    (void)body_len;
    if (c->status == XSL_BLOCK_OK) c->status = stage_tx(c, data, len);
    ++c->tx_index;
}

static XslBlockStatus verify_jobs(Check *c, XslVerifySignature verify, void *sig_ctx)
{
    if (c->jobs_len && !verify) return XSL_BLOCK_BACKEND;
    for (size_t i = 0; i < c->jobs_len; ++i) {
        const SigJob *j = &c->jobs[i];
        int ok = verify(sig_ctx, j->key, j->digest, j->signature);
        if (ok < 0) return XSL_BLOCK_BACKEND;
        if (ok != 1) return XSL_BLOCK_SIGNATURE;
    }
    return XSL_BLOCK_OK;
}

static XslBlockStatus finish(Check *c, XslVerifySignature verify, void *sig_ctx)
{
    if (c->status != XSL_BLOCK_OK) return c->status;
    qsort(c->ids, c->tx_index, sizeof c->ids[0], id_cmp);
    for (size_t i = 1; i < c->tx_index; ++i)
        if (id_cmp(c->ids[i-1], c->ids[i]) == 0) return XSL_BLOCK_DUPLICATE_TX;

    Coins *spent = &c->delta->spent;
    if (spent->len > 1) {
        qsort(spent->items, spent->len, sizeof spent->items[0], coin_cmp);
        for (size_t i = 1; i < spent->len; ++i)
            if (coin_cmp(&spent->items[i-1], &spent->items[i]) == 0) return XSL_BLOCK_SPENT;
    }
    uint64_t reward = XSL_BLOCK_SUBSIDY;
    if (!add_amount(&reward, c->delta->fees) || c->coinbase_amount > reward)
        return XSL_BLOCK_COINBASE;
    return verify_jobs(c, verify, sig_ctx);
}

static XslBlockStatus committed_body(const uint8_t *data, size_t len, const XslHash expected,
                                     XslBlockWire *block, int *ambiguous)
{
    if (!data || !expected) return XSL_BLOCK_BACKEND;
    if (len > XSL_MAX_BLOCK_BYTES) return XSL_BLOCK_SIZE;
    XslHash root, id;
    if (xsl_block_summary_checked(data, len, block, root, ambiguous) != XSL_WIRE_OK)
        return XSL_BLOCK_WIRE;
    xsl_header_id(&block->header, id);
    if (memcmp(id, expected, XSL_HASH_SIZE)) return XSL_BLOCK_HEADER;
    if (memcmp(root, block->header.merkle_root, XSL_HASH_SIZE)) return XSL_BLOCK_MERKLE;
    return block->tx_count ? XSL_BLOCK_OK : XSL_BLOCK_COINBASE;
}

typedef struct { XslHash *out; size_t used; } IdList;

static void collect_id(void *ctx, const uint8_t *data, size_t body_len, size_t wire_len)
{
    (void)wire_len;
    IdList *list = ctx;
    xsl_wire_txid(data, body_len, list->out[list->used++]);
}

XslBlockStatus xsl_check_block_body_commitment(const uint8_t *data, size_t len, const XslHash id)
{
    XslBlockWire block;
    XslBlockStatus result = committed_body(data, len, id, &block, NULL);
    if (result != XSL_BLOCK_OK) return result;
    IdList list = {malloc(block.tx_count * sizeof *list.out), 0};
    if (!list.out) return XSL_BLOCK_BACKEND;
    if (xsl_scan_block(data, len, &block, collect_id, &list) != XSL_WIRE_OK) result = XSL_BLOCK_WIRE;
    else {
        qsort(list.out, list.used, sizeof *list.out, id_cmp);
        for (size_t i = 1; i < list.used; ++i) {
            if (id_cmp(list.out[i - 1], list.out[i]) == 0) {
                result = XSL_BLOCK_DUPLICATE_TX;
                break;
            }
        }
    }
    free(list.out);
    return result;
}

void xsl_tx_check_free(XslTxCheck *check)
{
    if (!check) return;
    xsl_block_delta_free(check->delta);
    free(check->ids);
    free(check->jobs);
    free(check);
}

static XslBlockStatus prepare_spend(XslNetwork network, const uint8_t *data, size_t len,
                                    uint64_t next_height, XslUtxoLookup lookup, void *utxo_ctx,
                                    XslTxCheck **out, int relay_policy)
{
    if (!out) return XSL_BLOCK_BACKEND;
    *out = NULL;
    if (!data || !lookup || !next_height) return XSL_BLOCK_BACKEND;
    if (len > XSL_MAX_TRANSACTION_BYTES) return XSL_BLOCK_SIZE;
    const XslNetworkParams *params = xsl_network_params(network);
    if (!params) return XSL_BLOCK_BACKEND;

    Check *c = calloc(1, sizeof *c);
    if (!c) return XSL_BLOCK_BACKEND;
    c->height = next_height;
    c->maturity = params->coinbase_maturity;
    c->lookup = lookup;
    c->utxo_ctx = utxo_ctx;
    c->tx_index = 1; /* Reserve transaction index zero for the block coinbase. */
    c->delta = calloc(1, sizeof *c->delta);
    c->ids = calloc(2, sizeof *c->ids);
    XslBlockStatus status = XSL_BLOCK_BACKEND;
    if (c->delta && c->ids) {
        status = stage_tx(c, data, len);
        if (status == XSL_BLOCK_OK && relay_policy) {
            XslTxFields fields = {c->inputs, c->outputs, c->auth};
            XslTxWire tx;
            if (xsl_read_tx_fields(data, len, &fields, &tx) != XSL_WIRE_OK)
                status = XSL_BLOCK_WIRE;
            else if (tx.output_count > 64)
                status = XSL_BLOCK_POLICY;
            else {
                for (size_t i = 0; i < tx.output_count; ++i) {
                    if (c->outputs[i].amount < UINT64_C(5000)) {
                        status = XSL_BLOCK_POLICY;
                        break;
                    }
                }
            }
        }
        if (status == XSL_BLOCK_OK && relay_policy) {
            const uint64_t min_fee = (uint64_t)len; /* Rust MIN_RELAY_FEE_PER_BYTE is 1. */
            if (c->delta->fees < min_fee) status = XSL_BLOCK_FEE;
        }
    }
    if (status == XSL_BLOCK_OK) *out = c;
    else xsl_tx_check_free(c);
    return status;
}

XslBlockStatus xsl_tx_check_prepare(XslNetwork net, const uint8_t *bytes, size_t len,
                                    uint64_t next_height, XslUtxoLookup lookup, void *ctx,
                                    XslTxCheck **out)
{
    return prepare_spend(net, bytes, len, next_height, lookup, ctx, out, 1);
}

XslBlockStatus xsl_tx_check_prepare_consensus(XslNetwork net, const uint8_t *bytes, size_t len,
                                              uint64_t next_height, XslUtxoLookup lookup, void *ctx,
                                              XslTxCheck **out)
{
    return prepare_spend(net, bytes, len, next_height, lookup, ctx, out, 0);
}

XslBlockStatus xsl_tx_check_verify(XslTxCheck *check, XslVerifySignature verify, void *ctx,
                                   XslBlockDelta **out)
{
    *out = NULL;
    if (!check || !check->delta) return XSL_BLOCK_BACKEND;
    XslBlockStatus status = verify_jobs(check, verify, ctx);
    if (status == XSL_BLOCK_OK) {
        *out = check->delta;
        check->delta = NULL;
    }
    return status;
}

XslBlockStatus xsl_validate_mempool_tx(XslNetwork network, const uint8_t *data, size_t len,
                                      uint64_t next_height, XslUtxoLookup lookup, void *utxo_ctx,
                                      XslVerifySignature verify, void *sig_ctx, XslBlockDelta **out)
{
    if (!out) return XSL_BLOCK_BACKEND;
    *out = NULL;
    XslTxCheck *check;
    XslBlockStatus status = xsl_tx_check_prepare(network, data, len, next_height, lookup,
                                                 utxo_ctx, &check);
    if (status == XSL_BLOCK_OK) status = xsl_tx_check_verify(check, verify, sig_ctx, out);
    xsl_tx_check_free(check);
    return status;
}

XslBlockStatus xsl_validate_block_body_checked(XslNetwork network, const uint8_t *data,
                                      size_t len, const XslHash accepted_id, uint64_t height,
                                      XslUtxoLookup lookup, void *utxo_ctx,
                                      XslVerifySignature verify, void *sig_ctx,
                                      XslBlockDelta **out, int *conclusive_failure)
{
    /* Make failure atomic for callers: no stale delta may escape a rejected block. */
    if (!out) return XSL_BLOCK_BACKEND;
    *out = NULL;
    if (conclusive_failure) *conclusive_failure = 0;
    if (!data || !accepted_id) return XSL_BLOCK_BACKEND;
    if (!height) return XSL_BLOCK_COINBASE;
    if (len > XSL_MAX_BLOCK_BYTES) return XSL_BLOCK_SIZE;
    const XslNetworkParams *params = xsl_network_params(network);
    if (!params) return XSL_BLOCK_BACKEND;
    XslBlockWire block;
    int ambiguous;
    XslBlockStatus commitment = committed_body(data, len, accepted_id, &block, &ambiguous);
    if (commitment != XSL_BLOCK_OK) {
        if (commitment == XSL_BLOCK_COINBASE && conclusive_failure) *conclusive_failure = 1;
        return commitment;
    }

    Check *c = malloc(sizeof *c);
    if (!c) return XSL_BLOCK_BACKEND;
    *c = (Check){0};
    c->height = height;
    c->maturity = params->coinbase_maturity;
    c->lookup = lookup;
    c->utxo_ctx = utxo_ctx;
    c->delta = malloc(sizeof *c->delta);
    if (c->delta) *c->delta = (XslBlockDelta){0};
    c->ids = malloc(block.tx_count * sizeof *c->ids);
    XslBlockStatus status = XSL_BLOCK_BACKEND;
    if (c->delta && c->ids) {
        if (xsl_scan_block(data, len, &block, visit, c) != XSL_WIRE_OK) status = XSL_BLOCK_WIRE;
        else status = finish(c, verify, sig_ctx);
    }
    if (status == XSL_BLOCK_OK) *out = c->delta;
    else xsl_block_delta_free(c->delta);
    free(c->ids);
    free(c->jobs);
    free(c);
    if (conclusive_failure && !ambiguous)
        *conclusive_failure = status == XSL_BLOCK_COINBASE || status == XSL_BLOCK_TX_RULE ||
            status == XSL_BLOCK_DUPLICATE_TX || status == XSL_BLOCK_SPENT || status == XSL_BLOCK_SIGNATURE;
    return status;
}

XslBlockStatus xsl_validate_block_body(XslNetwork network, const uint8_t *data,
                                      size_t len, const XslHash id, uint64_t height,
                                      XslUtxoLookup lookup, void *utxo_ctx,
                                      XslVerifySignature verify, void *sig_ctx,
                                      XslBlockDelta **out)
{
    return xsl_validate_block_body_checked(network, data, len, id, height, lookup, utxo_ctx,
                                            verify, sig_ctx, out, NULL);
}

const XslUtxo *xsl_block_spent(const XslBlockDelta *d, size_t *count)
{
    *count = d->spent.len;
    return d->spent.items;
}

const XslUtxo *xsl_block_created(const XslBlockDelta *d, size_t *count)
{
    *count = d->created.len;
    return d->created.items;
}

uint64_t xsl_block_fees(const XslBlockDelta *d) { return d->fees; }

void xsl_block_delta_free(XslBlockDelta *d)
{
    if (!d) return;
    free(d->spent.items);
    free(d->created.items);
    free(d);
}

int xsl_spent_inputs_current(const XslUtxo *spent, size_t count, uint64_t next_height,
                             uint8_t maturity, XslUtxoLookup utxo, void *view)
{
    if (!count) return 0;
    for (size_t i = 0; i < count; ++i) {
        XslUtxo current;
        const XslUtxo *old = &spent[i];
        int rc = utxo(view, &old->point, &current);
        if (rc < 0) return -1;
        if (!rc || old->coinbase != current.coinbase ||
            old->output.amount != current.output.amount ||
            old->output.address_version != current.output.address_version ||
            memcmp(old->output.address_hash, current.output.address_hash, XSL_HASH_SIZE) ||
            memcmp(old->output.creating_txid, current.output.creating_txid, XSL_HASH_SIZE))
            return 0;
        uint64_t eligible = old->point.height > UINT64_MAX - maturity ?
                            UINT64_MAX : old->point.height + maturity;
        if (current.coinbase && next_height < eligible) return 0;
    }
    return 1;
}

