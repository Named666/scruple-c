#include "wallet_tx.h"
#include "block_internal.h"
#include "wire_internal.h"
#include "sqi_verify_ref.h"
#include "sqisign.h"

#include <stdlib.h>
#include <string.h>

enum { AUTH_BYTES = 1 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES };

typedef struct {
    XslHash hash;
    const XslWalletTxKey *key;
    int used;
} Owner;

static int compare_points(const XslOutPoint *a, const XslOutPoint *b)
{
    if (a->height != b->height) return a->height < b->height ? -1 : 1;
    if (a->tx_index != b->tx_index) return a->tx_index < b->tx_index ? -1 : 1;
    return (a->out_index > b->out_index) - (a->out_index < b->out_index);
}

static int coin_order(const void *a, const void *b)
{
    const XslUtxo *x = a, *y = b;
    return compare_points(&x->point, &y->point);
}

static int find_coin(void *opaque, const XslOutPoint *point, XslUtxo *out)
{
    const XslWalletTxPlan *plan = opaque;
    const XslUtxo search = {.point = *point};
    const XslUtxo *coin = bsearch(&search, plan->coins, plan->coin_count,
                                 sizeof *plan->coins, coin_order);
    if (!coin) return 0;
    *out = *coin;
    return 1;
}

static int output_order(const void *a, const void *b)
{
    const XslOutput *x = a, *y = b;
    if (x->version != y->version) return x->version < y->version ? -1 : 1;
    int cmp = memcmp(x->address, y->address, sizeof x->address);
    return cmp ? cmp : (x->amount > y->amount) - (x->amount < y->amount);
}

static int owner_order(const void *a, const void *b)
{
    const Owner *x = a, *y = b;
    return memcmp(x->hash, y->hash, XSL_HASH_SIZE);
}

static uint8_t *var(uint8_t *next, uint64_t value)
{
    uint8_t encoded[XSL_VARINT_MAX];
    size_t n = xsl_varint_encode(value, encoded);
    memcpy(next, encoded, n);
    return next + n;
}

static int sum(uint64_t *n, uint64_t amount)
{
    if (UINT64_MAX - *n < amount) return 0;
    *n += amount;
    return 1;
}

static XslWalletTxStatus prepare(const XslWalletTxPlan *p, Owner *owners, size_t *used)
{
    for (size_t i = 0; i < p->key_count; ++i) {
        const XslWalletTxKey *k = p->keys + i;
        if (!k->public_key || !k->secret_key) return XSL_WALLET_TX_INVALID;
        xsl_address_hash_sqisign(k->public_key, owners[i].hash);
        owners[i].key = k;
    }
    qsort(owners, p->key_count, sizeof *owners, owner_order);
    for (size_t i = 1; i < p->key_count; ++i)
        if (!owner_order(owners + i - 1, owners + i)) return XSL_WALLET_TX_OWNER;

    uint64_t total_in = 0, total_out = 0;
    for (size_t i = 0; i < p->coin_count; ++i) {
        const XslUtxo *coin = p->coins + i;
        if ((i && !coin_order(coin - 1, coin)) || !coin->output.amount ||
            !sum(&total_in, coin->output.amount)) return XSL_WALLET_TX_INVALID;
        if (coin->output.address_version != 1) return XSL_WALLET_TX_OWNER;
        Owner lookup = {0};
        memcpy(lookup.hash, coin->output.address_hash, XSL_HASH_SIZE);
        Owner *owner = bsearch(&lookup, owners, p->key_count, sizeof *owners, owner_order);
        if (!owner) return XSL_WALLET_TX_OWNER;
        if (!owner->used) { owner->used = 1; ++*used; }
    }
    for (size_t i = 0; i < p->output_count; ++i)
        if (!sum(&total_out, p->outputs[i].amount)) return XSL_WALLET_TX_INVALID;
    if (total_in < total_out || total_in - total_out != p->fee) return XSL_WALLET_TX_FEE;
    return XSL_WALLET_TX_OK;
}

static int verify_relay(void *ctx, const uint8_t *key, const XslHash digest, const uint8_t *sig)
{
    return xsl_sqi_mempool_hints(key, sig) &&
           xsl_verify_signature_reference(ctx, key, digest, sig) == 1;
}

static XslWalletTxStatus check_error(XslBlockStatus status)
{
    if (status == XSL_BLOCK_FEE) return XSL_WALLET_TX_FEE;
    if (status == XSL_BLOCK_SIGNATURE) return XSL_WALLET_TX_CRYPTO;
    if (status == XSL_BLOCK_BACKEND) return XSL_WALLET_TX_RESOURCES;
    return XSL_WALLET_TX_POLICY;
}

static size_t write_body(const XslWalletTxPlan *p, uint8_t *raw)
{
    uint8_t *at = raw;
    *at++ = 0;
    at = var(at, p->coin_count);
    for (size_t i = 0; i < p->coin_count; ++i) {
        const XslOutPoint *point = &p->coins[i].point;
        at = var(at, point->height);
        at = var(at, point->tx_index);
        at = var(at, point->out_index);
    }
    at = var(at, p->output_count);
    for (size_t i = 0; i < p->output_count; ++i) {
        const XslOutput *o = p->outputs + i;
        *at++ = o->version;
        memcpy(at, o->address, XSL_HASH_SIZE);
        at = var(at + XSL_HASH_SIZE, o->amount);
    }
    return (size_t)(at - raw);
}

XslWalletTxStatus xsl_wallet_sign_tx(const XslWalletTxPlan *requested, XslWalletSignedTx *out)
{
    if (!out) return XSL_WALLET_TX_INVALID;
    *out = (XslWalletSignedTx){0};
    if (!requested || !requested->coins || !requested->outputs || !requested->keys ||
        !requested->coin_count || requested->coin_count > XSL_MAX_TX_IO ||
        !requested->output_count || requested->output_count > XSL_MAX_TX_IO ||
        !requested->key_count || requested->key_count > XSL_MAX_TX_IO ||
        !requested->next_height || (unsigned)requested->network > XSL_DEVNET)
        return XSL_WALLET_TX_INVALID;

    XslWalletTxPlan p = *requested;
    XslUtxo *coins = malloc(p.coin_count * sizeof *coins);
    XslOutput *outputs = malloc(p.output_count * sizeof *outputs);
    Owner *owners = calloc(p.key_count, sizeof *owners);
    XslSpentOutput *spent = malloc(p.coin_count * sizeof *spent);
    uint8_t *raw = NULL;
    XslTxCheck *check = NULL;
    XslBlockDelta *delta = NULL;
    XslWalletTxStatus result = XSL_WALLET_TX_RESOURCES;
    if (!coins || !outputs || !owners || !spent) goto done;
    memcpy(coins, p.coins, p.coin_count * sizeof *coins);
    memcpy(outputs, p.outputs, p.output_count * sizeof *outputs);
    p.coins = coins;
    p.outputs = outputs;
    qsort(coins, p.coin_count, sizeof *coins, coin_order);
    qsort(outputs, p.output_count, sizeof *outputs, output_order);

    size_t used = 0;
    result = prepare(&p, owners, &used);
    if (result != XSL_WALLET_TX_OK) goto done;
    const size_t body_cap = 1 + 2 * XSL_VARINT_MAX + p.coin_count * 3 * XSL_VARINT_MAX
                          + p.output_count * (1 + XSL_HASH_SIZE + XSL_VARINT_MAX);
    raw = malloc(body_cap + XSL_VARINT_MAX + used * AUTH_BYTES);
    if (!raw) { result = XSL_WALLET_TX_RESOURCES; goto done; }
    size_t body_len = write_body(&p, raw);
    uint8_t *auth = var(raw + body_len, used), *end = auth;
    for (size_t i = 0; i < p.key_count; ++i) if (owners[i].used) {
        *end++ = 1;
        memcpy(end, owners[i].key->public_key, XSL_SQISIGN_KEY_BYTES);
        end += XSL_SQISIGN_KEY_BYTES;
        memset(end, 0, XSL_SQISIGN_SIG_BYTES);
        end += XSL_SQISIGN_SIG_BYTES;
    }
    size_t size = (size_t)(end - raw);
    /* Enforce amount, owner, chain state and relay policy before signing.
     * Release the preflight snapshot before replacing placeholder witnesses. */
    XslBlockStatus block = xsl_tx_check_prepare(p.network, raw, size, p.next_height, find_coin, &p, &check);
    if (block != XSL_BLOCK_OK) { result = check_error(block); goto done; }
    xsl_tx_check_free(check);
    check = NULL;

    for (size_t i = 0; i < p.coin_count; ++i) spent[i] = coins[i].output;
    XslWalletSignedTx signed_tx = {.size = size};
    xsl_wire_spend_sighash(raw, body_len, spent, p.coin_count, signed_tx.sighash);
    uint8_t *sig = auth + 1 + XSL_SQISIGN_KEY_BYTES;
    for (size_t i = 0; i < p.key_count; ++i) if (owners[i].used) {
        if (!xsl_sqi_sign(owners[i].key->secret_key, signed_tx.sighash, XSL_HASH_SIZE, sig)) {
            result = XSL_WALLET_TX_CRYPTO;
            goto done;
        }
        /* Avoid advancing beyond the allocated span after the last signature. */
        --used;
        if (used) sig += AUTH_BYTES;
    }
    block = xsl_validate_mempool_tx(p.network, raw, size, p.next_height, find_coin, &p,
                                    verify_relay, NULL, &delta);
    if (block != XSL_BLOCK_OK) { result = check_error(block); goto done; }
    if (xsl_tx_ids(raw, size, &signed_tx.ids) != XSL_WIRE_OK) {
        result = XSL_WALLET_TX_INVALID;
        goto done;
    }
    signed_tx.raw = raw;
    raw = NULL;
    *out = signed_tx;
    result = XSL_WALLET_TX_OK;
done:
    xsl_block_delta_free(delta);
    xsl_tx_check_free(check);
    free(spent);
    free(owners);
    free(outputs);
    free(coins);
    free(raw);
    return result;
}

void xsl_wallet_signed_tx_free(XslWalletSignedTx *tx)
{
    if (!tx) return;
    free(tx->raw);
    *tx = (XslWalletSignedTx){0};
}
