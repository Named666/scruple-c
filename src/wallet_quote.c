#include "wallet_quote.h"

#include <stdlib.h>
#include <string.h>

enum { DUST = 5000, MAX_ROWS = 250000, ADJUSTMENTS = 4,
       AUTH_BYTES = 1 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES };

static size_t varsize(uint64_t n)
{
    uint8_t bytes[XSL_VARINT_MAX];
    return xsl_varint_encode(n, bytes);
}

static int compare_point(const XslOutPoint *a, const XslOutPoint *b)
{
    if (a->height != b->height) return a->height < b->height ? -1 : 1;
    if (a->tx_index != b->tx_index) return a->tx_index < b->tx_index ? -1 : 1;
    return (a->out_index > b->out_index) - (a->out_index < b->out_index);
}

static int point_order(const void *a, const void *b)
{
    const XslUtxo *x = *(const XslUtxo *const *)a, *y = *(const XslUtxo *const *)b;
    int point = compare_point(&x->point, &y->point);
    /* Both pointers refer to the caller's same array. */
    return point ? point : (x > y) - (x < y);
}

static int signer_order(const void *a, const void *b)
{
    const XslUtxo *x = *(const XslUtxo *const *)a, *y = *(const XslUtxo *const *)b;
    return memcmp(x->output.address_hash, y->output.address_hash, XSL_HASH_SIZE);
}

typedef struct {
    uint64_t total, rate, override;
    size_t count, base_bytes;
} Plan;

static XslWalletQuoteStatus prepare(const XslUtxo **coins, size_t n, Plan *plan)
{
    qsort(coins, n, sizeof *coins, point_order);
    size_t count = 0, input_bytes = 0;
    for (size_t i = 0; i < n; ++i) {
        const XslUtxo *coin = coins[i];
        if (count && !compare_point(&coins[count - 1]->point, &coin->point)) continue;
        if (count == XSL_MAX_TX_IO) return XSL_WALLET_QUOTE_SIZE;
        if (coin->output.address_version != 1 || !coin->output.amount)
            return XSL_WALLET_QUOTE_INVALID;
        if (UINT64_MAX - plan->total < coin->output.amount) return XSL_WALLET_QUOTE_OVERFLOW;
        plan->total += coin->output.amount;
        input_bytes += varsize(coin->point.height) + varsize(coin->point.tx_index) +
                       varsize(coin->point.out_index);
        coins[count++] = coin;
    }
    qsort(coins, count, sizeof *coins, signer_order);
    size_t signers = 1;
    for (size_t i = 1; i < count; ++i)
        if (signer_order(coins + i - 1, coins + i)) ++signers;
    plan->count = count;
    plan->base_bytes = 1 + varsize(count) + input_bytes + varsize(signers) + signers * AUTH_BYTES;
    return XSL_WALLET_QUOTE_OK;
}

static size_t size_for(const Plan *p, uint64_t send, uint64_t change)
{
    size_t bytes = p->base_bytes + 1 /* output count */ + 1 + XSL_HASH_SIZE + varsize(send);
    if (change) bytes += 1 + XSL_HASH_SIZE + varsize(change);
    return bytes;
}

static int required(const Plan *p, size_t bytes, uint64_t *out)
{
    if (UINT64_MAX / bytes < p->rate) return 0;
    uint64_t fee = bytes * p->rate;
    *out = fee < p->override ? p->override : fee;
    return 1;
}

static XslWalletQuoteStatus sweep(const Plan *p, XslWalletQuote *quote)
{
    uint64_t guess = p->total;
    for (unsigned i = 0; i < ADJUSTMENTS; ++i) {
        size_t bytes = size_for(p, guess, 0);
        if (bytes > XSL_MAX_TRANSACTION_BYTES) return XSL_WALLET_QUOTE_SIZE;
        uint64_t fee;
        if (!required(p, bytes, &fee)) return XSL_WALLET_QUOTE_OVERFLOW;
        if (p->total <= fee) return XSL_WALLET_QUOTE_INSUFFICIENT;
        uint64_t send = p->total - fee;
        size_t actual = size_for(p, send, 0);
        if (actual > bytes) break;
        *quote = (XslWalletQuote){actual, p->count, 1, fee, send, 0, 0};
        if (actual == bytes) break;
        guess = send;
    }
    return quote->send >= DUST ? XSL_WALLET_QUOTE_OK : XSL_WALLET_QUOTE_INSUFFICIENT;
}

static XslWalletQuoteStatus fixed(const Plan *p, uint64_t amount, XslWalletQuote *quote)
{
    int size_blocked = 0;
    uint64_t guess = p->total > amount ? p->total - amount : 0;
    for (unsigned i = 0; guess && i < ADJUSTMENTS; ++i) {
        size_t bytes = size_for(p, amount, guess);
        if (bytes > XSL_MAX_TRANSACTION_BYTES) { size_blocked = 1; break; }
        uint64_t fee;
        if (!required(p, bytes, &fee) || UINT64_MAX - amount < fee)
            return XSL_WALLET_QUOTE_OVERFLOW;
        if (p->total < amount + fee) break;
        uint64_t change = p->total - amount - fee;
        if (change < DUST) break;
        size_t actual = size_for(p, amount, change);
        if (actual > bytes) break;
        *quote = (XslWalletQuote){actual, p->count, 2, fee, amount, change, 0};
        if (actual == bytes) break;
        guess = change;
    }
    if (quote->outputs) return XSL_WALLET_QUOTE_OK;

    size_t bytes = size_for(p, amount, 0);
    if (bytes > XSL_MAX_TRANSACTION_BYTES) return XSL_WALLET_QUOTE_SIZE;
    uint64_t fee;
    if (!required(p, bytes, &fee) || UINT64_MAX - amount < fee)
        return XSL_WALLET_QUOTE_OVERFLOW;
    if (p->total < amount + fee) return XSL_WALLET_QUOTE_INSUFFICIENT;
    uint64_t total_fee = p->total - amount, absorbed = total_fee - fee;
    if (size_blocked && absorbed >= DUST) return XSL_WALLET_QUOTE_SIZE;
    *quote = (XslWalletQuote){bytes, p->count, 1, total_fee, amount, 0, absorbed};
    return XSL_WALLET_QUOTE_OK;
}

XslWalletQuoteStatus xsl_wallet_quote(const XslUtxo *coins, size_t count,
                                    uint8_t recipient_version, const uint64_t *amount,
                                    uint64_t fee_rate, uint64_t fee_override, XslWalletQuote *out)
{
    if (!coins || !count || count > MAX_ROWS || !out ||
        (recipient_version != 1 && recipient_version != 2) || (amount && *amount < DUST))
        return XSL_WALLET_QUOTE_INVALID;
    const XslUtxo **refs = malloc(count * sizeof *refs);
    if (!refs) return XSL_WALLET_QUOTE_RESOURCES;
    for (size_t i = 0; i < count; ++i) refs[i] = coins + i;
    Plan plan = {.rate = fee_rate ? fee_rate : 1, .override = fee_override};
    XslWalletQuoteStatus status = prepare(refs, count, &plan);
    free(refs);
    if (status != XSL_WALLET_QUOTE_OK) return status;
    XslWalletQuote quote = {0};
    status = amount ? fixed(&plan, *amount, &quote) : sweep(&plan, &quote);
    if (status == XSL_WALLET_QUOTE_OK) *out = quote;
    return status;
}
