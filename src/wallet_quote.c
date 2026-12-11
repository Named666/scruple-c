#include "wallet_quote.h"

#include <stdlib.h>
#include <string.h>

enum { DUST = 5000, MAX_ROWS = 250000, ADJUSTMENTS = 4,
       MARGINAL_INPUT_BYTES = 5, AUTH_BYTES = 1 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES };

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
    size_t count, input_bytes, signers;
} Plan;

static XslWalletQuoteStatus tally(Plan *plan, const XslUtxo *coin)
{
    if (UINT64_MAX - plan->total < coin->output.amount) return XSL_WALLET_QUOTE_OVERFLOW;
    if (plan->count == XSL_MAX_TX_IO) return XSL_WALLET_QUOTE_SIZE;
    ++plan->count;
    plan->total += coin->output.amount;
    plan->input_bytes += varsize(coin->point.height) + varsize(coin->point.tx_index) +
                         varsize(coin->point.out_index);
    return XSL_WALLET_QUOTE_OK;
}

static XslWalletQuoteStatus prepare(const XslUtxo **coins, size_t n, Plan *plan)
{
    qsort(coins, n, sizeof *coins, point_order);
    size_t count = 0;
    for (size_t i = 0; i < n; ++i) {
        const XslUtxo *coin = coins[i];
        if (count && !compare_point(&coins[count - 1]->point, &coin->point)) continue;
        if (count == XSL_MAX_TX_IO) return XSL_WALLET_QUOTE_SIZE;
        if (coin->output.address_version != 1 || !coin->output.amount)
            return XSL_WALLET_QUOTE_INVALID;
        XslWalletQuoteStatus status = tally(plan, coin);
        if (status != XSL_WALLET_QUOTE_OK) return status;
        coins[count++] = coin;
    }
    qsort(coins, count, sizeof *coins, signer_order);
    plan->signers = 1;
    for (size_t i = 1; i < count; ++i)
        if (signer_order(coins + i - 1, coins + i)) ++plan->signers;
    return XSL_WALLET_QUOTE_OK;
}

static size_t size_for(const Plan *p, uint64_t send, uint64_t change)
{
    size_t body = 1 + varsize(p->count) + p->input_bytes +
                  1 /* output count */ + 1 + XSL_HASH_SIZE + varsize(send);
    size_t bytes = body + varsize(p->signers) + p->signers * AUTH_BYTES;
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

static int valid_request(const XslUtxo *coins, size_t count, uint8_t version, const uint64_t *amount)
{
    return coins && count && count <= MAX_ROWS && (version == 1 || version == 2) &&
           (!amount || *amount >= DUST);
}

XslWalletQuoteStatus xsl_wallet_quote(const XslUtxo *coins, size_t count,
                                    uint8_t recipient_version, const uint64_t *amount,
                                    uint64_t fee_rate, uint64_t fee_override, XslWalletQuote *out)
{
    if (!out || !valid_request(coins, count, recipient_version, amount))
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

typedef struct { size_t next, end; uint64_t cost; } Group;

static int amount_order(const void *a, const void *b)
{
    const XslUtxo *x = *(const XslUtxo *const *)a, *y = *(const XslUtxo *const *)b;
    uint64_t xa = x->output.amount, ya = y->output.amount;
    return xa == ya ? compare_point(&x->point, &y->point) : (xa > ya ? -1 : 1);
}

static int group_order(const void *a, const void *b)
{
    int signer = signer_order(a, b);
    return signer ? signer : amount_order(a, b);
}

static uint64_t sat_add(uint64_t a, uint64_t b) { return UINT64_MAX - a < b ? UINT64_MAX : a + b; }
static uint64_t sat_mul(uint64_t a, uint64_t b) { return a && UINT64_MAX / a < b ? UINT64_MAX : a * b; }

static size_t eligible(const XslUtxo **refs, size_t n, uint64_t same)
{
    qsort(refs, n, sizeof *refs, point_order);
    size_t keep = 0;
    const XslUtxo *prev = NULL;
    for (size_t i = 0; i < n; ++i) {
        const XslUtxo *coin = refs[i];
        if (prev && !compare_point(&prev->point, &coin->point)) continue;
        prev = coin;
        if (coin->output.address_version == 1 && coin->output.amount > same)
            refs[keep++] = coin;
    }
    return keep;
}

static size_t economical(const XslUtxo **refs, size_t n, uint64_t same, uint64_t witness,
                         Group *groups, size_t *ngroups)
{
    qsort(refs, n, sizeof *refs, group_order);
    size_t keep = 0;
    for (size_t at = 0, end; at < n; at = end) {
        uint64_t total = refs[at]->output.amount;
        for (end = at + 1; end < n && !signer_order(refs + at, refs + end); ++end)
            total = sat_add(total, refs[end]->output.amount);
        size_t count = end - at;
        if (total <= sat_add(witness, sat_mul(count, same))) continue;
        if (groups) groups[*ngroups] = (Group){keep, keep + count, sat_add(same, witness)};
        ++*ngroups;
        memmove(refs + keep, refs + at, count * sizeof *refs);
        keep += count;
    }
    return keep;
}

/* Compare amount - cost as signed magnitude, without a signed overflow or
 * a compiler-specific integer wider than 64 bits. */
static int richer(const Group *ga, const Group *gb, const XslUtxo *const *refs)
{
    const XslUtxo *a = refs[ga->next], *b = refs[gb->next];
    uint64_t av = a->output.amount, bv = b->output.amount;
    int aneg = av < ga->cost, bneg = bv < gb->cost;
    if (aneg != bneg) return !aneg;
    uint64_t amag = aneg ? ga->cost - av : av - ga->cost;
    uint64_t bmag = bneg ? gb->cost - bv : bv - gb->cost;
    if (amag != bmag) return aneg ? amag < bmag : amag > bmag;
    return amount_order(&a, &b) < 0;
}

static void sink(Group *heap, size_t n, size_t root, const XslUtxo *const *refs)
{
    for (size_t child = 2 * root + 1; child < n; child = 2 * root + 1) {
        if (child + 1 < n && richer(heap + child + 1, heap + child, refs)) ++child;
        if (!richer(heap + child, heap + root, refs)) break;
        Group old = heap[root];
        heap[root] = heap[child];
        heap[child] = old;
        root = child;
    }
}

static XslWalletQuoteStatus pick(Plan *plan, const XslUtxo *coins, const XslUtxo *const *refs,
                                Group *heap, size_t n, uint64_t same, uint64_t amount,
                                size_t *indices, XslWalletQuote *out)
{
    for (size_t i = n / 2; i; --i) sink(heap, n, i - 1, refs);
    while (n) {
        Group *best = heap;
        const XslUtxo *coin = refs[best->next++];
        if (best->cost > same) ++plan->signers;
        XslWalletQuoteStatus status = tally(plan, coin);
        if (status != XSL_WALLET_QUOTE_OK) return status;
        indices[plan->count - 1] = (size_t)(coin - coins);
        if (plan->total >= amount) {
            status = fixed(plan, amount, out);
            if (status != XSL_WALLET_QUOTE_INSUFFICIENT) return status;
        }

        /* Only the head of a group can win. After its first pick, the
         * witness is paid: all remaining inputs use the same marginal fee. */
        if (best->next == best->end) heap[0] = heap[--n];
        else best->cost = same;
        if (n) sink(heap, n, 0, refs);
    }
    return XSL_WALLET_QUOTE_INSUFFICIENT;
}

static XslWalletQuoteStatus select_all(Plan *plan, const XslUtxo *coins, const XslUtxo **refs,
                                      size_t count, size_t *indices, XslWalletQuote *quote)
{
    if (count > XSL_MAX_TX_IO) return XSL_WALLET_QUOTE_SIZE;
    qsort(refs, count, sizeof *refs, amount_order);
    for (size_t i = 0; i < count; ++i) {
        XslWalletQuoteStatus status = tally(plan, refs[i]);
        if (status != XSL_WALLET_QUOTE_OK) return status;
        indices[i] = (size_t)(refs[i] - coins);
    }
    return sweep(plan, quote);
}

XslWalletQuoteStatus xsl_wallet_select(const XslUtxo *coins, size_t count,
                                     uint8_t recipient_version, const uint64_t *amount,
                                     uint64_t fee_rate, uint64_t fee_override,
                                     size_t *selected, XslWalletQuote *out)
{
    if (!selected || !out || !valid_request(coins, count, recipient_version, amount))
        return XSL_WALLET_QUOTE_INVALID;
    const XslUtxo **refs = malloc(count * sizeof *refs);
    Group *groups = amount ? malloc(count * sizeof *groups) : NULL;
    if (!refs || (amount && !groups)) {
        free(groups);
        free(refs);
        return XSL_WALLET_QUOTE_RESOURCES;
    }

    for (size_t i = 0; i < count; ++i) refs[i] = coins + i;
    Plan plan = {.rate = fee_rate ? fee_rate : 1, .override = fee_override};
    const uint64_t same = sat_mul(MARGINAL_INPUT_BYTES, plan.rate);
    size_t ngroups = 0, indices[XSL_MAX_TX_IO];
    XslWalletQuote quote = {0};
    count = eligible(refs, count, same);
    count = economical(refs, count, same, sat_mul(AUTH_BYTES, plan.rate), groups, &ngroups);
    XslWalletQuoteStatus result = XSL_WALLET_QUOTE_INSUFFICIENT;
    if (count && amount) {
        result = pick(&plan, coins, refs, groups, ngroups, same, *amount, indices, &quote);
    } else if (count) {
        plan.signers = ngroups;
        result = select_all(&plan, coins, refs, count, indices, &quote);
    }
    free(groups);
    free(refs);
    if (result == XSL_WALLET_QUOTE_OK) {
        memcpy(selected, indices, quote.inputs * sizeof *selected);
        *out = quote;
    }
    return result;
}
