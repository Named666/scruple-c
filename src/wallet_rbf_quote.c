#include "wallet_rbf_quote.h"

#include <stdlib.h>
#include <string.h>

enum { DUST = 5000, STANDARD_OUTPUT_MAX = 64, AUTH_BYTES = 1 + XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES };

XslWalletQuoteStatus xsl_wallet_rbf_fee(uint64_t old, size_t old_bytes, size_t bytes,
                                       uint64_t rate, uint64_t *required)
{
    if (!required || !old_bytes || !bytes || old_bytes > XSL_MAX_TRANSACTION_BYTES)
        return XSL_WALLET_QUOTE_INVALID;
    if (bytes > XSL_MAX_TRANSACTION_BYTES) return XSL_WALLET_QUOTE_SIZE;
    if (!rate) rate = 1;
    if (rate > UINT64_MAX / bytes || old > UINT64_MAX - bytes)
        return XSL_WALLET_QUOTE_OVERFLOW;
    const uint64_t by_rate = rate * bytes, by_abs = old + bytes;
    /* Compute ceil(old*bytes/old_bytes) + bytes without overflowing the
     * intermediate product. Both byte counts have consensus bounds. */
    const uint64_t whole = old / old_bytes, remainder = (old % old_bytes) * (uint64_t)bytes;
    const uint64_t increment = (uint64_t)bytes + remainder / old_bytes + (remainder % old_bytes != 0);
    if (whole > (UINT64_MAX - increment) / bytes) return XSL_WALLET_QUOTE_OVERFLOW;
    const uint64_t by_old_rate = whole * bytes + increment;
    uint64_t floor = by_rate > by_abs ? by_rate : by_abs;
    *required = floor > by_old_rate ? floor : by_old_rate;
    return XSL_WALLET_QUOTE_OK;
}

static size_t varsize(uint64_t value)
{
    uint8_t encoded[XSL_VARINT_MAX];
    return xsl_varint_encode(value, encoded);
}

static size_t input_and_auth_size(const XslOutPoint *inputs, size_t count, size_t signers)
{
    size_t base = 1 + varsize(count) + varsize(signers) + AUTH_BYTES * signers;
    for (size_t i = 0; i < count; ++i)
        base += varsize(inputs[i].height) + varsize(inputs[i].tx_index) + varsize(inputs[i].out_index);
    return base;
}

XslWalletQuoteStatus xsl_wallet_rbf_shrink_quote(const XslOutPoint *inputs, size_t input_count,
    size_t signers, const XslOutput *outputs, size_t output_count, size_t change_index,
    uint64_t input_value, size_t old_bytes, uint64_t rate, XslWalletQuote *out)
{
    if (!inputs || !outputs || !out || !input_count || !signers || signers > input_count ||
        !output_count || change_index >= output_count)
        return XSL_WALLET_QUOTE_INVALID;
    if (input_count > XSL_MAX_TX_IO || output_count > XSL_MAX_TX_IO || old_bytes > XSL_MAX_TRANSACTION_BYTES)
        return XSL_WALLET_QUOTE_SIZE;
    if (outputs[change_index].version != 1) return XSL_WALLET_QUOTE_INVALID;
    size_t base = input_and_auth_size(inputs, input_count, signers);
    uint64_t preserved = 0;
    for (size_t i = 0; i < output_count; ++i) {
        if (i == change_index) continue;
        if (UINT64_MAX - preserved < outputs[i].amount) return XSL_WALLET_QUOTE_OVERFLOW;
        preserved += outputs[i].amount;
        base += 1 + XSL_HASH_SIZE + varsize(outputs[i].amount);
    }
    const uint64_t change = outputs[change_index].amount;
    if (!change || preserved > input_value || change > input_value - preserved)
        return XSL_WALLET_QUOTE_INVALID;
    const size_t keep_bytes = base + varsize(output_count) + 1 + XSL_HASH_SIZE + varsize(change);
    if (old_bytes != keep_bytes) return XSL_WALLET_QUOTE_INVALID;
    const uint64_t available = input_value - preserved, old_fee = available - change;
    uint64_t fee;
    XslWalletQuoteStatus status = xsl_wallet_rbf_fee(old_fee, old_bytes, keep_bytes, rate, &fee);
    if (status != XSL_WALLET_QUOTE_OK) return status;
    if (available >= fee) {
        const uint64_t remaining = available - fee;
        if (remaining >= DUST && remaining < change) {
            const size_t actual = keep_bytes - varsize(change) + varsize(remaining);
            uint64_t minimum;
            status = xsl_wallet_rbf_fee(old_fee, old_bytes, actual, rate, &minimum);
            if (status != XSL_WALLET_QUOTE_OK) return status;
            if (fee >= minimum) {
                *out = (XslWalletQuote){actual, input_count, output_count, fee, preserved, remaining, 0};
                return XSL_WALLET_QUOTE_OK;
            }
        }
    }
    if (output_count > 1) {
        const size_t drop_bytes = base + varsize(output_count - 1);
        status = xsl_wallet_rbf_fee(old_fee, old_bytes, drop_bytes, rate, &fee);
        if (status != XSL_WALLET_QUOTE_OK) return status;
        if (available >= fee) {
            *out = (XslWalletQuote){drop_bytes, input_count, output_count - 1,
                                   available, preserved, 0, available - fee};
            return XSL_WALLET_QUOTE_OK;
        }
    }
    return XSL_WALLET_QUOTE_INSUFFICIENT;
}

XslWalletQuoteStatus xsl_wallet_rbf_extra_quote(const XslOutPoint *inputs, size_t input_count,
    size_t signers, const XslOutput *outputs, size_t output_count, uint64_t combined_value,
    uint64_t old_fee, size_t old_bytes, uint64_t rate, XslWalletQuote *out)
{
    if (!inputs || !outputs || !out || input_count < 2 || !signers || signers > input_count ||
        !output_count || !old_bytes || old_bytes > XSL_MAX_TRANSACTION_BYTES)
        return XSL_WALLET_QUOTE_INVALID;
    if (input_count > XSL_MAX_TX_IO || output_count > STANDARD_OUTPUT_MAX)
        return XSL_WALLET_QUOTE_SIZE;
    size_t base = input_and_auth_size(inputs, input_count, signers);
    uint64_t preserved = 0;
    for (size_t i = 0; i < output_count; ++i) {
        if (UINT64_MAX - preserved < outputs[i].amount) return XSL_WALLET_QUOTE_OVERFLOW;
        preserved += outputs[i].amount;
        base += 1 + XSL_HASH_SIZE + varsize(outputs[i].amount);
    }
    if (preserved > combined_value || old_fee >= combined_value - preserved)
        return XSL_WALLET_QUOTE_INVALID;
    const uint64_t available = combined_value - preserved;
    const size_t no_change = base + varsize(output_count);
    if (no_change > XSL_MAX_TRANSACTION_BYTES) return XSL_WALLET_QUOTE_SIZE;
    const size_t tentative = base + varsize(output_count + 1) + 1 + XSL_HASH_SIZE + varsize(available);
    int change_blocked = output_count == STANDARD_OUTPUT_MAX || tentative > XSL_MAX_TRANSACTION_BYTES;
    uint64_t fee;
    XslWalletQuoteStatus status;
    if (!change_blocked) {
        status = xsl_wallet_rbf_fee(old_fee, old_bytes, tentative, rate, &fee);
        if (status != XSL_WALLET_QUOTE_OK) return status;
        if (available >= fee && available - fee >= DUST) {
            const uint64_t change = available - fee;
            const size_t bytes = tentative - varsize(available) + varsize(change);
            *out = (XslWalletQuote){bytes, input_count, output_count + 1, fee, preserved, change, 0};
            return XSL_WALLET_QUOTE_OK;
        }
    }
    status = xsl_wallet_rbf_fee(old_fee, old_bytes, no_change, rate, &fee);
    if (status != XSL_WALLET_QUOTE_OK) return status;
    if (available < fee) return XSL_WALLET_QUOTE_INSUFFICIENT;
    if (change_blocked && available - fee >= DUST) return XSL_WALLET_QUOTE_SIZE;
    *out = (XslWalletQuote){no_change, input_count, output_count, available, preserved, 0, available - fee};
    return XSL_WALLET_QUOTE_OK;
}

typedef struct {
    const XslUtxo *coin;
    size_t index;
} Candidate;

static int point_order(const void *a, const void *b)
{
    const XslOutPoint *x = a, *y = b;
    if (x->height != y->height) return x->height < y->height ? -1 : 1;
    if (x->tx_index != y->tx_index) return x->tx_index < y->tx_index ? -1 : 1;
    return (x->out_index > y->out_index) - (x->out_index < y->out_index);
}

static int candidate_points(const void *a, const void *b)
{
    return point_order(&((const Candidate *)a)->coin->point, &((const Candidate *)b)->coin->point);
}

static int candidate_value(const void *a, const void *b, int descending)
{
    const Candidate *x = a, *y = b;
    uint64_t av = x->coin->output.amount, bv = y->coin->output.amount;
    if (av == bv) return candidate_points(a, b);
    int compare = av < bv ? -1 : 1;
    return descending ? -compare : compare;
}

static int smallest_first(const void *a, const void *b) { return candidate_value(a, b, 0); }
static int largest_first(const void *a, const void *b) { return candidate_value(a, b, 1); }

static void include_signer(XslHash *hashes, size_t *count, const XslHash next)
{
    for (size_t i = 0; i < *count; ++i)
        if (!memcmp(hashes[i], next, XSL_HASH_SIZE)) return;
    memcpy(hashes[(*count)++], next, XSL_HASH_SIZE);
}

XslWalletQuoteStatus xsl_wallet_rbf_select_extra(const XslUtxo *original, size_t input_count,
    const XslOutput *outputs, size_t output_count, size_t old_bytes, uint64_t rate,
    const XslUtxo *extras, size_t extra_count, size_t selected[XSL_MAX_TX_IO], XslWalletQuote *out)
{
    if (!original || !input_count || !outputs || !output_count || !old_bytes ||
        old_bytes > XSL_MAX_TRANSACTION_BYTES || (!extras && extra_count) || !out || !selected)
        return XSL_WALLET_QUOTE_INVALID;
    if (input_count > XSL_MAX_TX_IO || output_count > STANDARD_OUTPUT_MAX)
        return XSL_WALLET_QUOTE_SIZE;
    if (extra_count > 250000) return XSL_WALLET_QUOTE_RESOURCES;
    XslOutPoint points[XSL_MAX_TX_IO];
    XslHash owners[XSL_MAX_TX_IO];
    size_t signers = 0, n = input_count;
    uint64_t available = 0, preserved = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!original[i].point.height || original[i].output.address_version != 1 || !original[i].output.amount)
            return XSL_WALLET_QUOTE_INVALID;
        if (UINT64_MAX - available < original[i].output.amount) return XSL_WALLET_QUOTE_OVERFLOW;
        available += original[i].output.amount;
        points[i] = original[i].point;
        include_signer(owners, &signers, original[i].output.address_hash);
    }
    qsort(points, n, sizeof *points, point_order);
    for (size_t i = 1; i < n; ++i)
        if (!point_order(&points[i-1], &points[i])) return XSL_WALLET_QUOTE_INVALID;
    size_t original_size = input_and_auth_size(points, n, signers) + varsize(output_count);
    for (size_t i = 0; i < output_count; ++i) {
        if (UINT64_MAX - preserved < outputs[i].amount) return XSL_WALLET_QUOTE_OVERFLOW;
        preserved += outputs[i].amount;
        original_size += 1 + XSL_HASH_SIZE + varsize(outputs[i].amount);
    }
    if (preserved >= available || original_size != old_bytes) return XSL_WALLET_QUOTE_INVALID;
    const uint64_t old_fee = available - preserved;
    if (!extra_count) return XSL_WALLET_QUOTE_INSUFFICIENT;
    Candidate *candidates = malloc(extra_count * sizeof *candidates);
    if (!candidates) return XSL_WALLET_QUOTE_RESOURCES;
    size_t eligible = 0;
    for (size_t i = 0; i < extra_count; ++i) {
        const XslUtxo *coin = &extras[i];
        if (coin->point.height && coin->output.address_version == 1 && coin->output.amount &&
            !bsearch(&coin->point, points, n, sizeof *points, point_order))
            candidates[eligible++] = (Candidate){coin, i};
    }
    qsort(candidates, eligible, sizeof *candidates, candidate_points);
    XslWalletQuoteStatus status = XSL_WALLET_QUOTE_INSUFFICIENT;
    for (size_t i = 1; i < eligible; ++i) {
        if (!candidate_points(&candidates[i-1], &candidates[i])) {
            status = XSL_WALLET_QUOTE_INVALID; /* Ambiguous snapshot; never double-count. */
            goto done;
        }
    }
    qsort(candidates, eligible, sizeof *candidates,
          output_count == STANDARD_OUTPUT_MAX ? smallest_first : largest_first);
    for (size_t i = 0; i < eligible; ++i) {
        const XslUtxo *coin = candidates[i].coin;
        if (n == XSL_MAX_TX_IO) { status = XSL_WALLET_QUOTE_SIZE; break; }
        if (UINT64_MAX - available < coin->output.amount) { status = XSL_WALLET_QUOTE_OVERFLOW; break; }
        available += coin->output.amount;
        points[n++] = coin->point;
        include_signer(owners, &signers, coin->output.address_hash);
        XslWalletQuote quote;
        status = xsl_wallet_rbf_extra_quote(points, n, signers, outputs, output_count,
                                           available, old_fee, old_bytes, rate, &quote);
        if (status == XSL_WALLET_QUOTE_INSUFFICIENT) continue;
        if (status == XSL_WALLET_QUOTE_OK) {
            *out = quote;
            for (size_t j = 0; j <= i; ++j) selected[j] = candidates[j].index;
        }
        break;
    }
done:
    free(candidates);
    return status;
}
