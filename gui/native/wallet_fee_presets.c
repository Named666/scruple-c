#include "wallet_fee_presets.h"
#include "block.h"

enum { MIN_RATE = 1, AUTO_RATE_LIMIT = 100 };

/* Zero-based rank: ceil((n - 1) * numerator / 10), without overflow. */
static unsigned percentile(const uint64_t bins[static AUTO_RATE_LIMIT + 1],
                           uint64_t n, unsigned numerator)
{
    uint64_t span = n - 1;
    uint64_t rank = (span / 10) * numerator + ((span % 10) * numerator + 9) / 10;
    for (unsigned rate = MIN_RATE; rate <= AUTO_RATE_LIMIT; ++rate) {
        if (rank < bins[rate]) return rate;
        rank -= bins[rate];
    }
    return AUTO_RATE_LIMIT;
}

int scruple_fee_presets(XslJsonView result, ScrupleFeePresets *out)
{
    if (!out) return 0;
    static const char *const names[] = {"count", "bytes", "txs"};
    XslJsonView fields[3], row;
    XslJsonArray transactions;
    ScrupleFeePresets presets = {MIN_RATE, 2, 5, 0, 0};
    if (!xsl_json_fields(result, names, fields, 3) ||
        !xsl_json_uint(fields[0], &presets.count) ||
        !xsl_json_uint(fields[1], &presets.bytes) ||
        !xsl_json_array(fields[2], &transactions)) return 0;
    uint64_t bins[AUTO_RATE_LIMIT + 1] = {0}, count = 0, total = 0;
    int next;
    while ((next = xsl_json_next(&transactions, &row)) > 0) {
        static const char *const names[] = {"fee", "bytes"};
        XslJsonView fields[2];
        uint64_t fee, bytes;
        if (count == presets.count || !xsl_json_fields(row, names, fields, 2) ||
            !xsl_json_uint(fields[0], &fee) ||
            !xsl_json_uint(fields[1], &bytes) || !bytes ||
            bytes > XSL_MAX_TRANSACTION_BYTES || bytes > presets.bytes - total) return 0;
        /* Rust and C both derive fee_per_byte from these exact RPC values.
         * Ceiling and clamping are monotone, so bucket before ordering. */
        uint64_t rounded = fee / bytes + (fee % bytes != 0);
        unsigned rate = rounded > AUTO_RATE_LIMIT ? AUTO_RATE_LIMIT :
                        rounded < MIN_RATE ? MIN_RATE : (unsigned)rounded;
        ++bins[rate];
        ++count;
        total += bytes;
    }
    if (next < 0 || count != presets.count || total != presets.bytes) return 0;
    if (count && total >= XSL_MAX_BLOCK_BYTES / 2) {
        presets.normal = percentile(bins, count, 5);
        presets.priority = percentile(bins, count, 9);
        if (presets.priority <= presets.normal && presets.normal < AUTO_RATE_LIMIT)
            presets.priority = presets.normal + 1;
    }
    *out = presets;
    return 1;
}
