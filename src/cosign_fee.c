#include "cosign_fee.h"

int xsl_cosign_fee_flags(const XslCosignMeasure *amounts, uint64_t external_output)
{
    if (!amounts || !amounts->final_bytes || !amounts->output_total ||
        amounts->output_total > amounts->input_total ||
        amounts->input_total - amounts->output_total != amounts->fee ||
        external_output > amounts->output_total) return -1;
    const uint64_t base = external_output ? external_output : amounts->output_total;
    /* fee * 100 > base * 5, without multiplying or using a non-C99 type. */
    return (amounts->fee > UINT64_C(1000000) ? XSL_COSIGN_FEE_ABSOLUTE : 0) |
           (amounts->fee > base / UINT64_C(20) ? XSL_COSIGN_FEE_RELATIVE : 0);
}
