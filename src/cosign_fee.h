#ifndef XSL_COSIGN_FEE_H
#define XSL_COSIGN_FEE_H

#include "multisig_cosign.h"

enum { XSL_COSIGN_FEE_ABSOLUTE = 1, XSL_COSIGN_FEE_RELATIVE = 2 };
/* Rust v0.0.7 thresholds: strictly > 0.01 XSL or > 5% of known
 * external outputs; if none are external the denominator is all outputs.
 * With no trusted change classification, pass total output for a
 * conservative comparison. Returns -1 for inconsistent totals. */
int xsl_cosign_fee_flags(const XslCosignMeasure *, uint64_t external_output);

#endif
