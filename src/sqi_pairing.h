#ifndef SCRUPLE_SQI_PAIRING_H
#define SCRUPLE_SQI_PAIRING_H

#include "sqi_curve.h"

/* Cubical Weil pairing for an already established full-order x-only
 * basis. Public verifier data only. These do not establish basis validity. */
int xsl_sqi_weil(const XslSqiCurve *, const XslSqiBasis *, unsigned exponent, XslFp2 *);

/* Invert exponentiation in the cyclic 2^exponent subgroup, with g_inverse
 * the inverse of a generator of exact order. Output is little-endian and
 * zero-extended. Fail closed if the subgroup conditions do not hold. */
int xsl_sqi_dlog_2e(XslFp2 f, XslFp2 g_inverse, unsigned exponent,
                     uint8_t out[static XSL_SQI_FIELD_BYTES]);

#endif
