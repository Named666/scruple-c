#ifndef SCRUPLE_SQI_CURVE_H
#define SCRUPLE_SQI_CURVE_H

#include "sqi_field.h"

/* Internal public-data verifier operations. Inputs must be points on the
 * selected Montgomery curve (or its Kummer line where specified). These
 * routines do not validate a public key, and not for secret scalars. */
typedef struct { XslFp2 a, a24; } XslSqiCurve;
typedef struct { XslFp2 x, z; } XslSqiPoint;
typedef struct { XslSqiPoint p, q, difference; } XslSqiBasis;

int xsl_sqi_curve_from_a(XslFp2, XslSqiCurve *);
int xsl_sqi_point_equal(XslSqiPoint, XslSqiPoint);
int xsl_sqi_point_is_infinity(XslSqiPoint);
int xsl_sqi_point_is_two_torsion(XslSqiPoint, const XslSqiCurve *);
XslSqiPoint xsl_sqi_double(XslSqiPoint, const XslSqiCurve *);
XslSqiPoint xsl_sqi_diff_add(XslSqiPoint p, XslSqiPoint q, XslSqiPoint p_minus_q);

/* Little-endian public scalar, low bits only; bits must fit in len.
 * `p` must have nonzero X and Z for differential formulas. */
int xsl_sqi_ladder(XslSqiPoint p, const uint8_t *scalar, size_t len,
                    unsigned bits, const XslSqiCurve *, XslSqiPoint *);
int xsl_sqi_ladder3(const XslSqiBasis *, const uint8_t *scalar, size_t len,
                     const XslSqiCurve *, XslSqiPoint *);

/* Reconstruct the Level I entangled basis from the encoded public hint.
 * Parsing/reconstruction is not a torsion-order proof or signature check. */
int xsl_sqi_basis_from_hint(const XslSqiCurve *, unsigned exponent, uint8_t hint,
                             XslSqiBasis *);

#endif
