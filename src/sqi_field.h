#ifndef SCRUPLE_SQI_FIELD_H
#define SCRUPLE_SQI_FIELD_H

#include "sqisign.h"

/* Internal verifier arithmetic. Values are canonical Montgomery residues.
 * Use only initialized values; this implementation is not a constant-time
 * secret-key backend and must not be used for signing or key generation. */
enum { XSL_SQI_LIMBS = 11, XSL_SQI_FP2_BYTES = 2 * XSL_SQI_FIELD_BYTES };
typedef struct { uint32_t limb[XSL_SQI_LIMBS]; } XslFp;
typedef struct { XslFp re, im; } XslFp2;

XslFp xsl_fp_small(uint32_t);
int xsl_fp_decode(const uint8_t *, size_t, XslFp *);
void xsl_fp_encode(XslFp, uint8_t out[static XSL_SQI_FIELD_BYTES]);
int xsl_fp_equal(XslFp, XslFp);
XslFp xsl_fp_add(XslFp, XslFp);
XslFp xsl_fp_sub(XslFp, XslFp);
XslFp xsl_fp_neg(XslFp);
XslFp xsl_fp_half(XslFp);
XslFp xsl_fp_mul(XslFp, XslFp);
XslFp xsl_fp_inv(XslFp); /* zero maps to zero, like Rust's field API */
int xsl_fp_sqrt(XslFp, XslFp *); /* returns zero for a non-residue, no write */

XslFp2 xsl_fp2_small(uint32_t);
int xsl_fp2_decode(const uint8_t *, size_t, XslFp2 *);
void xsl_fp2_encode(XslFp2, uint8_t out[static XSL_SQI_FP2_BYTES]);
int xsl_fp2_equal(XslFp2, XslFp2);
XslFp2 xsl_fp2_add(XslFp2, XslFp2);
XslFp2 xsl_fp2_sub(XslFp2, XslFp2);
XslFp2 xsl_fp2_neg(XslFp2);
XslFp2 xsl_fp2_mul(XslFp2, XslFp2);
XslFp2 xsl_fp2_square(XslFp2);
XslFp2 xsl_fp2_inv(XslFp2);
int xsl_fp2_sqrt(XslFp2, XslFp2 *);

#endif
