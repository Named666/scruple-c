#ifndef SCRUPLE_SQISIGN_H
#define SCRUPLE_SQISIGN_H

#include "wire.h"

enum { XSL_SQI_FIELD_BYTES = 41, XSL_SQI_RESPONSE_BYTES = 25, XSL_SQI_CHALLENGE_BYTES = 16 };

typedef struct {
    uint8_t curve[2 * XSL_SQI_FIELD_BYTES], hint;
} XslSqiPublicKey;

typedef struct {
    uint8_t auxiliary_curve[2 * XSL_SQI_FIELD_BYTES];
    uint8_t scalar[3][XSL_SQI_RESPONSE_BYTES];
    uint8_t challenge[XSL_SQI_CHALLENGE_BYTES];
    uint8_t high_bits, auxiliary_hint, challenge_hint;
} XslSqiCompressed;

/* Encoding checks only. A parsed key has not been proven a valid curve;
 * a parsed signature is not verified and must never authorize a spend. */
int xsl_sqi_decode_key(const uint8_t *, size_t, XslSqiPublicKey *);
int xsl_sqi_decode_compressed(const uint8_t *, size_t, XslSqiCompressed *);

/* Non-consensus relay rules for public inputs; block verification does not
 * apply them. The curve check is also used for unused multisig cosigners. */
int xsl_sqi_mempool_hints(const uint8_t key[static XSL_SQISIGN_KEY_BYTES],
                          const uint8_t sig[static XSL_SQISIGN_SIG_BYTES]);
int xsl_sqi_validate_public_curve(const uint8_t key[static XSL_SQISIGN_KEY_BYTES]);

/* Rebuild the response matrix from a decoded compressed signature and the
 * low 196 bits of the odd determinant produced by the pairing stage.
 * This does not compute that determinant, check the matrix's curve
 * invariants, or verify a signature. Output is row-major m00,m01,m10,m11. */
int xsl_sqi_recover_matrix(const XslSqiCompressed *,
                           const uint8_t det[static XSL_SQI_RESPONSE_BYTES],
                           uint8_t matrix[4][XSL_SQI_RESPONSE_BYTES]);

#endif
