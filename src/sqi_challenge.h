#ifndef SCRUPLE_SQI_CHALLENGE_H
#define SCRUPLE_SQI_CHALLENGE_H

#include "sqi_pairing.h"

enum { XSL_SQI_EXPANDED_BYTES = 200 };

/* Recover the standard-format response from Scruple's compressed signature.
 * This does not verify the signed message, theta chain, or challenge hash. */
int xsl_sqi_expand_compressed(const XslSqiPublicKey *, const XslSqiCompressed *,
                              uint8_t out[static XSL_SQI_EXPANDED_BYTES]);

#endif
