#ifndef SCRUPLE_SQI_VERIFY_REF_H
#define SCRUPLE_SQI_VERIFY_REF_H

#include "block.h"

/* Optional verification backend using the pinned official native Level I
 * reference after expanding Scruple's compressed bytes. This has the
 * XslVerifySignature callback signature. No private keys enter this API. */
int xsl_verify_signature_reference(void *, const uint8_t key[XSL_SQISIGN_KEY_BYTES],
                                    const XslHash digest,
                                    const uint8_t sig[XSL_SQISIGN_SIG_BYTES]);

#endif
