#include "sqi_verify_ref.h"
#include "sqi_challenge.h"

#include <sig.h>

int xsl_verify_signature_reference(void *ctx, const uint8_t key[XSL_SQISIGN_KEY_BYTES],
                                    const XslHash digest,
                                    const uint8_t sig[XSL_SQISIGN_SIG_BYTES])
{
    (void)ctx;
    XslSqiPublicKey pk;
    XslSqiCompressed compressed;
    uint8_t standard[XSL_SQI_EXPANDED_BYTES];
    if (!xsl_sqi_decode_key(key, XSL_SQISIGN_KEY_BYTES, &pk) ||
        !xsl_sqi_decode_compressed(sig, XSL_SQISIGN_SIG_BYTES, &compressed) ||
        !xsl_sqi_expand_compressed(&pk, &compressed, standard)) return 0;
    return sqisign_verify(standard, sizeof standard, digest, XSL_HASH_SIZE, key) == 0;
}
