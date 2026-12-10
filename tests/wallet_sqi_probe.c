#include "sqi_verify_ref.h"
#include "wallet_sqi.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES];
    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES];
    uint8_t signature[XSL_SQISIGN_SIG_BYTES];
    static const uint8_t digest[32] = {
        0x53, 0x63, 0x72, 0x75, 0x70, 0x6c, 0x65, 0x2d,
        0x43, 0x2d, 0x53, 0x51, 0x49, 0x73, 0x69, 0x67,
        0x6e, 0x2d, 0x73, 0x65, 0x6c, 0x66, 0x2d, 0x74,
        0x65, 0x73, 0x74, 0x2d, 0x76, 0x30, 0x30, 0x31
    };

    if (!xsl_sqi_keypair(public_key, secret_key)) {
        fputs("SQIsign key generation failed\n", stderr);
        return 1;
    }
    if (!xsl_sqi_sign(secret_key, digest, sizeof digest, signature)) {
        fputs("SQIsign signing failed\n", stderr);
        xsl_sqi_secret_key_wipe(secret_key);
        return 1;
    }
    int valid = xsl_verify_signature_reference(NULL, public_key, digest, signature);
    xsl_sqi_secret_key_wipe(secret_key);
    memset(signature, 0, sizeof signature);
    if (!valid) {
        fputs("generated Scruple-format signature failed official verification\n", stderr);
        return 1;
    }
    puts("native C SQIsign keygen/sign/compression/verification passed");
    return 0;
}
