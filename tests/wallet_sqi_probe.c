#include "sqi_verify_ref.h"
#include "wallet_sqi.h"

#include <stdio.h>

static void print_hex(const uint8_t *bytes, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        putchar(digits[bytes[i] >> 4]);
        putchar(digits[bytes[i] & 15]);
    }
}

int main(void)
{
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES];
    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES];
    uint8_t signature[XSL_SQISIGN_SIG_BYTES];
    static const uint8_t seed[32] = {
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42
    };
    static const uint8_t digest[32] = {
        0x53, 0x63, 0x72, 0x75, 0x70, 0x6c, 0x65, 0x2d,
        0x43, 0x2d, 0x53, 0x51, 0x49, 0x73, 0x69, 0x67,
        0x6e, 0x2d, 0x73, 0x65, 0x6c, 0x66, 0x2d, 0x74,
        0x65, 0x73, 0x74, 0x2d, 0x76, 0x30, 0x30, 0x31
    };

    if (!xsl_sqi_keypair_from_seed(seed, public_key, secret_key) ||
        !xsl_sqi_sign(secret_key, digest, sizeof digest, signature) ||
        !xsl_verify_signature_reference(NULL, public_key, digest, signature)) {
        fputs("native C SQIsign keygen/sign/verify failed\n", stderr);
        xsl_sqi_secret_key_wipe(secret_key);
        return 1;
    }

    /* Captured by the differential script and passed directly to the Rust
     * oracle. The secret is test-only and never printed in CI logs. */
    print_hex(public_key, sizeof public_key); putchar(' ');
    print_hex(digest, sizeof digest); putchar(' ');
    print_hex(signature, sizeof signature); putchar(' ');
    print_hex(secret_key, sizeof secret_key); putchar('\n');
    xsl_sqi_secret_key_wipe(secret_key);
    return 0;
}
