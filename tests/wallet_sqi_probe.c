#include "sqi_verify_ref.h"
#include "wallet_sqi.h"
#include "wallet_key.h"

#include <stdio.h>
#include <string.h>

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

    static const char mnemonic[] =
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon abandon abandon art";
    uint8_t hd_public[XSL_SQISIGN_KEY_BYTES];
    uint8_t hd_secret[XSL_SQISIGN_SECRET_KEY_BYTES];
    uint8_t address_hash[32];
    if (!xsl_wallet_keypair_from_mnemonic(mnemonic, "", 0, hd_public,
                                          hd_secret, address_hash)) {
        fputs("mnemonic wallet key derivation failed\n", stderr);
        return 1;
    }
    print_hex(hd_public, sizeof hd_public); putchar(' ');
    print_hex(address_hash, sizeof address_hash); putchar('\n');
    xsl_sqi_secret_key_wipe(hd_secret);
    memset(address_hash, 0, sizeof address_hash);

    static const char mnemonic12[] =
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon about";
    if (!xsl_wallet_keypair_from_mnemonic(mnemonic12, "", 0, hd_public,
                                          hd_secret, address_hash)) {
        fputs("12-word mnemonic wallet key derivation failed\n", stderr);
        return 1;
    }
    print_hex(hd_public, sizeof hd_public); putchar(' ');
    print_hex(address_hash, sizeof address_hash); putchar('\n');
    xsl_sqi_secret_key_wipe(hd_secret);
    memset(address_hash, 0, sizeof address_hash);
    return 0;
}
