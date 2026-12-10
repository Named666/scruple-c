#include "wallet_sqi.h"

#include <sig.h>

#include <string.h>

enum {
    STANDARD_SIGNATURE_BYTES = 200,
    AUXILIARY_CURVE_BYTES = 82,
    RESPONSE_BYTES = 25,
    MATRIX_OFFSET = AUXILIARY_CURVE_BYTES,
    CHALLENGE_OFFSET = MATRIX_OFFSET + 4 * RESPONSE_BYTES,
    AUXILIARY_HINT_OFFSET = CHALLENGE_OFFSET + 16,
    CHALLENGE_HINT_OFFSET = AUXILIARY_HINT_OFFSET + 1
};

static void wipe(void *ptr, size_t len)
{
    volatile uint8_t *p = ptr;
    while (len--) *p++ = 0;
}

int xsl_sqi_keypair(uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES])
{
    if (!public_key || !secret_key) return 0;
    if (sqisign_keypair(public_key, secret_key) == 0) return 1;
    wipe(public_key, XSL_SQISIGN_KEY_BYTES);
    wipe(secret_key, XSL_SQISIGN_SECRET_KEY_BYTES);
    return 0;
}

int xsl_sqi_sign(const uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES],
                 const uint8_t *message, size_t message_len,
                 uint8_t signature[XSL_SQISIGN_SIG_BYTES])
{
    if (!secret_key || (!message && message_len) || !signature) return 0;

    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        uint8_t standard[STANDARD_SIGNATURE_BYTES];
        unsigned long long standard_len = 0;
        if (sqisign_sign_signature(standard, &standard_len,
                                   message ? message : (const uint8_t *)"",
                                   (unsigned long long)message_len, secret_key) != 0 ||
            standard_len != STANDARD_SIGNATURE_BYTES) {
            wipe(standard, sizeof standard);
            continue;
        }

        /* Scruple's compressed layout: auxiliary curve; low 196 bits of m00,
         * m01 and the odd-pivot-selected m10/m11; challenge; bit 196 of all
         * four matrix entries; and the two basis hints. */
        size_t out = 0;
        memcpy(signature + out, standard, AUXILIARY_CURVE_BYTES);
        out += AUXILIARY_CURVE_BYTES;
        const uint8_t *matrix = standard + MATRIX_OFFSET;
        memcpy(signature + out, matrix, 3 * RESPONSE_BYTES);
        signature[out + RESPONSE_BYTES - 1] &= 0x0f;
        signature[out + 2 * RESPONSE_BYTES - 1] &= 0x0f;
        out += 2 * RESPONSE_BYTES;
        const unsigned pivot_is_m00 = matrix[0] & 1u;
        const size_t variable_entry = pivot_is_m00 ? 2u : 3u;
        memcpy(signature + out, matrix + variable_entry * RESPONSE_BYTES, RESPONSE_BYTES);
        signature[out + RESPONSE_BYTES - 1] &= 0x0f;
        out += RESPONSE_BYTES;
        memcpy(signature + out, standard + CHALLENGE_OFFSET, 16);
        out += 16;
        signature[out++] = (uint8_t)(((matrix[24] >> 4) & 1u) |
                                    (((matrix[49] >> 4) & 1u) << 1) |
                                    (((matrix[74] >> 4) & 1u) << 2) |
                                    (((matrix[99] >> 4) & 1u) << 3));
        signature[out++] = standard[AUXILIARY_HINT_OFFSET];
        signature[out++] = standard[CHALLENGE_HINT_OFFSET];
        wipe(standard, sizeof standard);
        if (out == XSL_SQISIGN_SIG_BYTES) return 1;
    }
    memset(signature, 0, XSL_SQISIGN_SIG_BYTES);
    return 0;
}

void xsl_sqi_secret_key_wipe(uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES])
{
    if (secret_key) wipe(secret_key, XSL_SQISIGN_SECRET_KEY_BYTES);
}
