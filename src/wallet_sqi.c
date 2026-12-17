#include "wallet_sqi.h"

#include <sig.h>

#include <string.h>

/* Added by tools/patch_sqisign_seeded_keygen.py to the pinned C backend. */
extern int scruple_sqisign_keypair_from_root_seed(unsigned char *, unsigned char *,
                                                   const unsigned char *);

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

static uint32_t load32_le(const uint8_t p[static 4])
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t p[static 4], uint32_t x)
{
    p[0] = (uint8_t)x;
    p[1] = (uint8_t)(x >> 8);
    p[2] = (uint8_t)(x >> 16);
    p[3] = (uint8_t)(x >> 24);
}

static uint32_t rotate_left(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

#define QR(a, b, c, d) do { \
    (a) += (b); (d) ^= (a); (d) = rotate_left((d), 16); \
    (c) += (d); (b) ^= (c); (b) = rotate_left((b), 12); \
    (a) += (b); (d) ^= (a); (d) = rotate_left((d), 8);  \
    (c) += (d); (b) ^= (c); (b) = rotate_left((b), 7);  \
} while (0)

/* rand_chacha::ChaCha20Rng's zero-counter, zero-stream first 48 output bytes. */
static void chacha20_seed_root(const uint8_t seed[static 32], uint8_t root[static 48])
{
    static const uint8_t sigma[16] = { 'e','x','p','a','n','d',' ','3','2','-','b','y','t','e',' ','k' };
    uint32_t state[16], x[16];
    for (size_t i = 0; i < 4; ++i) state[i] = load32_le(sigma + 4 * i);
    for (size_t i = 0; i < 8; ++i) state[4 + i] = load32_le(seed + 4 * i);
    state[12] = 0;
    state[13] = 0;
    state[14] = 0;
    state[15] = 0;
    memcpy(x, state, sizeof x);
    for (unsigned i = 0; i < 10; ++i) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (size_t i = 0; i < 16; ++i) x[i] += state[i];
    for (size_t i = 0; i < 12; ++i) store32_le(root + 4 * i, x[i]);
    wipe(x, sizeof x);
    wipe(state, sizeof state);
}
#undef QR

int xsl_sqi_keypair(uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES])
{
    if (!public_key || !secret_key) return 0;
    if (sqisign_keypair(public_key, secret_key) == 0) return 1;
    wipe(public_key, XSL_SQISIGN_KEY_BYTES);
    wipe(secret_key, XSL_SQISIGN_SECRET_KEY_BYTES);
    return 0;
}

int xsl_sqi_keypair_from_seed(const uint8_t seed[static 32],
                              uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                              uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES])
{
    if (!public_key || !secret_key) return 0;
    uint8_t root_seed[48];
    chacha20_seed_root(seed, root_seed);
    const int ok = scruple_sqisign_keypair_from_root_seed(public_key, secret_key, root_seed) == 0;
    wipe(root_seed, sizeof root_seed);
    if (!ok) {
        wipe(public_key, XSL_SQISIGN_KEY_BYTES);
        wipe(secret_key, XSL_SQISIGN_SECRET_KEY_BYTES);
    }
    return ok;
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
