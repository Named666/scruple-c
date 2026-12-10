#include "wallet_crypto.h"

#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#ifdef XSL_WALLET_USE_LIBARGON2
#include <argon2.h>
#else
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#if !defined(OSSL_KDF_PARAM_ARGON2_VERSION)
#error "Scruple wallet requires OpenSSL Argon2id support (3.2+) or XSL_WALLET_USE_LIBARGON2"
#endif
#endif

enum {
    KEY_BYTES = 32,
    DEFAULT_MEMORY = 19456, DEFAULT_TIME = 2, DEFAULT_LANES = 1,
    MAX_MEMORY = 1048576, MAX_TIME = 100, MAX_LANES = 16
};

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *text, size_t n, uint8_t *out)
{
    if (text[2 * n] != '\0') return 0;
    for (size_t i = 0; i < n; ++i) {
        int hi = nibble(text[2 * i]), lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)(16 * hi + lo);
    }
    return 1;
}

static void encode_hex(const uint8_t *bytes, size_t n, char *text)
{
    static const char alphabet[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        text[2 * i] = alphabet[bytes[i] >> 4];
        text[2 * i + 1] = alphabet[bytes[i] & 15];
    }
    text[2 * n] = '\0';
}

static int valid_params(const XslWalletEnvelope *m)
{
    return m && m->version == XSL_WALLET_FORMAT_VERSION &&
        m->kdf_m_cost <= MAX_MEMORY && m->kdf_t_cost > 0 &&
        m->kdf_t_cost <= MAX_TIME && m->kdf_p_cost > 0 &&
        m->kdf_p_cost <= MAX_LANES && m->kdf_m_cost >= 8 * m->kdf_p_cost;
}

static int derive_key(const uint8_t *pass, size_t pass_len,
                      const uint8_t salt[XSL_WALLET_SALT_BYTES],
                      const XslWalletEnvelope *m, uint8_t key[KEY_BYTES])
{
    static const uint8_t empty = 0;
    if (!pass) pass = &empty;
#ifdef XSL_WALLET_USE_LIBARGON2
    return argon2id_hash_raw(m->kdf_t_cost, m->kdf_m_cost, m->kdf_p_cost, pass, pass_len,
                             salt, XSL_WALLET_SALT_BYTES, key, KEY_BYTES) == ARGON2_OK;
#else
    uint32_t memory = m->kdf_m_cost, time = m->kdf_t_cost, lanes = m->kdf_p_cost;
    uint32_t threads = 1, version = 0x13;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    /* One worker still computes all lanes; threads are not a KDF parameter. */
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)pass, pass_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, XSL_WALLET_SALT_BYTES),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &time),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
        OSSL_PARAM_construct_end()
    };
    int ok = ctx && EVP_KDF_derive(ctx, key, KEY_BYTES, params) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
#endif
}

static XslWalletCryptoResult wallet_aead(
    int encrypt, const uint8_t *pass, size_t pass_len, const XslWalletEnvelope *m,
    const uint8_t *input, size_t data_len, uint8_t *output)
{
    uint8_t salt[XSL_WALLET_SALT_BYTES], nonce[XSL_WALLET_NONCE_BYTES];
    if (!decode_hex(m->salt_hex, sizeof salt, salt) ||
        !decode_hex(m->nonce_hex, sizeof nonce, nonce)) return XSL_WALLET_CRYPTO_INVALID;
    /* The original spelling of salt_hex is part of Rust's authenticated header. */
    char aad[96];
    int aad_len = snprintf(aad, sizeof aad, "scruple-wallet-v%" PRIu32 ":argon2id:%" PRIu32
                           ":%" PRIu32 ":%" PRIu32 ":%s",
                           m->version, m->kdf_m_cost, m->kdf_t_cost, m->kdf_p_cost, m->salt_hex);
    if (aad_len < 0 || (size_t)aad_len >= sizeof aad) return XSL_WALLET_CRYPTO_INVALID;

    uint8_t key[KEY_BYTES] = {0};
    size_t allocated = data_len + EVP_MAX_BLOCK_LENGTH + XSL_WALLET_TAG_BYTES;
    uint8_t *scratch = OPENSSL_malloc(allocated);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "CHACHA20-POLY1305", NULL);
    XslWalletCryptoResult result = XSL_WALLET_CRYPTO_BACKEND;
    int ignored, bytes = 0, tail = 0;
    if (!scratch || !ctx || !cipher || !derive_key(pass, pass_len, salt, m, key)) goto done;
    if (EVP_CipherInit_ex2(ctx, cipher, key, nonce, encrypt, NULL) != 1 ||
        EVP_CipherUpdate(ctx, NULL, &ignored, (const uint8_t *)aad, aad_len) != 1) goto done;
    if (!encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, XSL_WALLET_TAG_BYTES,
                                       (void *)(input + data_len)) != 1) goto done;
    if (data_len && EVP_CipherUpdate(ctx, scratch, &bytes, input, (int)data_len) != 1) goto done;
    if (bytes < 0 || (size_t)bytes > data_len) goto done;
    if (EVP_CipherFinal_ex(ctx, scratch + bytes, &tail) != 1) {
        if (!encrypt) result = XSL_WALLET_CRYPTO_AUTH;
        goto done;
    }
    if (tail < 0 || (size_t)tail != data_len - (size_t)bytes) goto done;
    if (encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, XSL_WALLET_TAG_BYTES,
                                      scratch + data_len) != 1) goto done;
    size_t copy_len = data_len + (encrypt ? XSL_WALLET_TAG_BYTES : 0);
    if (copy_len) memcpy(output, scratch, copy_len);
    result = XSL_WALLET_CRYPTO_OK;
done:
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_clear_free(scratch, allocated);
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

XslWalletCryptoResult xsl_wallet_encrypt(
    const uint8_t *pass, size_t pass_len, const uint8_t *plain, size_t plain_len,
    XslWalletEnvelope *m, uint8_t *cipher, size_t cipher_cap)
{
    if (!pass || !pass_len || pass_len > UINT32_MAX || (!plain && plain_len) ||
        plain_len > INT_MAX - EVP_MAX_BLOCK_LENGTH - XSL_WALLET_TAG_BYTES ||
        !m || !cipher || cipher_cap < plain_len + XSL_WALLET_TAG_BYTES)
        return XSL_WALLET_CRYPTO_INVALID;

    XslWalletEnvelope candidate = {
        XSL_WALLET_FORMAT_VERSION, DEFAULT_MEMORY, DEFAULT_TIME, DEFAULT_LANES, {0}, {0}
    };
    uint8_t salt[XSL_WALLET_SALT_BYTES], nonce[XSL_WALLET_NONCE_BYTES];
    if (RAND_bytes(salt, sizeof salt) != 1 || RAND_bytes(nonce, sizeof nonce) != 1)
        return XSL_WALLET_CRYPTO_BACKEND;
    encode_hex(salt, sizeof salt, candidate.salt_hex);
    encode_hex(nonce, sizeof nonce, candidate.nonce_hex);
    XslWalletCryptoResult result = wallet_aead(1, pass, pass_len, &candidate, plain, plain_len, cipher);
    if (result == XSL_WALLET_CRYPTO_OK) *m = candidate;
    return result;
}

XslWalletCryptoResult xsl_wallet_decrypt(
    const uint8_t *pass, size_t pass_len, const XslWalletEnvelope *m,
    const uint8_t *cipher, size_t cipher_len, uint8_t *plain, size_t plain_cap)
{
    if ((!pass && pass_len) || pass_len > UINT32_MAX || !valid_params(m) ||
        !cipher || cipher_len < XSL_WALLET_TAG_BYTES) return XSL_WALLET_CRYPTO_INVALID;
    size_t plain_len = cipher_len - XSL_WALLET_TAG_BYTES;
    if (plain_len > INT_MAX - EVP_MAX_BLOCK_LENGTH - XSL_WALLET_TAG_BYTES ||
        plain_cap < plain_len || (!plain && plain_len)) return XSL_WALLET_CRYPTO_INVALID;
    return wallet_aead(0, pass, pass_len, m, cipher, plain_len, plain);
}

void xsl_wallet_crypto_wipe(void *bytes, size_t len)
{
    if (len) OPENSSL_cleanse(bytes, len);
}
