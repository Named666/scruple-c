#define _POSIX_C_SOURCE 200809L
#include "wallet_create.h"
#include "wallet_write_internal.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_key.h"
#include "wallet_lock.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct { char *p; size_t n, cap; } Buffer;

static int add(Buffer *b, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(b->p + b->n, b->cap - b->n, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= b->cap - b->n) return 0;
    b->n += (size_t)n;
    return 1;
}

static void hex(char *dst, const unsigned char *data, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        dst[i * 2] = digits[data[i] >> 4];
        dst[i * 2 + 1] = digits[data[i] & 15];
    }
    dst[n * 2] = 0;
}

size_t xsl_wallet_make_record(const uint8_t *seed, uint32_t index, char *json, size_t cap,
                              char address[static XSL_ADDRESS_TEXT_MAX])
{
    unsigned char pub[XSL_SQISIGN_KEY_BYTES], sec[XSL_SQISIGN_SECRET_KEY_BYTES], hash[32];
    char pub_hex[2 * sizeof pub + 1], sec_hex[2 * sizeof sec + 1], hash_hex[65];
    int ok = seed ? xsl_wallet_keypair_from_master_seed(seed, index, pub, sec) :
                    xsl_sqi_keypair(pub, sec);
    int n = 0;
    if (ok && xsl_wallet_address_hash(pub, hash) &&
        xsl_address_format_legacy(1, hash, address, XSL_ADDRESS_TEXT_MAX)) {
        char prefix[32] = {0};
        if (seed) (void)snprintf(prefix, sizeof prefix, "\"index\":%" PRIu32 ",", index);
        hex(pub_hex, pub, sizeof pub);
        hex(sec_hex, sec, sizeof sec);
        hex(hash_hex, hash, sizeof hash);
        n = snprintf(json, cap, "{%s\"address\":\"%s\",\"addr_hash_hex\":\"%s\","
                                "\"pubkey_hex\":\"%s\",\"secret_key_hex\":\"%s\"}",
                     prefix, address, hash_hex, pub_hex, sec_hex);
    }
    xsl_wallet_crypto_wipe(sec, sizeof sec);
    xsl_wallet_crypto_wipe(sec_hex, sizeof sec_hex);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

static int wallet_json(Buffer *b, const unsigned char seed[static 64],
                       const uint8_t *entropy, size_t entropy_len, uint32_t count,
                       char first[static XSL_ADDRESS_TEXT_MAX])
{
    char seed_hex[129], entropy_hex[65];
    hex(seed_hex, seed, 64);
    hex(entropy_hex, entropy, entropy_len);
    int ok = add(b, "{\"master_seed_hex\":\"%s\",\"mnemonic_entropy_hex\":\"%s\","
                    "\"next_index\":%" PRIu32 ",\"next_receive_index\":%" PRIu32 ","
                    "\"next_change_index\":1,\"keys\":[", seed_hex, entropy_hex,
                 count ? count * 2 : 0, count * 2);
    xsl_wallet_crypto_wipe(seed_hex, sizeof seed_hex);
    xsl_wallet_crypto_wipe(entropy_hex, sizeof entropy_hex);
    char address[XSL_ADDRESS_TEXT_MAX];
    for (uint32_t i = 0; i < count && ok; ++i) {
        if (i && !add(b, ",")) return 0;
        size_t n = xsl_wallet_make_record(seed, i * 2, b->p + b->n, b->cap - b->n, address);
        if (!n) return 0;
        b->n += n;
        if (!i) strcpy(first, address);
    }
    return ok && add(b, "],\"pending_spent\":[],\"tx_history\":[],"
                       "\"frozen_outpoints\":[],\"labels\":{}}");
}

static int envelope(Buffer *b, const Buffer *wallet, const char *password)
{
    if (!password) return add(b, "{\"version\":1,\"encrypted\":false,\"wallet\":%.*s}\n", (int)wallet->n, wallet->p);
    XslWalletEnvelope env;
    const size_t n = wallet->n + XSL_WALLET_TAG_BYTES;
    unsigned char *cipher = malloc(n);
    if (!cipher) return 0;
    int ok = xsl_wallet_encrypt((const uint8_t *)password, strlen(password),
                                (const uint8_t *)wallet->p, wallet->n, &env, cipher, n)
                 == XSL_WALLET_CRYPTO_OK &&
             add(b, "{\"version\":%" PRIu32 ",\"encrypted\":true,\"kdf\":\"argon2id\","
                    "\"kdf_m_cost\":%" PRIu32 ",\"kdf_t_cost\":%" PRIu32 ",\"kdf_p_cost\":%" PRIu32 ","
                    "\"salt_hex\":\"%s\",\"nonce_hex\":\"%s\",\"ciphertext_hex\":\"",
                 env.version, env.kdf_m_cost, env.kdf_t_cost, env.kdf_p_cost,
                 env.salt_hex, env.nonce_hex);
    if (ok && b->cap - b->n > 2 * n) {
        hex(b->p + b->n, cipher, n);
        b->n += 2 * n;
        ok = add(b, "\"}\n");
    } else ok = 0;
    xsl_wallet_crypto_wipe(cipher, n);
    free(cipher);
    return ok;
}

int xsl_wallet_make_envelope(XslJsonView payload, const char *password, XslWalletBytes *out)
{
    size_t n = (size_t)(payload.end - payload.start);
    if (n > XSL_WALLET_FILE_MAX) return 0;
    Buffer inner = {.p = (char *)payload.start, .n = n};
    Buffer outer = {.cap = n * 2 + 512};
    outer.p = malloc(outer.cap);
    if (!outer.p) return 0;
    if (!envelope(&outer, &inner, password)) {
        xsl_wallet_bytes_wipe((XslWalletBytes){(unsigned char *)outer.p, outer.cap});
        return 0;
    }
    *out = (XslWalletBytes){(unsigned char *)outer.p, outer.n};
    return 1;
}

static XslWalletCreateResult destination(const char *path)
{
    struct stat st;
    if (!lstat(path, &st)) return XSL_WALLET_CREATE_EXISTS;
    return errno == ENOENT ? XSL_WALLET_CREATE_OK : XSL_WALLET_CREATE_IO;
}

static XslWalletCreateResult wallet_create(const char *path,
     const uint8_t *entropy, size_t entropy_len, uint32_t initial_keys, const char *password,
     char phrase[static XSL_BIP39_PHRASE_MAX], char first_address[static XSL_ADDRESS_TEXT_MAX],
     const XslWalletLock *lease)
{
    if (!path || !*path || !entropy || entropy_len < 16 || entropy_len > 32 ||
        entropy_len % 4 || initial_keys > XSL_WALLET_MAX_INITIAL_KEYS ||
        (password && !*password)) return XSL_WALLET_CREATE_INPUT;
    XslWalletCreateResult result = destination(path);
    if (result != XSL_WALLET_CREATE_OK) return result;
    XslWalletLock lock;
    const int owns_lock = !lease;
    if (owns_lock) {
        XslWalletLockStatus locking = xsl_wallet_lock_acquire(path, &lock);
        if (locking != XSL_WALLET_LOCK_OK)
            return locking == XSL_WALLET_LOCK_BUSY ? XSL_WALLET_CREATE_BUSY : XSL_WALLET_CREATE_IO;
        lease = &lock;
    } else if (!xsl_wallet_lock_matches(lease, path)) {
        return XSL_WALLET_CREATE_IO;
    }

    uint8_t seed[64];
    char words[XSL_BIP39_PHRASE_MAX] = {0}, address[XSL_ADDRESS_TEXT_MAX] = {0};
    Buffer json = {0}, file = {0};
    result = destination(path);
    if (result != XSL_WALLET_CREATE_OK) goto done;
    json.cap = 512 + (size_t)initial_keys * 1024;
    file.cap = json.cap * 2 + 512;
    json.p = malloc(json.cap);
    file.p = malloc(file.cap);
    if (!json.p || !file.p) {
        result = XSL_WALLET_CREATE_IO;
        goto done;
    }
    result = XSL_WALLET_CREATE_CRYPTO;
    if (!xsl_bip39_entropy_to_mnemonic_n(entropy, entropy_len, words, sizeof words) ||
        !xsl_bip39_mnemonic_to_seed(words, "", seed) ||
        !wallet_json(&json, seed, entropy, entropy_len, initial_keys, address) ||
        !envelope(&file, &json, password)) goto done;
    if (!xsl_wallet_lock_matches(lease, path)) { result = XSL_WALLET_CREATE_IO; goto done; }
    if (xsl_wallet_file_create_atomic_0600(path, file.p, file.n) != XSL_WALLET_FILE_OK) {
        result = destination(path);
        if (result == XSL_WALLET_CREATE_OK) result = XSL_WALLET_CREATE_IO;
        goto done;
    }
    memcpy(phrase, words, sizeof words);
    memcpy(first_address, address, sizeof address);
    result = XSL_WALLET_CREATE_OK;
done:
    if (file.p) xsl_wallet_crypto_wipe(file.p, file.cap);
    if (json.p) xsl_wallet_crypto_wipe(json.p, json.cap);
    free(file.p);
    free(json.p);
    xsl_wallet_crypto_wipe(words, sizeof words);
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    if (owns_lock) xsl_wallet_lock_release(&lock);
    return result;
}

XslWalletCreateResult xsl_wallet_create(const char *path, const uint8_t *entropy,
    size_t entropy_len, uint32_t initial_keys, const char *password,
    char phrase[static XSL_BIP39_PHRASE_MAX], char first_address[static XSL_ADDRESS_TEXT_MAX])
{
    return wallet_create(path, entropy, entropy_len, initial_keys, password, phrase,
                         first_address, NULL);
}

XslWalletCreateResult xsl_wallet_create_leased(const char *path, const uint8_t *entropy,
    size_t entropy_len, uint32_t initial_keys, const char *password,
    char phrase[static XSL_BIP39_PHRASE_MAX], char first_address[static XSL_ADDRESS_TEXT_MAX],
    const XslWalletLock *lease)
{
    if (!lease) return XSL_WALLET_CREATE_INPUT;
    return wallet_create(path, entropy, entropy_len, initial_keys, password, phrase,
                         first_address, lease);
}
