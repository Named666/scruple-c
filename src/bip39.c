#include "bip39.h"
#include "bip39_words.h"

#include <limits.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>
#include "utf8proc.h"

static void wipe(void *memory, size_t length);
static uint8_t *nfkd(const char *text, utf8proc_ssize_t *length);

static int word_index(const char *word, size_t len, unsigned *index)
{
    for (unsigned i = 0; i < 2048; ++i) {
        if (strlen(xsl_bip39_english[i]) == len &&
            memcmp(xsl_bip39_english[i], word, len) == 0) {
            *index = i;
            return 1;
        }
    }
    return 0;
}

static unsigned bit_at(const uint8_t *bits, unsigned bit)
{
    return (bits[bit / 8] >> (7u - (bit % 8))) & 1u;
}

int xsl_bip39_entropy_to_mnemonic_n(const uint8_t *entropy, size_t entropy_length,
                                    char *phrase, size_t capacity)
{
    if (!entropy || !phrase || capacity == 0 ||
        (entropy_length != 16 && entropy_length != 20 && entropy_length != 24 &&
         entropy_length != 28 && entropy_length != 32)) return 0;
    uint8_t bits[33] = {0}, digest[SHA256_DIGEST_LENGTH];
    memcpy(bits, entropy, entropy_length);
    if (!SHA256(entropy, entropy_length, digest)) return 0;
    const unsigned entropy_bits = (unsigned)(entropy_length * 8);
    const unsigned checksum_bits = (unsigned)(entropy_length / 4);
    for (unsigned i = 0; i < checksum_bits; ++i)
        if (bit_at(digest, i))
            bits[(entropy_bits + i) / 8] |= (uint8_t)(1u << (7u - ((entropy_bits + i) % 8)));
    const unsigned word_count = (entropy_bits + checksum_bits) / 11;
    size_t used = 0;
    int ok = 0;
    for (unsigned word = 0; word < word_count; ++word) {
        unsigned index = 0;
        for (unsigned j = 0; j < 11; ++j)
            index = (index << 1) | bit_at(bits, word * 11 + j);
        const char *text = xsl_bip39_english[index];
        const size_t len = strlen(text);
        const size_t need = len + (word != 0);
        if (used >= capacity || need > capacity - used - 1) goto cleanup;
        if (word != 0) phrase[used++] = ' ';
        memcpy(phrase + used, text, len);
        used += len;
    }
    phrase[used] = '\0';
    ok = 1;
cleanup:
    wipe(bits, sizeof bits);
    wipe(digest, sizeof digest);
    if (!ok) phrase[0] = '\0';
    return ok;
}

int xsl_bip39_entropy_to_mnemonic(const uint8_t *entropy, char *phrase, size_t capacity)
{
    return xsl_bip39_entropy_to_mnemonic_n(entropy, 32, phrase, capacity);
}

int xsl_bip39_mnemonic_to_entropy_n(const char *phrase, uint8_t entropy[static 32],
                                    size_t *entropy_length)
{
    if (!phrase || !entropy_length) return 0;
    uint8_t bits[33] = {0}, checksum[SHA256_DIGEST_LENGTH] = {0};
    utf8proc_ssize_t normalized_len = 0;
    uint8_t *normalized = nfkd(phrase, &normalized_len);
    if (!normalized) return 0;
    const char *p = (const char *)normalized;
    unsigned word_count = 0;
    int valid = 0;
    while (1) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p) break;
        if (word_count == 24) goto cleanup;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
        unsigned index;
        if (!word_index(start, (size_t)(p - start), &index)) goto cleanup;
        for (unsigned j = 0; j < 11; ++j)
            if ((index >> (10u - j)) & 1u)
                bits[(word_count * 11 + j) / 8] |=
                    (uint8_t)(1u << (7u - ((word_count * 11 + j) % 8)));
        ++word_count;
    }
    if (word_count != 12 && word_count != 15 && word_count != 18 &&
        word_count != 21 && word_count != 24) goto cleanup;
    const unsigned total_bits = word_count * 11;
    const unsigned entropy_bits = total_bits * 32 / 33;
    const unsigned checksum_bits = total_bits - entropy_bits;
    const size_t entropy_bytes = entropy_bits / 8;
    if (!SHA256(bits, entropy_bytes, checksum)) goto cleanup;
    for (unsigned i = 0; i < checksum_bits; ++i)
        if (bit_at(bits, entropy_bits + i) != bit_at(checksum, i)) goto cleanup;
    memset(entropy, 0, 32);
    memcpy(entropy, bits, entropy_bytes);
    *entropy_length = entropy_bytes;
    valid = 1;
cleanup:
    wipe(bits, sizeof bits);
    wipe(checksum, sizeof checksum);
    wipe(normalized, (size_t)normalized_len);
    free(normalized);
    return valid;
}

int xsl_bip39_mnemonic_to_entropy(const char *phrase, uint8_t *entropy)
{
    if (!entropy) return 0;
    size_t entropy_length;
    return xsl_bip39_mnemonic_to_entropy_n(phrase, entropy, &entropy_length);
}

static void wipe(void *memory, size_t length)
{
    volatile uint8_t *p = memory;
    while (length--) *p++ = 0;
}

static uint8_t *nfkd(const char *text, utf8proc_ssize_t *length)
{
    utf8proc_uint8_t *normalized = NULL;
    utf8proc_ssize_t n = utf8proc_map((const utf8proc_uint8_t *)text, 0,
                                      &normalized,
                                      UTF8PROC_NULLTERM | UTF8PROC_STABLE |
                                      UTF8PROC_COMPAT | UTF8PROC_DECOMPOSE);
    if (n < 0) return NULL;
    *length = n;
    return normalized;
}

int xsl_bip39_mnemonic_to_seed(const char *phrase, const char *passphrase,
                               uint8_t seed[static 64])
{
    uint8_t entropy[32];
    size_t entropy_length = 0;
    char canonical[XSL_BIP39_PHRASE_MAX];
    utf8proc_ssize_t phrase_len = 0, pass_len = 0;
    uint8_t *normalized_phrase = NULL, *normalized_pass = NULL;
    uint8_t *salt = NULL;
    int ok = 0;
    if (!phrase) return 0;
    if (!passphrase) passphrase = "";
    if (!xsl_bip39_mnemonic_to_entropy_n(phrase, entropy, &entropy_length) ||
        !xsl_bip39_entropy_to_mnemonic_n(entropy, entropy_length,
                                         canonical, sizeof canonical))
        goto done;
    normalized_phrase = nfkd(canonical, &phrase_len);
    normalized_pass = nfkd(passphrase, &pass_len);
    if (!normalized_phrase || !normalized_pass || phrase_len > INT_MAX ||
        pass_len > INT_MAX - 8)
        goto done;
    const size_t salt_len = (size_t)pass_len + 8;
    if (salt_len > INT_MAX) goto done;
    salt = malloc(salt_len);
    if (!salt) goto done;
    memcpy(salt, "mnemonic", 8);
    memcpy(salt + 8, normalized_pass, (size_t)pass_len);
    ok = PKCS5_PBKDF2_HMAC((const char *)normalized_phrase, (int)phrase_len,
                           salt, (int)salt_len, 2048, EVP_sha512(), 64, seed) == 1;
done:
    if (!ok) memset(seed, 0, 64);
    if (normalized_phrase) {
        wipe(normalized_phrase, (size_t)phrase_len);
        free(normalized_phrase);
    }
    if (normalized_pass) {
        wipe(normalized_pass, (size_t)pass_len);
        free(normalized_pass);
    }
    if (salt) {
        wipe(salt, (size_t)pass_len + 8);
        free(salt);
    }
    wipe(entropy, sizeof entropy);
    wipe(canonical, sizeof canonical);
    return ok;
}
