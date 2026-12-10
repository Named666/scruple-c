#ifndef XSL_WALLET_CRYPTO_H
#define XSL_WALLET_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

enum {
    XSL_WALLET_FORMAT_VERSION = 1,
    XSL_WALLET_SALT_BYTES = 16,
    XSL_WALLET_NONCE_BYTES = 12,
    XSL_WALLET_TAG_BYTES = 16
};

typedef struct {
    uint32_t version;
    uint32_t kdf_m_cost, kdf_t_cost, kdf_p_cost;
    char salt_hex[2 * XSL_WALLET_SALT_BYTES + 1];
    char nonce_hex[2 * XSL_WALLET_NONCE_BYTES + 1];
} XslWalletEnvelope;

typedef enum {
    XSL_WALLET_CRYPTO_OK = 0,
    XSL_WALLET_CRYPTO_INVALID,
    XSL_WALLET_CRYPTO_AUTH,
    XSL_WALLET_CRYPTO_BACKEND
} XslWalletCryptoResult;

/* Crypto layer of the Rust v1 encrypted wallet format. The caller owns JSON
 * serialization, strict field selection (encrypted=true, kdf="argon2id"),
 * wallet invariants and atomic/permissioned file replacement.
 *
 * Encrypt uses fresh random salt and nonce on every call. Outputs exact
 * lowercase hex metadata and ciphertext followed by the 16-byte tag.
 * A password is length-delimited; encryption rejects an empty password.
 * Buffers must hold input_len + TAG_BYTES and input_len - TAG_BYTES,
 * respectively. Writes occur only on success. Zero-length input/passphrase
 * on decrypt may use NULL only when its corresponding length is zero.
 * Writable outputs must not overlap the envelope object.
 * On success decrypted private bytes are owned by the caller: wipe promptly.
 */
XslWalletCryptoResult xsl_wallet_encrypt(
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *plaintext, size_t plaintext_len,
    XslWalletEnvelope *envelope, uint8_t *ciphertext, size_t ciphertext_capacity);

XslWalletCryptoResult xsl_wallet_decrypt(
    const uint8_t *passphrase, size_t passphrase_len,
    const XslWalletEnvelope *envelope, const uint8_t *ciphertext, size_t ciphertext_len,
    uint8_t *plaintext, size_t plaintext_capacity);

/* Wipe a caller-owned buffer whose private wallet bytes are no longer needed. */
void xsl_wallet_crypto_wipe(void *bytes, size_t len);

#endif
