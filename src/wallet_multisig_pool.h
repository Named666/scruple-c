#ifndef XSL_WALLET_MULTISIG_POOL_H
#define XSL_WALLET_MULTISIG_POOL_H

#include "wallet_document.h"
#include "multisig_cosign_verify.h"
#include "wallet_lock.h"

typedef enum {
    XSL_WALLET_MS_POOL_OK, XSL_WALLET_MS_POOL_INVALID, XSL_WALLET_MS_POOL_AUTH,
    XSL_WALLET_MS_POOL_LOCK, XSL_WALLET_MS_POOL_STALE, XSL_WALLET_MS_POOL_IO,
    XSL_WALLET_MS_POOL_CANCELLED, XSL_WALLET_MS_POOL_CRYPTO
} XslWalletMultisigPoolStatus;

typedef int (*XslWalletPoolCancel)(void *);
typedef void (*XslWalletPoolProgress)(void *, size_t completed, size_t total);

/* Return only an owned contiguous 83-byte public-key array (free with free).
 * Rust v0.0.7 saturates index arithmetic at UINT32_MAX. Output remains
 * untouched on any failure. Progress and cancellation run synchronously in
 * the caller's worker context; call neither with a reentrant wallet action. */
XslWalletMultisigPoolStatus xsl_wallet_multisig_pool(const uint8_t *seed,
    uint32_t account, uint32_t start, size_t count, XslWalletPoolCancel,
    XslWalletPoolProgress, void *job_context, uint8_t **public_keys);

/* Derive from an already-authenticated private wallet document. */
XslWalletMultisigPoolStatus xsl_wallet_multisig_pool_document(const XslWalletDocument *,
    uint32_t account, size_t count, XslWalletPoolCancel, XslWalletPoolProgress, void *, uint8_t **);

/* Check one exact saved public key against an authenticated encrypted
 * document's HD account/index. No full-pool derivation, key export, signing
 * or file access. Caller must own the document and protect its lease and
 * revision. Result unchanged on cancellation or invalid/failed derivation. */
XslWalletMultisigPoolStatus xsl_wallet_multisig_key_matches_document(
    const XslWalletDocument *, uint32_t account, uint32_t index,
    const uint8_t expected[static XSL_SQISIGN_KEY_BYTES], XslWalletPoolCancel,
    void *context, int *matches);

/* Read-only desktop adapter. Use only after explicit password entry for the
 * selected encrypted wallet. The caller holds and serializes the wallet
 * lease, and supplies the exact revision from before the prompt. A changed
 * path/revision or lost lock prevents returning keys. No wallet writes. */
XslWalletMultisigPoolStatus xsl_wallet_multisig_pool_leased(const char *path,
    XslWalletPassphrase, void *pass_context, const XslWalletLock *, const struct stat *,
    uint32_t account, size_t count, XslWalletPoolCancel, XslWalletPoolProgress,
    void *job_context, uint8_t **public_keys);

/* Internal signer capability scoped to one loaded encrypted HD document and
 * a verified account/index. It releases no key material. */
typedef struct {
    const XslWalletDocument *document;
    uint32_t account, index;
} XslWalletHdCosignKey;
int xsl_wallet_multisig_sign_document(void *, const uint8_t *, const XslHash, uint8_t *);
#endif
