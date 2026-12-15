#ifndef XSL_WALLET_VAULT_CATALOG_H
#define XSL_WALLET_VAULT_CATALOG_H
#include "multisig_backup_json.h"
#include "wallet_document.h"
#include "wallet_lock.h"
#include "rpc_client.h"
#include "wallet_cosign_inspect.h"

enum { XSL_WALLET_VAULT_PAGE_MAX = 16 };
typedef struct {
    XslSavedVault rows[XSL_WALLET_VAULT_PAGE_MAX];
    struct stat revision;
    size_t from, count, total;
} XslWalletVaultPage;

typedef enum {
    XSL_VAULT_PAGE_OK, XSL_VAULT_PAGE_INVALID, XSL_VAULT_PAGE_AUTH,
    XSL_VAULT_PAGE_LOST_LEASE, XSL_VAULT_PAGE_STALE, XSL_VAULT_PAGE_IO,
    XSL_VAULT_PAGE_CANCELLED, XSL_VAULT_PAGE_NODE, XSL_VAULT_PAGE_TIP_CHANGED,
    XSL_VAULT_PAGE_UNRELATED, XSL_VAULT_PAGE_PENDING
} XslWalletVaultPageStatus;

/* Authenticate and view the saved public vault page under the existing wallet
 * lease. Always pass the first page's revision when paging beyond offset 0.
 * Stored cursor address only, no network requests or state changes. */
XslWalletVaultPageStatus xsl_wallet_saved_vaults_leased(const char *wallet,
    XslWalletPassphrase, void *context, const XslWalletLock *, XslNetwork,
    size_t offset, const struct stat *expected, XslWalletVaultPage *);

/* Read one exact selected public vault from the catalog revision. Returns an
 * owned, Rust-loadable public backup on success. The caller manages the
 * password context and lease. No writes, clipboard access, or network I/O. */
XslWalletVaultPageStatus xsl_wallet_vault_export_leased(const char *path,
    XslWalletPassphrase, void *password_context, const XslWalletLock *,
    XslNetwork, const XslHash id, const struct stat *expected,
    int (*cancelled)(void *), void *context, unsigned char **out, size_t *length);

typedef struct {
    XslMultisigReceive address;
    XslHash tip;
    uint64_t height;
    int legacy;
} XslWalletVaultReceive;

/* Query the selected vault's public receive candidates using the local node's
 * seen-address index plus pending outputs, under one pinned cookie and stable
 * active tip. The result is a local observation, not a global proof, and never
 * reserves, advances, or signs. Legacy and exhausted results are not fresh. */
XslWalletVaultPageStatus xsl_wallet_vault_receive_leased(const char *path,
    XslWalletPassphrase, void *password_context, const XslWalletLock *,
    const XslRpcClient *, XslNetwork, const XslHash id, const struct stat *expected,
    int (*cancelled)(void *), void *context, XslWalletVaultReceive *);

/* Compare an existing private-devnet inspection with an explicitly selected
 * vault at the catalog revision under the caller's lease. This is a
 * read-only wallet snapshot, not a UTXO recheck or permission to sign. */
XslWalletVaultPageStatus xsl_wallet_cosign_vault_match_leased(const char *path,
    XslWalletPassphrase, void *password_context, const XslWalletLock *,
    const XslHash id, const struct stat *expected, const XslCosignInspection *,
    int (*cancelled)(void *), void *context, XslSavedVaultOutputMatch *);

typedef struct {
    uint32_t index;
    int hd_checked; /* zero for a plaintext or non-HD wallet or legacy vault */
    uint16_t local_mask, approved_local_mask;
    int stored_checked; /* only from an unlocked, encrypted selected vault */
    uint16_t stored_mask, approved_stored_mask;
    uint8_t single_stored_key[XSL_SQISIGN_KEY_BYTES]; /* only one eligible unapproved stored key */

} XslWalletHdOwnerApproval;

/* Read-only eligibility for one verified input owner, only in the explicitly
 * selected saved rotating vault. Covers the confirmed HD path; does not
 * inspect legacy stored secret keys or assert permission to sign. */
XslWalletVaultPageStatus xsl_wallet_cosign_hd_owner_leased(const char *path,
    XslWalletPassphrase, void *password_context, const XslWalletLock *, const XslHash id,
    const struct stat *expected, const XslCosignInspection *, size_t owner,
    int (*cancelled)(void *), void *context, XslWalletHdOwnerApproval *);

enum { XSL_HD_OWNER_REVIEW_LIMIT = 16 };
typedef struct {
    XslSavedVaultOutputMatch outputs;
    XslWalletHdOwnerApproval owners[XSL_MAX_TX_IO]; /* original review order */
} XslWalletSavedVaultReview;

/* One document load; bounded HD and stored-key checks for matching vault owners.
 * Unchecked rows do not attest that no corresponding key exists. */
XslWalletVaultPageStatus xsl_wallet_cosign_vault_review_leased(const char *path,
    XslWalletPassphrase, void *password_context, const XslWalletLock *, const XslHash id,
    const struct stat *expected, const XslCosignInspection *,
    int (*cancelled)(void *), void *context, XslWalletSavedVaultReview *);

/* Authorize one exact HD key in a reviewed, explicitly selected rotating
 * devnet vault. Caller serializes the live lease and supplies a freshly
 * entered native passphrase and the immutable displayed inspection.
 * Before signing and before returning, recheck active and pending inputs.
 * No wallet writes, reservation, submission or other network side effects.
 * On success the returned tagged request is caller-owned; on error all
 * outputs are unchanged. The caller must drop it if the review closed. */
XslWalletVaultPageStatus xsl_wallet_cosign_sign_hd_leased(const char *, XslWalletPassphrase,
    void *password_context, const XslWalletLock *, const struct stat *, const XslHash vault,
    const XslRpcPin *, const XslCosignRequest *, const XslCosignInspection *, size_t owner,
    int (*cancelled)(void *), void *context, char **out, size_t *length, size_t *added);

/* Same guards as HD approval, but only for the explicitly approved public
 * key stored in this encrypted wallet's keys array and present at the
 * selected vault's matching (legacy or rotating) active slot. Duplicated
 * records and nonmembers are refused. No fallback to HD or another key. */
XslWalletVaultPageStatus xsl_wallet_cosign_sign_stored_leased(const char *, XslWalletPassphrase,
    void *password_context, const XslWalletLock *, const struct stat *, const XslHash vault,
    const XslRpcPin *, const XslCosignRequest *, const XslCosignInspection *, size_t owner,
    const uint8_t public_key[XSL_SQISIGN_KEY_BYTES], int (*cancelled)(void *), void *context,
    char **out, size_t *length, size_t *added);

#endif
