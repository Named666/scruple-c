#ifndef XSL_WALLET_VAULT_CATALOG_H
#define XSL_WALLET_VAULT_CATALOG_H
#include "multisig_backup_json.h"
#include "wallet_document.h"
#include "wallet_lock.h"

enum { XSL_WALLET_VAULT_PAGE_MAX = 16 };
typedef struct {
    XslSavedVault rows[XSL_WALLET_VAULT_PAGE_MAX];
    struct stat revision;
    size_t from, count, total;
} XslWalletVaultPage;

typedef enum {
    XSL_VAULT_PAGE_OK, XSL_VAULT_PAGE_INVALID, XSL_VAULT_PAGE_AUTH,
    XSL_VAULT_PAGE_LOST_LEASE, XSL_VAULT_PAGE_STALE, XSL_VAULT_PAGE_IO
} XslWalletVaultPageStatus;

/* Authenticate and view the saved public vault page under the existing wallet
 * lease. Always pass the first page's revision when paging beyond offset 0.
 * Stored cursor address only, no network requests or state changes. */
XslWalletVaultPageStatus xsl_wallet_saved_vaults_leased(const char *wallet,
    XslWalletPassphrase, void *context, const XslWalletLock *, XslNetwork,
    size_t offset, const struct stat *expected, XslWalletVaultPage *);

#endif
