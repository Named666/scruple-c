#ifndef XSL_WALLET_VAULT_SAVE_H
#define XSL_WALLET_VAULT_SAVE_H
#include "wallet_vault_stage.h"
#include "wallet_lock.h"

typedef enum {
    XSL_VAULT_SAVE_OK, XSL_VAULT_SAVE_UNCHANGED, XSL_VAULT_SAVE_INVALID,
    XSL_VAULT_SAVE_AUTH, XSL_VAULT_SAVE_LOCK, XSL_VAULT_SAVE_STALE,
    XSL_VAULT_SAVE_IO, XSL_VAULT_SAVE_UNCERTAIN
} XslVaultSave;

/* Only call after the user explicitly chose Save Restored Vault for this
 * record and wallet revision. Caller owns the existing wallet lease and
 * serializes operations. This is public metadata only, not key ownership,
 * signing, scanning or payment. On UNCERTAIN re-open before any retry. */
XslVaultSave xsl_wallet_save_restored_vault_leased(const char *path,
    XslWalletPassphrase pass, void *context, const XslWalletLock *lease,
    const struct stat *reviewed_revision, XslNetwork selected_network,
    const XslBackupRecord *verified);

#endif
