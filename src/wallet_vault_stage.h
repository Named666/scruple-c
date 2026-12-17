#ifndef XSL_WALLET_VAULT_STAGE_H
#define XSL_WALLET_VAULT_STAGE_H
#include "multisig_backup_json.h"
#include "wallet_document.h"

typedef enum {
    XSL_VAULT_STAGE_INVALID, XSL_VAULT_STAGE_ADDED, XSL_VAULT_STAGE_REPLACED,
    XSL_VAULT_STAGE_UNCHANGED, XSL_VAULT_STAGE_EXISTS
} XslVaultStage;

/* Stage v0.0.7 keyed upsert in an already loaded wallet payload. No disk
 * access, wallet lease or approval: callers must hold the exact reviewed
 * wallet revision and do those checks before any real write. No claim of
 * cosigner key possession. Out changes only on ADDED or REPLACED. */
XslVaultStage xsl_wallet_stage_vault(XslJsonView wallet_payload, const XslBackupRecord *verified,
                                   XslWalletBytes *out);
/* Like staging an upsert, except an existing ID never changes output. */
XslVaultStage xsl_wallet_stage_new_vault(XslJsonView, const XslBackupRecord *, XslWalletBytes *);
#endif
