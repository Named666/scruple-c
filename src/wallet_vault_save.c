#include "wallet_vault_save.h"
#include "wallet_file.h"
#include "wallet_write_internal.h"

XslVaultSave xsl_wallet_save_restored_vault_leased(const char *path,
    XslWalletPassphrase pass, void *context, const XslWalletLock *lease,
    const struct stat *expected, XslNetwork network, const XslBackupRecord *record)
{
    const XslBackupPreview *preview = xsl_multisig_backup_record_preview(record);
    if (!path || !expected || !preview || network != preview->network) return XSL_VAULT_SAVE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_SAVE_LOCK;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path, 1, pass, context, &doc);
    if (loaded != XSL_WALLET_VIEW_OK)
        return loaded == XSL_WALLET_VIEW_AUTH ? XSL_VAULT_SAVE_AUTH :
               loaded == XSL_WALLET_VIEW_INVALID ? XSL_VAULT_SAVE_INVALID : XSL_VAULT_SAVE_IO;
    XslWalletBytes payload = {0}, wrapped = {0};
    XslVaultSave result = XSL_VAULT_SAVE_STALE;
    if (!xsl_wallet_file_identity_equal(expected, &doc.identity)) goto done;
    result = XSL_VAULT_SAVE_INVALID;
    if (!xsl_wallet_validate_key_material(doc.payload)) goto done;
    XslVaultStage changed = xsl_wallet_stage_vault(doc.payload, record, &payload);
    if (changed == XSL_VAULT_STAGE_UNCHANGED) { result = XSL_VAULT_SAVE_UNCHANGED; goto done; }
    if (changed == XSL_VAULT_STAGE_INVALID) goto done;
    if (doc.encrypted && payload.size > (XSL_WALLET_FILE_MAX - 512) / 2) goto done;
    result = XSL_VAULT_SAVE_IO;
    if (!xsl_wallet_edit_envelope(&doc, payload, &wrapped)) goto done;
    if (!xsl_wallet_lock_matches(lease, path)) { result = XSL_VAULT_SAVE_LOCK; goto done; }
    switch (xsl_wallet_file_replace_durable_0600(path, wrapped.data, wrapped.size, expected)) {
    case XSL_WALLET_FILE_OK: result = XSL_VAULT_SAVE_OK; break;
    case XSL_WALLET_FILE_UNCERTAIN: result = XSL_VAULT_SAVE_UNCERTAIN; break;
    case XSL_WALLET_FILE_INVALID: result = XSL_VAULT_SAVE_STALE; break;
    default: break;
    }
done:
    xsl_wallet_bytes_wipe(wrapped);
    xsl_wallet_bytes_wipe(payload);
    xsl_wallet_document_wipe(&doc);
    return result;
}
