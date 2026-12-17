#include "wallet_vault_save.h"
#include "wallet_file.h"
#include "wallet_write_internal.h"
#include "wallet_multisig_pool.h"

#include <stdlib.h>
#include <string.h>

static XslVaultSave save_record(const char *path,
    XslWalletPassphrase pass, void *context, const XslWalletLock *lease,
    const struct stat *expected, XslNetwork network, const XslBackupRecord *record,
    const XslMultisigPublicPool *local, int (*cancelled)(void *), void *stop_context)
{
    const XslBackupPreview *preview = xsl_multisig_backup_record_preview(record);
    if (!path || !expected || !preview || network != preview->network) return XSL_VAULT_SAVE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_SAVE_LOCK;
    if (cancelled && cancelled(stop_context)) return XSL_VAULT_SAVE_CANCELLED;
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
    if (local) {
        uint8_t *derived = NULL;
        XslWalletMultisigPoolStatus checked = xsl_wallet_multisig_pool_document(&doc, preview->account,
            local->active_count, cancelled, NULL, stop_context, &derived);
        if (checked == XSL_WALLET_MS_POOL_CANCELLED) { result = XSL_VAULT_SAVE_CANCELLED; goto done; }
        if (checked != XSL_WALLET_MS_POOL_OK) goto done;
        int same = !memcmp(local->active, derived, (size_t)local->active_count * XSL_SQISIGN_KEY_BYTES);
        free(derived);
        if (!same) goto done;
    }
    XslVaultStage changed = local ? xsl_wallet_stage_new_vault(doc.payload, record, &payload) :
        xsl_wallet_stage_vault(doc.payload, record, &payload);
    if (changed == XSL_VAULT_STAGE_EXISTS) { result = XSL_VAULT_SAVE_EXISTS; goto done; }
    if (changed == XSL_VAULT_STAGE_UNCHANGED) { result = XSL_VAULT_SAVE_UNCHANGED; goto done; }
    if (changed == XSL_VAULT_STAGE_INVALID) goto done;
    if (doc.encrypted && payload.size > (XSL_WALLET_FILE_MAX - 512) / 2) goto done;
    result = XSL_VAULT_SAVE_IO;
    if (!xsl_wallet_edit_envelope(&doc, payload, &wrapped)) goto done;
    if (!xsl_wallet_lock_matches(lease, path)) { result = XSL_VAULT_SAVE_LOCK; goto done; }
    if (cancelled && cancelled(stop_context)) { result = XSL_VAULT_SAVE_CANCELLED; goto done; }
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

XslVaultSave xsl_wallet_save_restored_vault_leased(const char *path,
    XslWalletPassphrase pass, void *context, const XslWalletLock *lease,
    const struct stat *expected, XslNetwork network, const XslBackupRecord *record)
{
    return save_record(path, pass, context, lease, expected, network, record, NULL, NULL, NULL);
}

XslVaultSave xsl_wallet_save_new_vault_leased(const char *path,
    XslWalletPassphrase pass, void *password_context, const XslWalletLock *lease,
    const struct stat *expected, const XslMultisigFinal *final, const uint8_t session[8],
    const uint8_t local_key[XSL_SQISIGN_KEY_BYTES], uint64_t created_at,
    int (*cancelled)(void *), void *context)
{
    if (!path || !pass || !expected) return XSL_VAULT_SAVE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_SAVE_LOCK;
    XslBackupRecord *record = NULL;
    XslBackupCheck status = xsl_multisig_backup_record_from_final(final, XSL_DEVNET,
        session, local_key, created_at, cancelled, context, &record);
    if (status == XSL_BACKUP_CANCELLED) return XSL_VAULT_SAVE_CANCELLED;
    if (status != XSL_BACKUP_OK) return XSL_VAULT_SAVE_INVALID;
    const XslMultisigPublicPool *local = NULL;
    for (size_t i = 0; i < final->count; ++i) {
        if (!memcmp(final->pools[i].active, local_key, XSL_SQISIGN_KEY_BYTES)) {
            local = &final->pools[i];
            break;
        }
    }
    XslVaultSave result = local && !local->reserve_count ?
        save_record(path, pass, password_context, lease, expected, XSL_DEVNET,
                    record, local, cancelled, context) : XSL_VAULT_SAVE_INVALID;
    xsl_multisig_backup_record_free(record);
    return result;
}
