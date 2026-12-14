#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"
#include "wallet_file.h"

#include <stdlib.h>
#include <string.h>

static int page(XslJsonView payload, XslNetwork network, XslWalletVaultPage *out)
{
    static const char *const names[] = {"multisig_vaults"};
    XslJsonView vaults, row;
    XslJsonArray items;
    if (!xsl_json_fields(payload, names, &vaults, 1)) return 0;
    if (!vaults.start) return out->from == 0;
    if (!xsl_json_array(vaults, &items)) return 0;
    int next;
    while ((next = xsl_json_next(&items, &row)) > 0) {
        if (out->total >= out->from && out->count < XSL_WALLET_VAULT_PAGE_MAX) {
            if (!xsl_multisig_saved_vault_summary(row, network, &out->rows[out->count])) return 0;
            ++out->count;
        }
        ++out->total;
    }
    return next == 0 && (out->from == 0 || out->from < out->total);
}

static XslWalletVaultPageStatus view_status(XslWalletViewResult loaded)
{
    return loaded == XSL_WALLET_VIEW_AUTH ? XSL_VAULT_PAGE_AUTH :
           loaded == XSL_WALLET_VIEW_INVALID ? XSL_VAULT_PAGE_INVALID : XSL_VAULT_PAGE_IO;
}

static XslWalletVaultPageStatus check_current(const char *path, const XslWalletLock *lease,
                                             const struct stat *revision)
{
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_PAGE_LOST_LEASE;
    struct stat seen;
    if (lstat(path, &seen) || !S_ISREG(seen.st_mode) ||
        !xsl_wallet_file_identity_equal(revision, &seen)) return XSL_VAULT_PAGE_STALE;
    return XSL_VAULT_PAGE_OK;
}

XslWalletVaultPageStatus xsl_wallet_saved_vaults_leased(const char *path,
    XslWalletPassphrase passphrase, void *context, const XslWalletLock *lease,
    XslNetwork network, size_t offset, const struct stat *expected, XslWalletVaultPage *out)
{
    if (!path || !out || (offset && !expected) ||
        (network != XSL_MAINNET && network != XSL_TESTNET && network != XSL_DEVNET))
        return XSL_VAULT_PAGE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_PAGE_LOST_LEASE;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path, 1, passphrase, context, &doc);
    if (loaded != XSL_WALLET_VIEW_OK) return view_status(loaded);
    XslWalletVaultPageStatus status = XSL_VAULT_PAGE_STALE;
    XslWalletVaultPage list = {.from = offset, .revision = doc.identity};
    if (expected && !xsl_wallet_file_identity_equal(expected, &doc.identity)) goto done;
    status = XSL_VAULT_PAGE_INVALID;
    if (!page(doc.payload, network, &list)) goto done;
    status = check_current(path, lease, &doc.identity);
    if (status != XSL_VAULT_PAGE_OK) goto done;
    *out = list;
done:
    xsl_wallet_document_wipe(&doc);
    return status;
}


static XslWalletVaultPageStatus selected_vault(XslJsonView payload, const char *expected_id,
    int (*cancelled)(void *), void *context, XslJsonView *out)
{
    static const char *const array_name[] = {"multisig_vaults"}, *const field_name[] = {"id"};
    XslJsonView array, row, id;
    XslJsonArray list;
    if (!xsl_json_fields(payload, array_name, &array, 1) || !xsl_json_array(array, &list))
        return XSL_VAULT_PAGE_INVALID;
    char decoded[2 * sizeof(XslHash) + 1];
    XslJsonView match = {0};
    int next;
    while ((next = xsl_json_next(&list, &row)) > 0) {
        if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
        size_t n;
        if (!xsl_json_fields(row, field_name, &id, 1) ||
            !xsl_json_utf8(id, decoded, sizeof decoded, &n) || n != sizeof decoded - 1)
            return XSL_VAULT_PAGE_INVALID;
        if (!memcmp(decoded, expected_id, n)) {
            if (match.start) return XSL_VAULT_PAGE_INVALID;
            match = row;
        }
    }
    if (next < 0 || !match.start) return XSL_VAULT_PAGE_INVALID;
    *out = match;
    return XSL_VAULT_PAGE_OK;
}

XslWalletVaultPageStatus xsl_wallet_vault_export_leased(const char *path,
    XslWalletPassphrase passphrase, void *password_context, const XslWalletLock *lease,
    XslNetwork network, const XslHash id, const struct stat *expected,
    int (*cancelled)(void *), void *context, unsigned char **out, size_t *length)
{
    if (!path || !out || !length || !id || !expected ||
        (network != XSL_MAINNET && network != XSL_TESTNET && network != XSL_DEVNET))
        return XSL_VAULT_PAGE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_PAGE_LOST_LEASE;
    if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path, 1, passphrase, password_context, &doc);
    if (loaded != XSL_WALLET_VIEW_OK) return view_status(loaded);
    XslWalletVaultPageStatus result = XSL_VAULT_PAGE_STALE;
    if (!xsl_wallet_file_identity_equal(expected, &doc.identity)) goto done;
    char expected_id[2 * sizeof(XslHash) + 1];
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(XslHash); ++i) {
        expected_id[2*i] = digits[id[i] >> 4];
        expected_id[2*i+1] = digits[id[i] & 15u];
    }
    expected_id[sizeof expected_id - 1] = 0;
    XslJsonView vault;
    result = selected_vault(doc.payload, expected_id, cancelled, context, &vault);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    unsigned char *json = NULL;
    size_t n;
    XslBackupCheck checked = xsl_multisig_backup_export(vault.start,
        (size_t)(vault.end - vault.start), network, cancelled, context, &json, &n);
    if (checked != XSL_BACKUP_OK) {
        result = checked == XSL_BACKUP_CANCELLED ? XSL_VAULT_PAGE_CANCELLED : XSL_VAULT_PAGE_INVALID;
        goto done;
    }
    result = check_current(path, lease, &doc.identity);
    if (result == XSL_VAULT_PAGE_OK && cancelled && cancelled(context)) result = XSL_VAULT_PAGE_CANCELLED;
    if (result == XSL_VAULT_PAGE_OK) {
        *out = json;
        *length = n;
    } else {
        free(json);
    }
done:
    xsl_wallet_document_wipe(&doc);
    return result;
}
