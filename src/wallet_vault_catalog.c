#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"
#include "wallet_file.h"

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
    if (loaded != XSL_WALLET_VIEW_OK)
        return loaded == XSL_WALLET_VIEW_AUTH ? XSL_VAULT_PAGE_AUTH :
               loaded == XSL_WALLET_VIEW_INVALID ? XSL_VAULT_PAGE_INVALID : XSL_VAULT_PAGE_IO;
    XslWalletVaultPageStatus status = XSL_VAULT_PAGE_STALE;
    XslWalletVaultPage list = {.from = offset, .revision = doc.identity};
    if (expected && !xsl_wallet_file_identity_equal(expected, &doc.identity)) goto done;
    status = XSL_VAULT_PAGE_INVALID;
    if (!page(doc.payload, network, &list)) goto done;
    status = XSL_VAULT_PAGE_LOST_LEASE;
    if (!xsl_wallet_lock_matches(lease, path)) goto done;
    struct stat seen;
    status = XSL_VAULT_PAGE_STALE;
    if (lstat(path, &seen) || !S_ISREG(seen.st_mode) ||
        !xsl_wallet_file_identity_equal(&doc.identity, &seen)) goto done;
    *out = list;
    status = XSL_VAULT_PAGE_OK;
done:
    xsl_wallet_document_wipe(&doc);
    return status;
}
