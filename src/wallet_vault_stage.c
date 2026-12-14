#include "wallet_vault_stage.h"
#include "wallet_write_internal.h"

#include <stdlib.h>
#include <string.h>

static XslVaultStage insert(XslJsonView payload, const unsigned char *where,
    const char *prefix, const unsigned char *record, size_t n, const char *suffix,
    XslWalletBytes *out)
{
    size_t left = strlen(prefix), right = strlen(suffix);
    if (n > XSL_WALLET_FILE_MAX - left - right) return XSL_VAULT_STAGE_INVALID;
    size_t size = left + n + right;
    unsigned char *value = malloc(size);
    if (!value) return XSL_VAULT_STAGE_INVALID;
    memcpy(value, prefix, left);
    memcpy(value + left, record, n);
    memcpy(value + left + n, suffix, right);
    XslWalletEdit edit = {{where, where}, xsl_wallet_span(value, size)};
    XslWalletBytes staged;
    int good = xsl_wallet_edit(payload, &edit, 1, &staged);
    free(value);
    if (!good) return XSL_VAULT_STAGE_INVALID;
    *out = staged;
    return XSL_VAULT_STAGE_ADDED;
}

static XslVaultStage stage(XslJsonView payload, const XslBackupRecord *verified,
                           XslWalletBytes *out, int create_only)
{
    static const char *const root_names[] = {"keys", "multisig_vaults"};
    static const char *const id_name[] = {"id"};
    static const char hex[] = "0123456789abcdef";
    XslJsonView root[2];
    size_t n;
    const unsigned char *record = xsl_multisig_backup_record_json(verified, &n);
    const XslBackupPreview *preview = xsl_multisig_backup_record_preview(verified);
    XslJsonArray keys;
    if (!out || !record || !xsl_json_fields(payload, root_names, root, 2) ||
        !xsl_json_array(root[0], &keys)) return XSL_VAULT_STAGE_INVALID;
    if (!root[1].start)
        return insert(payload, payload.end - 1, ",\"multisig_vaults\":[", record, n, "]", out);
    XslJsonArray list;
    if (!xsl_json_array(root[1], &list)) return XSL_VAULT_STAGE_INVALID;
    char expected[65];
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        uint8_t b = preview->identity.hash[i];
        expected[2*i] = hex[b >> 4];
        expected[2*i+1] = hex[b & 15];
    }
    expected[64] = 0;
    int next, have_entries = 0;
    XslJsonView element, id;
    while ((next = xsl_json_next(&list, &element)) > 0) {
        char value[65];
        size_t length;
        have_entries = 1;
        if (!xsl_json_fields(element, id_name, &id, 1) ||
            !xsl_json_utf8(id, value, sizeof value, &length) || length != 64)
            return XSL_VAULT_STAGE_INVALID;
        if (memcmp(value, expected, 64)) continue;
        if (create_only) return XSL_VAULT_STAGE_EXISTS;
        if ((size_t)(element.end - element.start) == n && !memcmp(element.start, record, n))
            return XSL_VAULT_STAGE_UNCHANGED;
        XslWalletEdit edit = {element, xsl_wallet_span(record, n)};
        XslWalletBytes staged;
        if (!xsl_wallet_edit(payload, &edit, 1, &staged)) return XSL_VAULT_STAGE_INVALID;
        *out = staged;
        return XSL_VAULT_STAGE_REPLACED;
    }
    if (next < 0) return XSL_VAULT_STAGE_INVALID;
    return insert(payload, root[1].end - 1, have_entries ? "," : "", record, n, "", out);
}

XslVaultStage xsl_wallet_stage_vault(XslJsonView payload, const XslBackupRecord *record, XslWalletBytes *out)
{
    return stage(payload, record, out, 0);
}

XslVaultStage xsl_wallet_stage_new_vault(XslJsonView payload, const XslBackupRecord *record, XslWalletBytes *out)
{
    return stage(payload, record, out, 1);
}
