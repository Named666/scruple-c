#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"
#include "wallet_file.h"
#include "wallet_multisig_pool.h"
#include "wallet_payment_internal.h"
#include "wallet_sqi.h"
#include "wallet_crypto.h"
#include "sqi_verify_ref.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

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


static void hash_hex(const XslHash hash, char hex[static 65])
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(XslHash); ++i) {
        hex[2*i] = digits[hash[i] >> 4];
        hex[2*i+1] = digits[hash[i] & 15u];
    }
    hex[64] = 0;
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
    hash_hex(id, expected_id);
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


static uint64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return 0;
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

typedef struct {
    const XslRpcPin *pin;
    int (*cancelled)(void *);
    void *context;
    XslWalletVaultPageStatus status;
    uint64_t deadline;
} VaultSeen;

static int query_seen(void *opaque, const XslHash *hashes, size_t count, unsigned char *seen)
{
    VaultSeen *s = opaque;
    if (!count || count > XSL_VAULT_SEEN_BATCH) return 0;
    if (s->cancelled && s->cancelled(s->context)) {
        s->status = XSL_VAULT_PAGE_CANCELLED;
        return 0;
    }
    const uint64_t now = monotonic_ms();
    if (!now || now >= s->deadline) {
        s->status = XSL_VAULT_PAGE_NODE;
        return 0;
    }
    char encoded[XSL_VAULT_SEEN_BATCH][65];
    const char *args[XSL_VAULT_SEEN_BATCH];
    for (size_t i = 0; i < count; ++i) {
        hash_hex(hashes[i], encoded[i]);
        args[i] = encoded[i];
    }
    XslRpcAnswer response;
    if (xsl_rpc_pinned_read(s->pin, XSL_RPC_READ_SEEN, 0, args, count, &response) != XSL_RPC_CALL_OK) {
        s->status = XSL_VAULT_PAGE_NODE;
        return 0;
    }
    memset(seen, 0, count);
    XslJsonArray list;
    XslJsonView row;
    int next = -1;
    size_t rows = 0;
    if (xsl_json_array(response.result, &list))
        while ((next = xsl_json_next(&list, &row)) > 0) {
            char value[65];
            size_t n;
            if (++rows > count || !xsl_json_utf8(row, value, sizeof value, &n) || n != 64) break;
            int known = 0, duplicate = 0;
            for (size_t i = 0; i < count; ++i)
                if (!memcmp(value, encoded[i], 64)) {
                    known = 1;
                    duplicate |= seen[i];
                    seen[i] = 1;
                }
            if (!known || duplicate) break;
        }
    xsl_rpc_answer_free(&response);
    if (next) s->status = XSL_VAULT_PAGE_NODE;
    return next == 0;
}

XslWalletVaultPageStatus xsl_wallet_vault_receive_leased(const char *path,
    XslWalletPassphrase passphrase, void *password_context, const XslWalletLock *lease,
    const XslRpcClient *rpc, XslNetwork network, const XslHash id, const struct stat *expected,
    int (*cancelled)(void *), void *context, XslWalletVaultReceive *out)
{
    if (!path || !out || !rpc || !id || !expected ||
        (network != XSL_MAINNET && network != XSL_TESTNET && network != XSL_DEVNET))
        return XSL_VAULT_PAGE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_PAGE_LOST_LEASE;
    if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path, 1, passphrase, password_context, &doc);
    if (loaded != XSL_WALLET_VIEW_OK) return view_status(loaded);
    XslWalletVaultPageStatus result = XSL_VAULT_PAGE_STALE;
    XslRpcPin *node = NULL;
    if (!xsl_wallet_file_identity_equal(expected, &doc.identity)) goto done;
    char expected_id[65];
    hash_hex(id, expected_id);
    XslJsonView vault;
    result = selected_vault(doc.payload, expected_id, cancelled, context, &vault);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    result = XSL_VAULT_PAGE_NODE;
    XslWalletTip before, after;
    XslRpcCallResult error;
    if (xsl_rpc_pin(rpc, &node) != XSL_RPC_CALL_OK ||
        xsl_wallet_read_tip(node, network, &before, &error) != XSL_PREVIEW_OK) goto done;
    const uint64_t now = monotonic_ms();
    if (!now) goto done;
    VaultSeen seen = {node, cancelled, context, XSL_VAULT_PAGE_INVALID, now + 15000};
    XslWalletVaultReceive reply = {.height = before.height};
    if (!xsl_multisig_saved_vault_receive(vault, network, query_seen, &seen, &reply.address, &reply.legacy)) {
        result = seen.status;
        goto done;
    }
    /* Recheck a selected candidate against the current mempool before
     * reporting it. A moving tip, eviction or later tx is not a reservation. */
    if (!reply.legacy && !reply.address.exhausted) {
        unsigned char flag;
        if (!query_seen(&seen, (const XslHash *)&reply.address.identity.hash, 1, &flag)) {
            result = seen.status;
            goto done;
        }
        if (flag) { result = XSL_VAULT_PAGE_TIP_CHANGED; goto done; }
    }
    if (xsl_wallet_read_tip(node, network, &after, &error) != XSL_PREVIEW_OK) goto done;
    if (before.height != after.height || memcmp(before.id, after.id, sizeof before.id)) {
        result = XSL_VAULT_PAGE_TIP_CHANGED;
        goto done;
    }
    if (cancelled && cancelled(context)) { result = XSL_VAULT_PAGE_CANCELLED; goto done; }
    result = check_current(path, lease, &doc.identity);
    if (result == XSL_VAULT_PAGE_OK) {
        memcpy(reply.tip, before.id, sizeof reply.tip);
        *out = reply;
    }
done:
    xsl_rpc_unpin(node);
    xsl_wallet_document_wipe(&doc);
    return result;
}

/* Negative values distinguish no matching primary from not checking HD. */
enum { HD_PRIMARY_NONE = -1, HD_PRIMARY_UNCHECKED = -2 };

static XslWalletVaultPageStatus hd_primary(const XslWalletDocument *doc, const XslSavedVaultOwnerSlot *slot,
    int (*cancelled)(void *), void *context, int *position)
{
    *position = HD_PRIMARY_UNCHECKED;
    if (!doc->encrypted || slot->active_count < 2) return XSL_VAULT_PAGE_OK;
    static const char *const names[] = {"master_seed_hex"};
    XslJsonView seed;
    if (!xsl_json_fields(doc->payload, names, &seed, 1)) return XSL_VAULT_PAGE_INVALID;
    if (!seed.start || xsl_json_null(seed)) return XSL_VAULT_PAGE_OK;
    *position = HD_PRIMARY_NONE;
    for (unsigned i = 0; i < slot->descriptor.key_count; ++i) {
        int matches;
        XslWalletMultisigPoolStatus r = xsl_wallet_multisig_key_matches_document(doc,
            slot->account, 0, slot->primary[i], cancelled, context, &matches);
        if (r == XSL_WALLET_MS_POOL_CANCELLED) return XSL_VAULT_PAGE_CANCELLED;
        if (r != XSL_WALLET_MS_POOL_OK) return XSL_VAULT_PAGE_INVALID;
        if (matches) { *position = (int)i; break; }
    }
    return XSL_VAULT_PAGE_OK;
}

static XslWalletVaultPageStatus hd_for_slot(const XslWalletDocument *doc,
    const XslSavedVaultOwnerSlot *slot, const XslCosignApproval *owner, int primary,
    int (*cancelled)(void *), void *context, XslWalletHdOwnerApproval *out)
{
    XslWalletHdOwnerApproval result = {.index = slot->index, .hd_checked = primary >= HD_PRIMARY_NONE};
    if (primary >= 0) {
        int matches = 1;
        if (slot->index) {
            XslWalletMultisigPoolStatus r = xsl_wallet_multisig_key_matches_document(doc,
                slot->account, slot->index, slot->at_slot[primary], cancelled, context, &matches);
            if (r == XSL_WALLET_MS_POOL_CANCELLED) return XSL_VAULT_PAGE_CANCELLED;
            if (r != XSL_WALLET_MS_POOL_OK) return XSL_VAULT_PAGE_INVALID;
        }
        if (matches) {
            unsigned j = 0, count = slot->descriptor.key_count;
            while (j < count && memcmp(slot->at_slot[primary], slot->descriptor.keys[j], XSL_SQISIGN_KEY_BYTES)) ++j;
            if (j == count) return XSL_VAULT_PAGE_INVALID;
            result.local_mask = (uint16_t)(1u << j);
        }
    }
    result.approved_local_mask = owner->valid_key_mask & result.local_mask;
    *out = result;
    return XSL_VAULT_PAGE_OK;
}

typedef struct {
    const XslWalletDocument *doc;
    const XslCosignApproval *approvals;
    XslWalletHdOwnerApproval *output;
    int (*cancelled)(void *);
    void *context;
    unsigned count;
    int primary, stopped;
} HdReview;

static void inspect_stored_keys(HdReview *work, const XslSavedVaultOwnerSlot *slot,
                                size_t owner)
{
    static const char *const names[] = {"keys"}, *const secret_field[] = {"secret_key_hex"};
    XslJsonView keys, row;
    XslJsonArray records;
    if (!work->doc->encrypted || !xsl_json_fields(work->doc->payload,names,&keys,1) ||
        !xsl_json_array(keys,&records)) return;
    uint16_t seen = 0, duplicate = 0, valid = 0;
    int next;
    while ((next = xsl_json_next(&records,&row)) > 0) {
        if (work->cancelled && work->cancelled(work->context)) { work->stopped = 1; return; }
        XslWalletPublicKey record;
        uint8_t key[XSL_SQISIGN_KEY_BYTES];
        if (!xsl_wallet_read_key(row,&record,0) || !xsl_wallet_unhex(record.pubkey,2*sizeof key,key))
            return;
        for (size_t i = 0; i < slot->descriptor.key_count; ++i) {
            if (memcmp(key,slot->descriptor.keys[i],sizeof key)) continue;
            uint16_t bit = (uint16_t)(1u << i);
            if (seen & bit) duplicate |= bit;
            seen |= bit;
            XslJsonView secret;
            size_t length;
            if (xsl_json_fields(row,secret_field,&secret,1) &&
                xsl_rpc_json_text(&secret,NULL,0,&length) && length == 2*XSL_SQISIGN_SECRET_KEY_BYTES &&
                xsl_wallet_read_key(row,&record,1)) valid |= bit;
            break;
        }
    }
    if (next != 0) return;
    XslWalletHdOwnerApproval *out = &work->output[owner];
    out->stored_checked = 1;
    out->stored_mask = valid & (uint16_t)~duplicate;
    out->approved_stored_mask = out->stored_mask & work->approvals[owner].valid_key_mask;
    uint16_t awaiting = out->stored_mask & (uint16_t)~out->approved_stored_mask;
    if (awaiting && !(awaiting & (awaiting - 1u))) {
        for (size_t i = 0; i < slot->descriptor.key_count; ++i)
            if (awaiting & (1u << i)) {
                memcpy(out->single_stored_key,slot->descriptor.keys[i],XSL_SQISIGN_KEY_BYTES);
                break;
            }
    }
}

static void visit_hd(void *opaque, size_t i, const XslSavedVaultOwnerSlot *slot)
{
    HdReview *work = opaque;
    if (work->stopped || work->count >= XSL_HD_OWNER_REVIEW_LIMIT) return;
    if (work->count++ == 0) {
        XslWalletVaultPageStatus r = hd_primary(work->doc, slot, work->cancelled, work->context, &work->primary);
        if (r == XSL_VAULT_PAGE_CANCELLED) { work->stopped = 1; return; }
        if (r != XSL_VAULT_PAGE_OK) work->primary = HD_PRIMARY_UNCHECKED;
    }
    /* Optional HD errors leave this row unchecked, not the fee/return classification. */
    if (hd_for_slot(work->doc, slot, &work->approvals[i], work->primary, work->cancelled,
        work->context, &work->output[i]) == XSL_VAULT_PAGE_CANCELLED) work->stopped = 1;
    work->output[i].index = slot->index;
    if (!work->stopped) inspect_stored_keys(work,slot,i);
}

static XslWalletVaultPageStatus review_leased(const char *path,
    XslWalletPassphrase passphrase, void *password_context, const XslWalletLock *lease,
    const XslHash id, const struct stat *expected, const XslCosignInspection *review,
    int (*cancelled)(void *), void *context, XslSavedVaultOutputMatch *out,
    XslWalletHdOwnerApproval *hd)
{
    if (!path || !id || !expected || !review || !out) return XSL_VAULT_PAGE_INVALID;
    if (!xsl_wallet_lock_matches(lease,path)) return XSL_VAULT_PAGE_LOST_LEASE;
    if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path,1,passphrase,password_context,&doc);
    if (loaded != XSL_WALLET_VIEW_OK) return view_status(loaded);
    XslWalletVaultPageStatus result = XSL_VAULT_PAGE_STALE;
    if (!xsl_wallet_file_identity_equal(expected,&doc.identity)) goto done;
    char hex[65];
    hash_hex(id,hex);
    XslJsonView saved;
    result = selected_vault(doc.payload,hex,cancelled,context,&saved);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    XslSavedVaultOutputMatch checked;
    HdReview work = {.doc = &doc, .approvals = review->transaction.approvals, .output = hd,
        .cancelled = cancelled, .context = context};
    XslSavedVaultMatchStatus match = xsl_multisig_saved_vault_review(saved,XSL_DEVNET,
        review->transaction.approvals,review->transaction.authorizations,review->outputs,review->output_count,
        cancelled,context,hd ? visit_hd : NULL,&work,&checked);
    if (work.stopped) { result = XSL_VAULT_PAGE_CANCELLED; goto done; }
    if (match != XSL_VAULT_MATCH_OK) {
        result = match == XSL_VAULT_MATCH_CANCELLED ? XSL_VAULT_PAGE_CANCELLED :
                 match == XSL_VAULT_MATCH_UNRELATED ? XSL_VAULT_PAGE_UNRELATED : XSL_VAULT_PAGE_INVALID;
        goto done;
    }
    result = XSL_VAULT_PAGE_INVALID;
    if (checked.vault_total + checked.external_total != review->transaction.amounts.output_total) goto done;
    result = check_current(path,lease,&doc.identity);
    if (result == XSL_VAULT_PAGE_OK && cancelled && cancelled(context)) result = XSL_VAULT_PAGE_CANCELLED;
    if (result == XSL_VAULT_PAGE_OK) *out = checked;
done:
    xsl_wallet_document_wipe(&doc);
    return result;
}

XslWalletVaultPageStatus xsl_wallet_cosign_vault_match_leased(const char *path,
    XslWalletPassphrase passphrase, void *password_context, const XslWalletLock *lease,
    const XslHash id, const struct stat *expected, const XslCosignInspection *review,
    int (*cancelled)(void *), void *context, XslSavedVaultOutputMatch *out)
{
    return review_leased(path, passphrase, password_context, lease, id, expected, review,
        cancelled, context, out, NULL);
}

XslWalletVaultPageStatus xsl_wallet_cosign_vault_review_leased(const char *path,
    XslWalletPassphrase passphrase, void *password_context, const XslWalletLock *lease,
    const XslHash id, const struct stat *expected, const XslCosignInspection *review,
    int (*cancelled)(void *), void *context, XslWalletSavedVaultReview *out)
{
    if (!out) return XSL_VAULT_PAGE_INVALID;
    XslWalletSavedVaultReview checked = {0};
    XslWalletVaultPageStatus r = review_leased(path, passphrase, password_context, lease,
        id, expected, review, cancelled, context, &checked.outputs, checked.owners);
    if (r == XSL_VAULT_PAGE_OK) *out = checked;
    return r;
}

XslWalletVaultPageStatus xsl_wallet_cosign_hd_owner_leased(const char *path,
    XslWalletPassphrase passphrase, void *password_context, const XslWalletLock *lease,
    const XslHash id, const struct stat *expected, const XslCosignInspection *review, size_t i,
    int (*cancelled)(void *), void *context, XslWalletHdOwnerApproval *out)
{
    if (!path || !id || !expected || !review || !out ||
        i >= review->transaction.authorizations || i >= XSL_MAX_TX_IO) return XSL_VAULT_PAGE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_VAULT_PAGE_LOST_LEASE;
    if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path, 1, passphrase, password_context, &doc);
    if (loaded != XSL_WALLET_VIEW_OK) return view_status(loaded);
    XslWalletVaultPageStatus result = XSL_VAULT_PAGE_STALE;
    if (!xsl_wallet_file_identity_equal(expected, &doc.identity)) goto done;
    char hex[65];
    hash_hex(id, hex);
    XslJsonView saved;
    result = selected_vault(doc.payload, hex, cancelled, context, &saved);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    const XslCosignApproval *owner = &review->transaction.approvals[i];
    XslSavedVaultOwnerSlot slot;
    XslSavedVaultMatchStatus status = xsl_multisig_saved_vault_owner_slot(saved, XSL_DEVNET,
        owner, cancelled, context, &slot);
    if (status != XSL_VAULT_MATCH_OK) {
        result = status == XSL_VAULT_MATCH_UNRELATED ? XSL_VAULT_PAGE_UNRELATED :
            status == XSL_VAULT_MATCH_CANCELLED ? XSL_VAULT_PAGE_CANCELLED : XSL_VAULT_PAGE_INVALID;
        goto done;
    }
    XslWalletHdOwnerApproval checked;
    int primary;
    result = hd_primary(&doc, &slot, cancelled, context, &primary);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    result = hd_for_slot(&doc, &slot, owner, primary, cancelled, context, &checked);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    if (cancelled && cancelled(context)) { result = XSL_VAULT_PAGE_CANCELLED; goto done; }
    result = check_current(path, lease, &doc.identity);
    if (result == XSL_VAULT_PAGE_OK) *out = checked;
done:
    xsl_wallet_document_wipe(&doc);
    return result;
}

static XslWalletVaultPageStatus sign_guard(const XslRpcPin *pin, const XslCosignRequest *request,
    const XslCosignAnchor *tip, int (*cancelled)(void *), void *context)
{
    switch (xsl_wallet_cosign_sign_guard(pin,request,tip,cancelled,context)) {
    case XSL_COSIGN_SIGN_GUARD_OK: return XSL_VAULT_PAGE_OK;
    case XSL_COSIGN_SIGN_GUARD_STALE: return XSL_VAULT_PAGE_TIP_CHANGED;
    case XSL_COSIGN_SIGN_GUARD_PENDING: return XSL_VAULT_PAGE_PENDING;
    case XSL_COSIGN_SIGN_GUARD_CANCELLED: return XSL_VAULT_PAGE_CANCELLED;
    case XSL_COSIGN_SIGN_GUARD_INVALID: return XSL_VAULT_PAGE_INVALID;
    default: return XSL_VAULT_PAGE_NODE;
    }
}

typedef struct {
    const uint8_t *public_key;
    uint8_t secret[XSL_SQISIGN_SECRET_KEY_BYTES];
} StoredCosignKey;

static XslWalletVaultPageStatus select_stored_key(const XslWalletDocument *doc,
    const XslSavedVaultOwnerSlot *slot, StoredCosignKey *key,
    int (*cancelled)(void *), void *context)
{
    static const char *const names[] = {"keys"}, *const fields[] = {"secret_key_hex"};
    const size_t count = slot->descriptor.key_count;
    size_t j = 0;
    while (j < count && memcmp(slot->descriptor.keys[j],key->public_key,XSL_SQISIGN_KEY_BYTES)) ++j;
    if (j == count) return XSL_VAULT_PAGE_UNRELATED;
    XslJsonView keys, row, selected = {0};
    XslJsonArray array;
    if (!xsl_json_fields(doc->payload,names,&keys,1) || !xsl_json_array(keys,&array))
        return XSL_VAULT_PAGE_INVALID;
    int next;
    while ((next = xsl_json_next(&array,&row)) > 0) {
        if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
        XslWalletPublicKey record;
        uint8_t pub[XSL_SQISIGN_KEY_BYTES];
        if (!xsl_wallet_read_key(row,&record,0) ||
            !xsl_wallet_unhex(record.pubkey,2*sizeof pub,pub)) return XSL_VAULT_PAGE_INVALID;
        if (memcmp(pub,key->public_key,sizeof pub)) continue;
        if (selected.start) return XSL_VAULT_PAGE_INVALID;
        selected = row;
    }
    if (next != 0) return XSL_VAULT_PAGE_INVALID;
    if (!selected.start) return XSL_VAULT_PAGE_UNRELATED;

    XslWalletPublicKey record;
    XslJsonView secret;
    char hex[2*XSL_SQISIGN_SECRET_KEY_BYTES + 1] = {0};
    int ok = xsl_wallet_read_key(selected,&record,1) &&
             xsl_json_fields(selected,fields,&secret,1) &&
             xsl_wallet_text(secret,hex,sizeof hex) &&
             strlen(hex) == sizeof hex - 1 &&
             xsl_wallet_unhex(hex,sizeof hex - 1,key->secret);
    xsl_wallet_crypto_wipe(hex,sizeof hex);
    return ok ? XSL_VAULT_PAGE_OK : XSL_VAULT_PAGE_INVALID;
}

static int sign_stored(void *context, const uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
    const XslHash digest, uint8_t sig[XSL_SQISIGN_SIG_BYTES])
{
    const StoredCosignKey *key = context;
    return !memcmp(key->public_key,public_key,XSL_SQISIGN_KEY_BYTES) &&
           xsl_sqi_sign(key->secret,digest,XSL_HASH_SIZE,sig);
}

static XslWalletVaultPageStatus sign_leased(const char *path,
    XslWalletPassphrase pass, void *pass_ctx, const XslWalletLock *lease, const struct stat *expected,
    const XslHash id, const XslRpcPin *pin, const XslCosignRequest *q, const XslCosignInspection *review,
    size_t owner_index, const uint8_t *stored_public_key, int (*cancelled)(void *), void *context,
    char **out, size_t *length, size_t *added)
{
    if (!path || !pass || !expected || !id || !pin || !q || q->network != XSL_DEVNET || !review ||
        owner_index >= review->transaction.authorizations || owner_index >= XSL_MAX_TX_IO ||
        !out || !length || !added) return XSL_VAULT_PAGE_INVALID;
    if (cancelled && cancelled(context)) return XSL_VAULT_PAGE_CANCELLED;
    XslWalletVaultPageStatus result = check_current(path,lease,expected);
    if (result != XSL_VAULT_PAGE_OK) return result;
    XslWalletDocument doc;
    XslWalletViewResult loaded = xsl_wallet_document_load(path,1,pass,pass_ctx,&doc);
    if (loaded != XSL_WALLET_VIEW_OK) return view_status(loaded);
    StoredCosignKey stored = {.public_key=stored_public_key};
    char *signed_code = NULL;
    size_t size = 0, count = 0;
    result = XSL_VAULT_PAGE_STALE;
    if (!xsl_wallet_file_identity_equal(expected,&doc.identity)) goto done;
    result = XSL_VAULT_PAGE_AUTH;
    if (!doc.encrypted) goto done;

    char hex[65];
    hash_hex(id,hex);
    XslJsonView saved;
    result = selected_vault(doc.payload,hex,cancelled,context,&saved);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    const XslCosignApproval *owner = &review->transaction.approvals[owner_index];
    XslSavedVaultOwnerSlot slot;
    XslSavedVaultMatchStatus slot_status = xsl_multisig_saved_vault_owner_slot(saved,XSL_DEVNET,
        owner,cancelled,context,&slot);
    if (slot_status != XSL_VAULT_MATCH_OK) {
        result = slot_status == XSL_VAULT_MATCH_CANCELLED ? XSL_VAULT_PAGE_CANCELLED :
            slot_status == XSL_VAULT_MATCH_UNRELATED ? XSL_VAULT_PAGE_UNRELATED : XSL_VAULT_PAGE_INVALID;
        goto done;
    }
    int primary = -1;
    XslCosignSignDigest signer = xsl_wallet_multisig_sign_document;
    XslWalletHdCosignKey hd = {&doc,slot.account,slot.index};
    void *sign_context = &hd;
    if (stored_public_key) {
        result = select_stored_key(&doc,&slot,&stored,cancelled,context);
        if (result != XSL_VAULT_PAGE_OK) goto done;
        signer = sign_stored;
        sign_context = &stored;
    } else {
        result = hd_primary(&doc,&slot,cancelled,context,&primary);
        if (result != XSL_VAULT_PAGE_OK) goto done;
        XslWalletHdOwnerApproval checked;
        result = hd_for_slot(&doc,&slot,owner,primary,cancelled,context,&checked);
        if (result != XSL_VAULT_PAGE_OK) goto done;
        if (primary < 0 || !checked.local_mask) { result = XSL_VAULT_PAGE_UNRELATED; goto done; }
    }
    result = sign_guard(pin,q,&review->checked_tip,cancelled,context);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    result = check_current(path,lease,expected);
    if (result != XSL_VAULT_PAGE_OK) goto done;

    const uint8_t *public_key = stored_public_key ? stored_public_key : slot.at_slot[primary];
    XslCosignReviewStatus signed_status = xsl_cosign_sign_reviewed(q,review->transaction.digest,
        owner->address,public_key,signer,sign_context,
        xsl_verify_signature_reference,NULL,cancelled,context,&signed_code,&size,&count);
    if (signed_status != XSL_COSIGN_REVIEW_OK) {
        result = signed_status == XSL_COSIGN_REVIEW_CANCELLED ? XSL_VAULT_PAGE_CANCELLED :
            signed_status == XSL_COSIGN_REVIEW_INVALID ? XSL_VAULT_PAGE_INVALID : XSL_VAULT_PAGE_IO;
        goto done;
    }
    result = sign_guard(pin,q,&review->checked_tip,cancelled,context);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    result = check_current(path,lease,expected);
    if (result != XSL_VAULT_PAGE_OK) goto done;
    if (cancelled && cancelled(context)) { result = XSL_VAULT_PAGE_CANCELLED; goto done; }

    *out = signed_code;
    *length = size;
    *added = count;
    signed_code = NULL;
done:
    xsl_sqi_secret_key_wipe(stored.secret);
    free(signed_code);
    xsl_wallet_document_wipe(&doc);
    return result;
}


XslWalletVaultPageStatus xsl_wallet_cosign_sign_hd_leased(const char *path,
    XslWalletPassphrase pass, void *pass_ctx, const XslWalletLock *lease, const struct stat *expected,
    const XslHash vault, const XslRpcPin *pin, const XslCosignRequest *request, const XslCosignInspection *review,
    size_t owner, int (*cancelled)(void *), void *context, char **out, size_t *length, size_t *added)
{
    return sign_leased(path,pass,pass_ctx,lease,expected,vault,pin,request,review,owner,NULL,
        cancelled,context,out,length,added);
}

XslWalletVaultPageStatus xsl_wallet_cosign_sign_stored_leased(const char *path,
    XslWalletPassphrase pass, void *pass_ctx, const XslWalletLock *lease, const struct stat *expected,
    const XslHash vault, const XslRpcPin *pin, const XslCosignRequest *request, const XslCosignInspection *review,
    size_t owner, const uint8_t public_key[XSL_SQISIGN_KEY_BYTES], int (*cancelled)(void *),
    void *context, char **out, size_t *length, size_t *added)
{
    if (!public_key) return XSL_VAULT_PAGE_INVALID;
    return sign_leased(path,pass,pass_ctx,lease,expected,vault,pin,request,review,owner,public_key,
        cancelled,context,out,length,added);
}
