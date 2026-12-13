#include "wallet_coin_edit.h"
#include "wallet_coin_label.h"
#include "wallet_rpc_coin.h"
#include "wallet_write_internal.h"
#include "wallet_file.h"

#include <inttypes.h>
#include <string.h>

/* Clone only the selected frozen-set edit, preserving all unrelated fields
 * and entries. A noncanonical duplicate of the selected point is rejected
 * rather than silently leaving one occurrence after an unfreeze. */
XslCoinEdit xsl_wallet_edit_frozen(XslJsonView payload, const XslOutPoint *point,
                                 int observed_frozen, int desired_frozen,
                                 XslWalletBytes *out)
{
    static const char *const names[] = {"frozen_outpoints"};
    XslJsonView field[1];
    if (!point || !out || (observed_frozen != 0 && observed_frozen != 1) ||
        (desired_frozen != 0 && desired_frozen != 1) ||
        !xsl_json_fields(payload, names, field, 1)) return XSL_COIN_EDIT_INVALID;
    XslJsonView prior = {0}, row, target = {0};
    int present = 0, consume_separator = 0, nonempty = 0;
    if (field[0].start) {
        XslJsonArray list;
        if (!xsl_json_array(field[0], &list)) return XSL_COIN_EDIT_INVALID;
        int next;
        while ((next = xsl_json_next(&list, &row)) > 0) {
            XslOutPoint check;
            if (!xsl_wallet_rpc_point(row, &check)) return XSL_COIN_EDIT_INVALID;
            if (xsl_wallet_rpc_point_order(point, &check) == 0) {
                if (present) return XSL_COIN_EDIT_INVALID;
                present = 1;
                target = row;
                if (prior.start) target.start = prior.end;
                else consume_separator = 1;
            } else if (consume_separator) {
                /* The selected row was first: remove its following separator. */
                target.end = row.start;
                consume_separator = 0;
            }
            prior = row;
            nonempty = 1;
        }
        if (next < 0) return XSL_COIN_EDIT_INVALID;
    }
    if (observed_frozen != present) return XSL_COIN_EDIT_STALE;
    if (desired_frozen == present) return XSL_COIN_EDIT_UNCHANGED;

    char replacement[160];
    size_t size = 0;
    if (desired_frozen) {
        /* Wallet payloads necessarily contain keys; when adding the field to
         * a checked legacy object, still handle an empty object explicitly. */
        XslJsonMembers members;
        XslJsonView key, value;
        if (!xsl_json_members(payload, &members)) return XSL_COIN_EDIT_INVALID;
        int first = xsl_json_member_next(&members, &key, &value);
        if (first < 0) return XSL_COIN_EDIT_INVALID;
        const char *prefix = field[0].start ? (nonempty ? "," : "") :
                             (first ? ",\"frozen_outpoints\":[" : "\"frozen_outpoints\":[");
        int n = snprintf(replacement, sizeof replacement,
                         "%s{\"height\":%" PRIu64 ",\"tx_index\":%" PRIu32
                         ",\"out_index\":%" PRIu32 "}%s",
                         prefix, point->height, point->tx_index, point->out_index,
                         field[0].start ? "" : "]");
        if (n < 0 || (size_t)n >= sizeof replacement) return XSL_COIN_EDIT_INVALID;
        size = (size_t)n;
        target = xsl_wallet_span(field[0].start ? field[0].end - 1 : payload.end - 1, 0);
    }
    XslWalletEdit edit = {target, xsl_wallet_span(replacement, size)};
    XslWalletBytes edited = {0};
    if (!xsl_wallet_edit(payload, &edit, 1, &edited)) return XSL_COIN_EDIT_RESOURCES;
    *out = edited;
    return XSL_COIN_EDIT_CHANGED;
}

static int matching_tip(const XslRpcPin *pin, const char *tip, uint64_t height)
{
    static const char *const fields[] = {"height", "tip_hash"};
    XslRpcAnswer a;
    if (xsl_rpc_pinned_read(pin, XSL_RPC_READ_INFO, 0, NULL, 0, &a) != XSL_RPC_CALL_OK)
        return -1;
    XslJsonView f[2];
    char hash[65];
    uint64_t observed;
    int result = -1;
    if (xsl_json_fields(a.result, fields, f, 2) && xsl_json_uint(f[0], &observed) &&
        xsl_wallet_text(f[1], hash, sizeof hash) && xsl_rpc_client_hash(hash))
        result = observed == height && !strcmp(tip, hash);
    xsl_rpc_answer_free(&a);
    return result;
}

static int owns_coin(XslJsonView payload, const XslWalletCoinRow *row)
{
    static const char *const fields[] = {"keys", "master_seed_hex", "mnemonic_entropy_hex"};
    XslJsonView f[3], member;
    XslJsonArray keys;
    if (!xsl_json_fields(payload, fields, f, 3) ||
        !xsl_wallet_read_hd(f[1], f[2], NULL) || !xsl_json_array(f[0], &keys))
        return -1;
    int next, owns = 0;
    while ((next = xsl_json_next(&keys, &member)) > 0) {
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(member, &key, 1)) return -1;
        if (!memcmp(key.hash, row->address_hash, sizeof key.hash)) owns = 1;
    }
    return next < 0 ? -1 : owns;
}

static int matching_coin(const XslRpcPin *pin, const XslWalletCoinRow *row)
{
    static const char hex[] = "0123456789abcdef";
    char address[65];
    for (size_t i = 0; i < sizeof row->address_hash; ++i) {
        address[2*i] = hex[row->address_hash[i] >> 4];
        address[2*i+1] = hex[row->address_hash[i] & 15];
    }
    address[64] = 0;
    const char *const args[] = {address};
    XslRpcAnswer a;
    if (xsl_rpc_pinned_read(pin, XSL_RPC_READ_UTXOS, 0, args, 1, &a) != XSL_RPC_CALL_OK)
        return -1;
    XslJsonArray list;
    XslJsonView item;
    int result = -1, found = 0, next;
    if (!xsl_json_array(a.result, &list)) goto done;
    while ((next = xsl_json_next(&list, &item)) > 0) {
        XslWalletRpcCoin coin;
        if (!xsl_wallet_rpc_coin(item, &coin) ||
            memcmp(coin.hash, row->address_hash, sizeof coin.hash)) goto done;
        if (xsl_wallet_rpc_point_order(&coin.point, &row->point)) continue;
        if (found) goto done;
        if (memcmp(coin.txid, row->creating_txid, sizeof coin.txid) ||
            coin.amount != row->amount || coin.mature != row->mature ||
            coin.version != row->address_version || coin.coinbase != row->coinbase) {
            result = 0;
            goto done;
        }
        found = 1;
    }
    if (next == 0) result = found;
done:
    xsl_rpc_answer_free(&a);
    return result;
}

typedef XslCoinEdit (*CoinTransform)(XslJsonView, const XslWalletCoinRow *, const void *, XslWalletBytes *);

static XslCoinFreeze mutate_leased(const char *path, XslWalletPassphrase pass, void *ctx,
    const XslRpcClient *rpc, const XslWalletLock *lease, const char *tip, uint64_t height,
    const XslWalletCoinRow *coin, CoinTransform transform, const void *arg)
{
    if (!path || !rpc || !coin || !tip || !xsl_rpc_client_hash(tip) || coin->point.height > height)
        return XSL_COIN_FREEZE_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_COIN_FREEZE_LOCK;
    XslWalletDocument doc;
    if (xsl_wallet_document_load(path, 1, pass, ctx, &doc) != XSL_WALLET_VIEW_OK)
        return XSL_COIN_FREEZE_LOAD;
    XslCoinFreeze result = XSL_COIN_FREEZE_INVALID;
    XslWalletBytes payload = {0}, envelope = {0};
    XslRpcPin *pin = NULL;
    int matched = owns_coin(doc.payload, coin);
    if (matched <= 0) {
        if (matched == 0) result = XSL_COIN_FREEZE_STALE;
        goto done;
    }
    XslCoinEdit edit = transform(doc.payload, coin, arg, &payload);
    switch (edit) {
    case XSL_COIN_EDIT_CHANGED:
        if (!xsl_wallet_edit_envelope(&doc, payload, &envelope)) {
            result = XSL_COIN_FREEZE_IO;
            goto done;
        }
        break;
    case XSL_COIN_EDIT_UNCHANGED: break;
    case XSL_COIN_EDIT_STALE: result = XSL_COIN_FREEZE_STALE; goto done;
    case XSL_COIN_EDIT_RESOURCES: result = XSL_COIN_FREEZE_IO; goto done;
    default: goto done;
    }
    result = XSL_COIN_FREEZE_RPC;
    if (xsl_rpc_pin(rpc, &pin) != XSL_RPC_CALL_OK) goto done;
    matched = matching_tip(pin, tip, height);
    if (matched > 0) matched = matching_coin(pin, coin);
    if (matched > 0) matched = matching_tip(pin, tip, height);
    if (matched <= 0) {
        if (matched == 0) result = XSL_COIN_FREEZE_STALE;
        goto done;
    }
    if (!xsl_wallet_lock_matches(lease, path)) { result = XSL_COIN_FREEZE_LOCK; goto done; }
    if (edit == XSL_COIN_EDIT_UNCHANGED) { result = XSL_COIN_FREEZE_UNCHANGED; goto done; }
    switch (xsl_wallet_file_replace_durable_0600(path, envelope.data, envelope.size, &doc.identity)) {
    case XSL_WALLET_FILE_OK: result = XSL_COIN_FREEZE_OK; break;
    case XSL_WALLET_FILE_UNCERTAIN: result = XSL_COIN_FREEZE_UNCERTAIN; break;
    default: result = XSL_COIN_FREEZE_IO; break;
    }
done:
    xsl_rpc_unpin(pin);
    xsl_wallet_bytes_wipe(envelope);
    xsl_wallet_bytes_wipe(payload);
    xsl_wallet_document_wipe(&doc);
    return result;
}


static XslCoinEdit set_frozen(XslJsonView payload, const XslWalletCoinRow *coin,
                              const void *desired, XslWalletBytes *out)
{
    return xsl_wallet_edit_frozen(payload, &coin->point, coin->frozen, *(const int *)desired, out);
}

XslCoinFreeze xsl_wallet_freeze_leased(const char *path, XslWalletPassphrase pass, void *ctx,
    const XslRpcClient *rpc, const XslWalletLock *lease, const char *tip, uint64_t height,
    const XslWalletCoinRow *coin, int desired)
{
    if (desired != 0 && desired != 1) return XSL_COIN_FREEZE_INVALID;
    return mutate_leased(path, pass, ctx, rpc, lease, tip, height, coin, set_frozen, &desired);
}

static XslCoinEdit set_label(XslJsonView payload, const XslWalletCoinRow *coin,
                             const void *draft, XslWalletBytes *out)
{
    if (coin->label_too_long || !memchr(coin->label, 0, sizeof coin->label))
        return XSL_COIN_EDIT_INVALID;
    return xsl_wallet_edit_coin_label(payload, &coin->point, coin->label, draft, out);
}

XslCoinFreeze xsl_wallet_coin_label_leased(const char *path, XslWalletPassphrase pass, void *ctx,
    const XslRpcClient *rpc, const XslWalletLock *lease, const char *tip, uint64_t height,
    const XslWalletCoinRow *coin, const char *draft)
{
    return mutate_leased(path, pass, ctx, rpc, lease, tip, height, coin, set_label, draft);
}
