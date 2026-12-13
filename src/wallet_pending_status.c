#include "wallet_pending_status.h"
#include "wallet_pending_internal.h"
#include "wallet_payment_internal.h"
#include "block.h"
#include "wire_internal.h"

#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

static int sha(XslJsonView view, XslHash out)
{
    char text[65];
    return xsl_wallet_text(view, text, sizeof text) && strlen(text) == 64 &&
           xsl_wallet_unhex(text, 64, out);
}

/* No numeric limits are derived from an untrusted RPC reply or wallet. */
static int decode(XslJsonView view, size_t cap, XslWalletBytes *out)
{
    size_t n;
    if (!xsl_rpc_json_text(&view, NULL, 0, &n) || !n || n % 2 || n / 2 > cap) return 0;
    XslWalletBytes text = {malloc(n + 1), n + 1};
    out->data = malloc(n / 2);
    out->size = n / 2;
    int ok = text.data && out->data && xsl_wallet_text(view, (char *)text.data, text.size) &&
             strlen((const char *)text.data) == n && xsl_wallet_unhex((const char *)text.data, n, out->data);
    xsl_wallet_bytes_wipe(text);
    return ok;
}

int xsl_wallet_decode_pending(XslJsonView saved, const char *txid, XslWalletBytes *out)
{
    XslTxWire wire;
    XslTxIds tx;
    XslHash expected;
    return xsl_rpc_client_hash(txid) &&
        decode(saved, XSL_MAX_TRANSACTION_BYTES, out) &&
        xsl_tx_inspect(out->data, out->size, &wire) == XSL_WIRE_OK &&
        !wire.is_coinbase && wire.input_count && wire.auth_count &&
        xsl_tx_ids(out->data, out->size, &tx) == XSL_WIRE_OK &&
        xsl_wallet_unhex(txid, 64, expected) && !memcmp(expected, tx.txid, sizeof expected);
}

static XslPendingStatus local_tx(const char *path, const char *txid, XslWalletPassphrase password,
                                void *ctx, XslWalletBytes *out, XslPendingObservation *observation,
                                int private_only)
{
    XslWalletDocument doc;
    observation->wallet = xsl_wallet_document_load(path, private_only, password, ctx, &doc);
    if (observation->wallet != XSL_WALLET_VIEW_OK) return XSL_PENDING_STATUS_BAD_WALLET;
    const char *const names[] = {"pending_tx_raw"}, *const ids[] = {txid};
    XslJsonView f[1], row[1];
    XslPendingStatus r = XSL_PENDING_STATUS_BAD_WALLET;
    if (!xsl_json_fields(doc.payload, names, f, 1)) goto done;
    if (!f[0].start) { r = XSL_PENDING_STATUS_LOCAL_MISSING; goto done; }
    if (!xsl_json_fields(f[0], ids, row, 1)) goto done;
    if (!row[0].start) { r = XSL_PENDING_STATUS_LOCAL_MISSING; goto done; }
    if (!xsl_wallet_decode_pending(row[0], txid, out)) goto done;
    r = XSL_PENDING_STATUS_UNKNOWN; /* Local bytes are valid; not yet observed. */
done:
    xsl_wallet_document_wipe(&doc);
    return r;
}

typedef struct {
    const XslWalletBytes *raw;
    size_t expected, index;
    int matches;
} Included;

static void find_exact(void *opaque, const uint8_t *tx, size_t body, size_t len)
{
    (void)body;
    Included *want = opaque;
    if (want->index++ == want->expected && len == want->raw->size &&
        !memcmp(tx, want->raw->data, len)) want->matches = 1;
}

static XslPendingStatus active_block(const XslRpcPin *node, const XslWalletBytes *raw,
                                     const XslHash block_hash, uint64_t height, uint64_t index,
                                     XslPendingObservation *observation)
{
    XslRpcAnswer answer;
    observation->rpc = xsl_rpc_pinned_read(node, XSL_RPC_READ_BLOCK_HEIGHT, height, NULL, 0, &answer);
    if (observation->rpc == XSL_RPC_CALL_REJECTED) return XSL_PENDING_STATUS_UNKNOWN;
    if (observation->rpc != XSL_RPC_CALL_OK) return XSL_PENDING_STATUS_RPC;
    static const char *const names[] = {"height", "hash", "raw_hex"};
    XslJsonView f[COUNT(names)];
    XslWalletBytes block = {0};
    XslHash id;
    uint64_t seen;
    XslPendingStatus r = XSL_PENDING_STATUS_UNKNOWN;
    if (!xsl_json_fields(answer.result, names, f, COUNT(names)) ||
        !xsl_json_uint(f[0], &seen) || height != seen || !sha(f[1], id) ||
        memcmp(id, block_hash, 32) || !decode(f[2], XSL_MAX_BLOCK_BYTES, &block)) goto done;

    XslBlockWire b;
    Included wanted = {.raw = raw, .expected = (size_t)index};
    if (xsl_check_block_body_commitment(block.data, block.size, block_hash) != XSL_BLOCK_OK ||
        xsl_scan_block(block.data, block.size, &b, find_exact, &wanted) != XSL_WIRE_OK ||
        !wanted.matches) goto done;
    observation->height = height;
    if (!xsl_wallet_text(f[1], observation->block_hash, sizeof observation->block_hash)) goto done;
    r = XSL_PENDING_STATUS_CONFIRMED;
done:
    xsl_wallet_bytes_wipe(block);
    xsl_rpc_answer_free(&answer);
    return r;
}

static XslPendingStatus check_node(const XslRpcPin *node, const char *txid, const XslWalletBytes *local,
                                    XslPendingObservation *obs)
{
    XslRpcAnswer answer;
    const char *const hashes[] = {txid};
    obs->rpc = xsl_rpc_pinned_read(node, XSL_RPC_READ_TX, 0, hashes, 1, &answer);
    if (obs->rpc == XSL_RPC_CALL_REJECTED) return XSL_PENDING_STATUS_UNKNOWN;
    if (obs->rpc != XSL_RPC_CALL_OK) return XSL_PENDING_STATUS_RPC;
    const char *const names[] = {"txid", "status", "raw_hex", "block_height", "block_hash", "tx_index"};
    XslJsonView f[COUNT(names)];
    XslWalletBytes remote = {0};
    XslHash got, want, bh;
    uint64_t height, index;
    char state[16];
    XslPendingStatus r = XSL_PENDING_STATUS_UNKNOWN;
    if (!xsl_json_fields(answer.result, names, f, COUNT(names)) || !sha(f[0], got) ||
        !xsl_wallet_unhex(txid, 64, want) || memcmp(got, want, 32) ||
        !xsl_wallet_text(f[1], state, sizeof state) || !decode(f[2], XSL_MAX_TRANSACTION_BYTES, &remote))
        goto done;
    if (remote.size != local->size || memcmp(remote.data, local->data, remote.size)) {
        r = XSL_PENDING_STATUS_MISMATCH;
        goto done;
    }
    if (!strcmp(state, "mempool") && xsl_json_null(f[3]) && xsl_json_null(f[4]) && xsl_json_null(f[5]))
        r = XSL_PENDING_STATUS_MEMPOOL;
    else if (!strcmp(state, "confirmed") && xsl_json_uint(f[3], &height) && height &&
             sha(f[4], bh) && xsl_json_uint(f[5], &index) && index > 0 && index < XSL_MAX_BLOCK_TX)
        r = active_block(node, local, bh, height, index, obs);
done:
    xsl_wallet_bytes_wipe(remote);
    xsl_rpc_answer_free(&answer);
    return r;
}

static XslPendingStatus pending_status(const char *path, const char *txid, XslNetwork network,
                                          XslWalletPassphrase password, void *ctx,
                                          const XslRpcClient *client, XslPendingObservation *obs,
                                       int private_only)
{
    static const char *const networks[] = {"mainnet", "testnet", "devnet"};
    if (!obs) return XSL_PENDING_STATUS_BAD_REQUEST;
    *obs = (XslPendingObservation){0};
    if (!path || !xsl_rpc_client_hash(txid) || (unsigned)network >= COUNT(networks))
        return XSL_PENDING_STATUS_BAD_REQUEST;
    char normalized[65];
    for (unsigned i = 0; i < 64; ++i)
        normalized[i] = txid[i] >= 'A' && txid[i] <= 'F' ? (char)(txid[i] + ('a' - 'A')) : txid[i];
    normalized[64] = 0;
    XslRpcPin *node = NULL;
    XslWalletBytes local = {0};
    XslPendingStatus r = local_tx(path, normalized, password, ctx, &local, obs, private_only);
    if (r != XSL_PENDING_STATUS_UNKNOWN) goto done;
    obs->rpc = xsl_rpc_pin(client, &node);
    if (obs->rpc != XSL_RPC_CALL_OK) { r = XSL_PENDING_STATUS_RPC; goto done; }
    if (private_only) {
        XslWalletTip before, after;
        XslPreviewStatus status = xsl_wallet_read_tip(node, network, &before, &obs->rpc);
        if (status != XSL_PREVIEW_OK) {
            r = status == XSL_PREVIEW_CHAIN ? XSL_PENDING_STATUS_WRONG_NETWORK : XSL_PENDING_STATUS_RPC;
            goto done;
        }
        r = check_node(node, normalized, &local, obs);
        if (r == XSL_PENDING_STATUS_RPC) goto done;
        status = xsl_wallet_read_tip(node, network, &after, &obs->rpc);
        if (status != XSL_PREVIEW_OK || before.height != after.height ||
            memcmp(before.id, after.id, sizeof before.id) ||
            (r == XSL_PENDING_STATUS_CONFIRMED && obs->height > after.height)) {
            obs->height = 0;
            obs->block_hash[0] = 0;
            r = status == XSL_PREVIEW_RPC ? XSL_PENDING_STATUS_RPC : XSL_PENDING_STATUS_STALE;
        }
        goto done;
    }
    XslRpcAnswer info;
    obs->rpc = xsl_rpc_pinned_read(node, XSL_RPC_READ_INFO, 0, NULL, 0, &info);
    if (obs->rpc != XSL_RPC_CALL_OK) { r = XSL_PENDING_STATUS_RPC; goto done; }
    const char *const fields[] = {"network"};
    XslJsonView f[1];
    char name[16];
    int correct = xsl_json_fields(info.result, fields, f, 1) &&
                  xsl_wallet_text(f[0], name, sizeof name) && !strcmp(name, networks[network]);
    xsl_rpc_answer_free(&info);
    r = correct ? check_node(node, normalized, &local, obs) : XSL_PENDING_STATUS_WRONG_NETWORK;
done:
    xsl_wallet_bytes_wipe(local);
    xsl_rpc_unpin(node);
    return r;
}

XslPendingStatus xsl_wallet_pending_status(const char *path, const char *txid, XslNetwork network,
    XslWalletPassphrase password, void *ctx, const XslRpcClient *client, XslPendingObservation *obs)
{
    return pending_status(path, txid, network, password, ctx, client, obs, 0);
}

XslPendingStatus xsl_wallet_pending_status_private(const char *path, const char *txid, XslNetwork network,
    XslWalletPassphrase password, void *ctx, const XslRpcClient *client, XslPendingObservation *obs)
{
    return pending_status(path, txid, network, password, ctx, client, obs, 1);
}
