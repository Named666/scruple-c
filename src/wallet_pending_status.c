#include "wallet_pending_status.h"
#include "wallet_pending_internal.h"
#include "wallet_payment_internal.h"
#include "wallet_rpc_coin.h"
#include "network_internal.h"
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
                                    XslPendingObservation *obs, uint64_t *bump_fee)
{
    XslRpcAnswer answer;
    const char *const hashes[] = {txid};
    obs->rpc = xsl_rpc_pinned_read(node, XSL_RPC_READ_TX, 0, hashes, 1, &answer);
    if (obs->rpc == XSL_RPC_CALL_REJECTED) return XSL_PENDING_STATUS_UNKNOWN;
    if (obs->rpc != XSL_RPC_CALL_OK) return XSL_PENDING_STATUS_RPC;
    const char *const names[] = {"txid", "status", "raw_hex", "block_height", "block_hash", "tx_index",
                                "fee", "bytes", "double_spend_detected"};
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
    if (!strcmp(state, "mempool") && xsl_json_null(f[3]) && xsl_json_null(f[4]) && xsl_json_null(f[5])) {
        uint64_t fee, bytes;
        int flagged;
        if (bump_fee && (!xsl_json_uint(f[6], &fee) || !xsl_json_uint(f[7], &bytes) ||
            bytes != local->size || fee < bytes || !xsl_json_bool(f[8], &flagged) || flagged)) goto done;
        if (bump_fee) *bump_fee = fee;
        r = XSL_PENDING_STATUS_MEMPOOL;
    } else if (!bump_fee && !strcmp(state, "confirmed") && xsl_json_uint(f[3], &height) && height &&
             sha(f[4], bh) && xsl_json_uint(f[5], &index) && index > 0 && index < XSL_MAX_BLOCK_TX)
        r = active_block(node, local, bh, height, index, obs);
done:
    xsl_wallet_bytes_wipe(remote);
    xsl_rpc_answer_free(&answer);
    return r;
}

static void lower_id(const char *txid, char normalized[static 65])
{
    for (unsigned i = 0; i < 64; ++i)
        normalized[i] = txid[i] >= 'A' && txid[i] <= 'F' ? (char)(txid[i] + ('a' - 'A')) : txid[i];
    normalized[64] = 0;
}

static XslPendingStatus stable_exact(const XslRpcPin *node, XslNetwork network,
    const char *normalized, const XslWalletBytes *local, XslPendingObservation *obs)
{
    XslWalletTip before, after;
    XslPreviewStatus status = xsl_wallet_read_tip(node, network, &before, &obs->rpc);
    if (status != XSL_PREVIEW_OK)
        return status == XSL_PREVIEW_CHAIN ? XSL_PENDING_STATUS_WRONG_NETWORK : XSL_PENDING_STATUS_RPC;

    XslPendingStatus r = check_node(node, normalized, local, obs, NULL);
    if (r == XSL_PENDING_STATUS_RPC) return r;
    status = xsl_wallet_read_tip(node, network, &after, &obs->rpc);
    if (status != XSL_PREVIEW_OK || before.height != after.height ||
        memcmp(before.id, after.id, sizeof before.id) ||
        (r == XSL_PENDING_STATUS_CONFIRMED && obs->height > after.height)) {
        obs->height = 0;
        obs->block_hash[0] = 0;
        return status == XSL_PREVIEW_RPC ? XSL_PENDING_STATUS_RPC : XSL_PENDING_STATUS_STALE;
    }
    return r;
}

XslPendingStatus xsl_wallet_observe_exact(const XslRpcPin *node, XslNetwork network,
    const char *txid, uint8_t *raw, size_t size, XslPendingObservation *obs)
{
    if (!obs) return XSL_PENDING_STATUS_BAD_REQUEST;
    *obs = (XslPendingObservation){0};
    if (!node || !raw || !size || size > XSL_MAX_TRANSACTION_BYTES || !xsl_rpc_client_hash(txid) ||
        (unsigned)network > XSL_DEVNET) return XSL_PENDING_STATUS_BAD_REQUEST;
    char normalized[65];
    lower_id(txid, normalized);
    XslWalletBytes local = {.data = raw, .size = size};
    return stable_exact(node, network, normalized, &local, obs);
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
    lower_id(txid, normalized);
    XslRpcPin *node = NULL;
    XslWalletBytes local = {0};
    XslPendingStatus r = local_tx(path, normalized, password, ctx, &local, obs, private_only);
    if (r != XSL_PENDING_STATUS_UNKNOWN) goto done;
    obs->rpc = xsl_rpc_pin(client, &node);
    if (obs->rpc != XSL_RPC_CALL_OK) { r = XSL_PENDING_STATUS_RPC; goto done; }
    if (private_only) {
        r = stable_exact(node, network, normalized, &local, obs);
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
    r = correct ? check_node(node, normalized, &local, obs, NULL) : XSL_PENDING_STATUS_WRONG_NETWORK;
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

typedef struct {
    XslOutPoint points[XSL_MAX_TX_IO];
    XslWireAuth auth[XSL_MAX_TX_IO];
    XslUtxo coins[XSL_MAX_TX_IO];
    XslHash owners[XSL_MAX_TX_IO];
    char hex[XSL_MAX_TX_IO][65];
    const char *refs[XSL_MAX_TX_IO];
    size_t count;
} BumpInputs;

static size_t point_index(const BumpInputs *in, const XslOutPoint *point)
{
    size_t lo = 0, hi = in->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int order = xsl_wallet_rpc_point_order(point, in->points + mid);
        if (!order) return mid;
        if (order < 0) hi = mid;
        else lo = mid + 1;
    }
    return in->count;
}

static int lookup_input(void *ctx, const XslOutPoint *point, XslUtxo *out)
{
    const BumpInputs *in = ctx;
    size_t i = point_index(in, point);
    if (i == in->count || !in->coins[i].point.height) return 0;
    *out = in->coins[i];
    return 1;
}

static int hash_order(const void *a, const void *b) { return memcmp(a, b, XSL_HASH_SIZE); }

static XslPendingStatus read_inputs(const XslRpcPin *node, const XslWalletBytes *local,
    uint64_t height, uint64_t fee, XslVerifySignature verify, void *ctx, XslBlockDelta **out)
{
    BumpInputs *in = calloc(1, sizeof *in);
    if (!in) return XSL_PENDING_STATUS_UNKNOWN;
    XslPendingStatus r = XSL_PENDING_STATUS_MISMATCH;
    XslTxFields f = {in->points, NULL, in->auth};
    XslTxWire tx;
    if (xsl_read_tx_fields(local->data, local->size, &f, &tx) != XSL_WIRE_OK ||
        tx.is_coinbase || !tx.input_count || !tx.auth_count || tx.auth_count > 1000) goto done;
    in->count = tx.input_count;
    for (size_t i = 0; i < in->count; ++i)
        if (!in->points[i].height || in->points[i].height > height ||
            (i && xsl_wallet_rpc_point_order(in->points + i - 1, in->points + i) >= 0)) goto done;
    for (size_t i = 0; i < tx.auth_count; ++i) {
        if (in->auth[i].version != 1) goto done;
        xsl_wire_auth_hash(in->auth + i, in->owners[i]);
    }
    qsort(in->owners, tx.auth_count, sizeof *in->owners, hash_order);
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < tx.auth_count; ++i) {
        if (i && !hash_order(in->owners[i - 1], in->owners[i])) goto done;
        for (size_t j = 0; j < XSL_HASH_SIZE; ++j) {
            unsigned b = in->owners[i][j];
            in->hex[i][2 * j] = digits[b >> 4];
            in->hex[i][2 * j + 1] = digits[b & 15];
        }
        in->refs[i] = in->hex[i];
    }
    XslRpcAnswer answer;
    if (xsl_rpc_pinned_read(node, XSL_RPC_READ_UTXOS, 0, in->refs, tx.auth_count, &answer)
        != XSL_RPC_CALL_OK) { r = XSL_PENDING_STATUS_RPC; goto done; }
    XslJsonArray array;
    XslJsonView row;
    int next = -1;
    size_t rows = 0, found = 0;
    const unsigned maturity = xsl_network_params(XSL_DEVNET)->coinbase_maturity;
    if (xsl_json_array(answer.result, &array)) {
        while ((next = xsl_json_next(&array, &row)) > 0) {
            XslWalletRpcCoin c;
            if (rows++ == 250000 || !xsl_wallet_rpc_coin(row, &c) || !c.amount ||
                !c.point.height || c.point.height > height ||
                !bsearch(c.hash, in->owners, tx.auth_count, sizeof *in->owners, hash_order) ||
                c.mature != (!c.coinbase || height + 1 - c.point.height >= maturity)) break;
            size_t i = point_index(in, &c.point);
            if (i == in->count) continue;
            if (in->coins[i].point.height || c.version != 1 || !c.mature) break;
            XslUtxo *coin = in->coins + i;
            coin->point = c.point;
            coin->coinbase = c.coinbase;
            coin->output.amount = c.amount;
            coin->output.address_version = c.version;
            memcpy(coin->output.address_hash, c.hash, XSL_HASH_SIZE);
            memcpy(coin->output.creating_txid, c.txid, XSL_HASH_SIZE);
            ++found;
        }
    }
    xsl_rpc_answer_free(&answer);
    if (next != 0 || found != tx.input_count) goto done;
    /* The original signatures commit to every creating txid, owner and value.
     * Reuse the exact C admission rules instead of trusting the RPC fee alone. */
    XslBlockDelta *checked = NULL;
    if (xsl_validate_mempool_tx(XSL_DEVNET, local->data, local->size, height + 1,
                                lookup_input, in, verify, ctx, &checked) == XSL_BLOCK_OK &&
        xsl_block_fees(checked) == fee) {
        *out = checked;
        r = XSL_PENDING_STATUS_MEMPOOL;
    } else xsl_block_delta_free(checked);
done:
    free(in);
    return r;
}

static XslPendingStatus bump_snapshot(const char *path, const char *txid,
    XslWalletPassphrase password, void *ctx, const XslRpcClient *client,
    XslVerifySignature verify, void *verify_ctx, XslPendingBumpWitness *out, XslBlockDelta **spent)
{
    if (!out) return XSL_PENDING_STATUS_BAD_REQUEST;
    *out = (XslPendingBumpWitness){0};
    if (!path || !xsl_rpc_client_hash(txid)) return XSL_PENDING_STATUS_BAD_REQUEST;
    char normalized[65];
    lower_id(txid, normalized);
    XslPendingObservation obs = {0};
    XslWalletBytes local = {0};
    XslRpcPin *node = NULL;
    XslBlockDelta *checked = NULL;
    XslPendingStatus result = local_tx(path, normalized, password, ctx, &local, &obs, 1);
    if (result != XSL_PENDING_STATUS_UNKNOWN) goto done;
    if (xsl_rpc_pin(client, &node) != XSL_RPC_CALL_OK) { result = XSL_PENDING_STATUS_RPC; goto done; }
    XslWalletTip before, after;
    XslPreviewStatus status = xsl_wallet_read_tip(node, XSL_DEVNET, &before, &obs.rpc);
    if (status != XSL_PREVIEW_OK) {
        result = status == XSL_PREVIEW_CHAIN ? XSL_PENDING_STATUS_WRONG_NETWORK : XSL_PENDING_STATUS_RPC;
        goto done;
    }
    uint64_t fee = 0;
    result = check_node(node, normalized, &local, &obs, &fee);
    if (result != XSL_PENDING_STATUS_MEMPOOL) goto done;
    if (spent) {
        result = read_inputs(node, &local, before.height, fee, verify, verify_ctx, &checked);
        if (result != XSL_PENDING_STATUS_MEMPOOL) goto done;
        uint64_t latest_fee = 0;
        result = check_node(node, normalized, &local, &obs, &latest_fee);
        if (result != XSL_PENDING_STATUS_MEMPOOL) goto done;
        if (latest_fee != fee) { result = XSL_PENDING_STATUS_MISMATCH; goto done; }
    }
    status = xsl_wallet_read_tip(node, XSL_DEVNET, &after, &obs.rpc);
    if (status != XSL_PREVIEW_OK || before.height != after.height || memcmp(before.id, after.id, sizeof before.id)) {
        result = status == XSL_PREVIEW_RPC ? XSL_PENDING_STATUS_RPC : XSL_PENDING_STATUS_STALE;
        goto done;
    }
    out->raw = local;
    local = (XslWalletBytes){0};
    out->height = before.height;
    out->fee = fee;
    memcpy(out->tip, before.id, sizeof out->tip);
    if (spent) { *spent = checked; checked = NULL; }
done:
    xsl_block_delta_free(checked);
    xsl_wallet_bytes_wipe(local);
    xsl_rpc_unpin(node);
    return result;
}

XslPendingStatus xsl_wallet_pending_bump_witness(const char *path, const char *txid,
    XslWalletPassphrase password, void *ctx, const XslRpcClient *client, XslPendingBumpWitness *out)
{
    return bump_snapshot(path, txid, password, ctx, client, NULL, NULL, out, NULL);
}

XslPendingStatus xsl_wallet_pending_bump_inputs(const char *path, const char *txid,
    XslWalletPassphrase password, void *ctx, const XslRpcClient *client,
    XslVerifySignature verify, void *verify_ctx, XslPendingBumpWitness *out, XslBlockDelta **spent)
{
    if (spent) *spent = NULL;
    if (!spent || !verify) {
        if (out) *out = (XslPendingBumpWitness){0};
        return XSL_PENDING_STATUS_BAD_REQUEST;
    }
    return bump_snapshot(path, txid, password, ctx, client, verify, verify_ctx, out, spent);
}
