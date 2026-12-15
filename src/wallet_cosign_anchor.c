#include "wallet_cosign_anchor.h"
#include "wallet_payment_internal.h"
#include "wallet_rpc_coin.h"
#include "network_internal.h"

#include <stdlib.h>
#include <string.h>

enum { BATCH = 64, MAX_ROWS = 32768 };

static int hash_order(const void *a, const void *b) { return memcmp(a,b,XSL_HASH_SIZE); }

static XslCosignAnchorStatus tip(const XslRpcPin *pin, XslWalletTip *out)
{
    XslRpcCallResult error;
    switch (xsl_wallet_read_tip(pin, XSL_DEVNET, out, &error)) {
    case XSL_PREVIEW_OK: return XSL_COSIGN_ANCHOR_OK;
    case XSL_PREVIEW_CHAIN: return XSL_COSIGN_ANCHOR_NETWORK;
    case XSL_PREVIEW_RPC: return XSL_COSIGN_ANCHOR_RPC;
    default: return XSL_COSIGN_ANCHOR_RESPONSE;
    }
}

static size_t lower(const XslCosignRequest *request, const XslOutPoint *point)
{
    size_t lo = 0, hi = request->input_count;
    while (lo < hi) {
        size_t mid = lo + (hi-lo)/2;
        if (xsl_wallet_rpc_point_order(&request->inputs[mid].point, point) < 0) lo = mid+1;
        else hi = mid;
    }
    return lo;
}

static XslCosignAnchorStatus check_batch(XslJsonView result, const XslCosignRequest *request,
    const void *keys, size_t key_count, const XslWalletTip *snapshot, unsigned maturity,
    uint8_t *seen, size_t *rows, int (*cancelled)(void *), void *context)
{
    XslJsonArray array;
    XslJsonView row;
    if (!xsl_json_array(result,&array)) return XSL_COSIGN_ANCHOR_RESPONSE;
    int next;
    while ((next = xsl_json_next(&array,&row)) > 0) {
        if (++*rows > MAX_ROWS) return XSL_COSIGN_ANCHOR_LIMIT;
        if (cancelled && cancelled(context)) return XSL_COSIGN_ANCHOR_CANCELLED;
        XslWalletRpcCoin coin;
        if (!xsl_wallet_rpc_coin(row,&coin) || !coin.amount || !coin.point.height ||
            coin.point.height > snapshot->height ||
            !bsearch(coin.hash,keys,key_count,XSL_HASH_SIZE,hash_order))
            return XSL_COSIGN_ANCHOR_RESPONSE;
        const int mature = !coin.coinbase || snapshot->height + 1 - coin.point.height >= maturity;
        if (coin.mature != mature) return XSL_COSIGN_ANCHOR_RESPONSE;
        size_t i = lower(request,&coin.point);
        if (i == request->input_count || xsl_wallet_rpc_point_order(&request->inputs[i].point,&coin.point))
            continue;
        if (seen[i]) return XSL_COSIGN_ANCHOR_RESPONSE;
        const XslCosignInput *claim = &request->inputs[i];
        if (claim->output.amount != coin.amount || claim->output.version != coin.version ||
            claim->coinbase != coin.coinbase || memcmp(claim->output.address,coin.hash,XSL_HASH_SIZE) ||
            memcmp(claim->txid,coin.txid,XSL_HASH_SIZE)) return XSL_COSIGN_ANCHOR_MISMATCH;
        if (!mature) return XSL_COSIGN_ANCHOR_IMMATURE;
        seen[i] = 1;
    }
    return next ? XSL_COSIGN_ANCHOR_RESPONSE : XSL_COSIGN_ANCHOR_OK;
}

XslCosignAnchorStatus xsl_wallet_cosign_anchor(const XslRpcPin *pin, const XslCosignRequest *request,
    int (*cancelled)(void *), void *context, XslCosignAnchor *out)
{
    XslCosignMeasure measured;
    if (!pin || !out || !request || request->network != XSL_DEVNET ||
        !xsl_cosign_measure(request,&measured)) return XSL_COSIGN_ANCHOR_INVALID;
    if (cancelled && cancelled(context)) return XSL_COSIGN_ANCHOR_CANCELLED;
    const XslNetworkParams *params = xsl_network_params(XSL_DEVNET);
    XslWalletTip first, last;
    XslCosignAnchorStatus status = tip(pin,&first);
    if (status != XSL_COSIGN_ANCHOR_OK) return status;

    XslHash keys[XSL_MAX_TX_IO];
    size_t n = request->input_count, distinct = 0;
    for (size_t i = 0; i < n; ++i)
        memcpy(keys[i],request->inputs[i].output.address,XSL_HASH_SIZE);
    qsort(keys,n,sizeof *keys,hash_order);
    for (size_t i = 0; i < n; ++i)
        if (!distinct || hash_order(keys[distinct-1],keys[i])) {
            if (distinct != i) memcpy(keys[distinct],keys[i],XSL_HASH_SIZE);
            ++distinct;
        }
    uint8_t seen[XSL_MAX_TX_IO] = {0};
    size_t rows = 0;
    for (size_t at = 0; at < distinct;) {
        if (cancelled && cancelled(context)) return XSL_COSIGN_ANCHOR_CANCELLED;
        static const char digits[] = "0123456789abcdef";
        char hex[BATCH][65];
        const char *refs[BATCH];
        const size_t batch = distinct-at < BATCH ? distinct-at : BATCH;
        for (size_t i = 0; i < batch; ++i) {
            for (size_t j = 0; j < XSL_HASH_SIZE; ++j) {
                uint8_t b = keys[at+i][j];
                hex[i][2*j] = digits[b>>4];
                hex[i][2*j+1] = digits[b&15];
            }
            hex[i][64] = 0;
            refs[i] = hex[i];
        }
        XslRpcAnswer answer;
        if (xsl_rpc_pinned_read(pin,XSL_RPC_READ_UTXOS,0,refs,batch,&answer) != XSL_RPC_CALL_OK)
            return XSL_COSIGN_ANCHOR_RPC;
        status = check_batch(answer.result,request,keys+at,batch,&first,params->coinbase_maturity,
                            seen,&rows,cancelled,context);
        xsl_rpc_answer_free(&answer);
        if (status != XSL_COSIGN_ANCHOR_OK) return status;
        at += batch;
    }
    if (cancelled && cancelled(context)) return XSL_COSIGN_ANCHOR_CANCELLED;
    status = tip(pin,&last);
    if (status != XSL_COSIGN_ANCHOR_OK) return status;
    if (last.height != first.height || memcmp(last.id,first.id,XSL_HASH_SIZE)) return XSL_COSIGN_ANCHOR_STALE;
    for (size_t i = 0; i < n; ++i) if (!seen[i]) return XSL_COSIGN_ANCHOR_MISSING;
    if (cancelled && cancelled(context)) return XSL_COSIGN_ANCHOR_CANCELLED;
    XslCosignAnchor checked = {.height=last.height};
    memcpy(checked.hash,last.id,XSL_HASH_SIZE);
    *out = checked;
    return XSL_COSIGN_ANCHOR_OK;
}

/* The RPC does not expose an atomic read of active UTXOs and pending inputs.
 * Bound the conservative fallback rather than silently checking a prefix. */
enum { PENDING_LIMIT = 32 };
typedef struct { char id[65]; uint64_t inputs; } PendingRow;

static int pending_order(const void *a, const void *b)
{
    return strcmp(((const PendingRow *)a)->id,((const PendingRow *)b)->id);
}

static int pending_text(XslJsonView field, char *out, size_t capacity)
{
    size_t length;
    return xsl_rpc_json_text(&field,out,capacity,&length) && strlen(out) == length;
}

static XslCosignSignGuardStatus pending_snapshot(const XslRpcPin *pin, PendingRow *rows, size_t *count)
{
    XslRpcAnswer response;
    if (xsl_rpc_pinned_read(pin,XSL_RPC_READ_MEMPOOL,0,NULL,0,&response) != XSL_RPC_CALL_OK)
        return XSL_COSIGN_SIGN_GUARD_RPC;
    static const char *const fields[] = {"count","txs"};
    static const char *const row_fields[] = {"txid","inputs"};
    XslJsonView f[2], t[2], entry;
    XslJsonArray array;
    uint64_t declared;
    XslCosignSignGuardStatus result = XSL_COSIGN_SIGN_GUARD_RESPONSE;
    if (!xsl_json_fields(response.result,fields,f,2) || !xsl_json_uint(f[0],&declared) ||
        !xsl_json_array(f[1],&array)) goto done;
    if (declared > PENDING_LIMIT) { result = XSL_COSIGN_SIGN_GUARD_LIMIT; goto done; }
    size_t n = 0;
    int next;
    while ((next = xsl_json_next(&array,&entry)) > 0) {
        if (n >= declared || !xsl_json_fields(entry,row_fields,t,2) ||
            !pending_text(t[0],rows[n].id,sizeof rows[n].id) ||
            !xsl_rpc_client_hash(rows[n].id) ||
            !xsl_json_uint(t[1],&rows[n].inputs) || !rows[n].inputs ||
            rows[n].inputs > XSL_MAX_TX_IO) goto done;
        ++n;
    }
    if (next || n != declared) goto done;
    qsort(rows,n,sizeof *rows,pending_order);
    for (size_t i = 1; i < n; ++i) if (!pending_order(&rows[i-1],&rows[i])) goto done;
    *count = n;
    result = XSL_COSIGN_SIGN_GUARD_OK;
done:
    xsl_rpc_answer_free(&response);
    return result;
}

static XslCosignSignGuardStatus pending_inputs(const XslRpcPin *pin, const PendingRow *tx,
    const XslCosignRequest *request, int (*cancelled)(void *), void *context)
{
    XslRpcAnswer response;
    const char *ids[] = {tx->id};
    if (xsl_rpc_pinned_read(pin,XSL_RPC_READ_TX,0,ids,1,&response) != XSL_RPC_CALL_OK)
        return XSL_COSIGN_SIGN_GUARD_RPC;
    static const char *const fields[] = {"txid","status","inputs"};
    XslJsonView f[3], row;
    XslJsonArray array;
    char id[65], state[16];
    XslCosignSignGuardStatus result = XSL_COSIGN_SIGN_GUARD_RESPONSE;
    if (!xsl_json_fields(response.result,fields,f,3) ||
        !pending_text(f[0],id,sizeof id) || strcmp(id,tx->id) ||
        !pending_text(f[1],state,sizeof state) || !xsl_json_array(f[2],&array)) goto done;
    if (strcmp(state,"mempool")) { result = XSL_COSIGN_SIGN_GUARD_STALE; goto done; }
    int next, conflict = 0;
    size_t n = 0;
    while ((next = xsl_json_next(&array,&row)) > 0) {
        if (cancelled && cancelled(context)) { result = XSL_COSIGN_SIGN_GUARD_CANCELLED; goto done; }
        XslOutPoint point;
        if (++n > tx->inputs || !xsl_wallet_rpc_point(row,&point) || !point.height) goto done;
        size_t i = lower(request,&point);
        if (i < request->input_count && !xsl_wallet_rpc_point_order(&request->inputs[i].point,&point)) conflict = 1;
    }
    if (next || n != tx->inputs) goto done;
    result = conflict ? XSL_COSIGN_SIGN_GUARD_PENDING : XSL_COSIGN_SIGN_GUARD_OK;
done:
    xsl_rpc_answer_free(&response);
    return result;
}

XslCosignSignGuardStatus xsl_wallet_cosign_sign_guard(const XslRpcPin *pin,
    const XslCosignRequest *q, const XslCosignAnchor *reviewed, int (*cancelled)(void *), void *context)
{
    if (!reviewed || !q || !pin || q->network != XSL_DEVNET) return XSL_COSIGN_SIGN_GUARD_INVALID;
    XslCosignAnchor observed;
    XslCosignAnchorStatus active = xsl_wallet_cosign_anchor(pin,q,cancelled,context,&observed);
    if (active == XSL_COSIGN_ANCHOR_CANCELLED) return XSL_COSIGN_SIGN_GUARD_CANCELLED;
    if (active == XSL_COSIGN_ANCHOR_INVALID) return XSL_COSIGN_SIGN_GUARD_INVALID;
    if (active == XSL_COSIGN_ANCHOR_STALE) return XSL_COSIGN_SIGN_GUARD_STALE;
    if (active != XSL_COSIGN_ANCHOR_OK) return XSL_COSIGN_SIGN_GUARD_ACTIVE;
    if (reviewed->height != observed.height || memcmp(reviewed->hash,observed.hash,XSL_HASH_SIZE))
        return XSL_COSIGN_SIGN_GUARD_STALE;
    PendingRow before[PENDING_LIMIT], after[PENDING_LIMIT];
    size_t n, m;
    XslCosignSignGuardStatus status = pending_snapshot(pin,before,&n);
    if (status != XSL_COSIGN_SIGN_GUARD_OK) return status;
    for (size_t i = 0; i < n; ++i) {
        if (cancelled && cancelled(context)) return XSL_COSIGN_SIGN_GUARD_CANCELLED;
        status = pending_inputs(pin,&before[i],q,cancelled,context);
        if (status != XSL_COSIGN_SIGN_GUARD_OK) return status;
    }
    if (cancelled && cancelled(context)) return XSL_COSIGN_SIGN_GUARD_CANCELLED;
    status = pending_snapshot(pin,after,&m);
    if (status != XSL_COSIGN_SIGN_GUARD_OK) return status;
    if (n != m) return XSL_COSIGN_SIGN_GUARD_STALE;
    for (size_t i = 0; i < n; ++i)
        if (pending_order(&before[i],&after[i]) || before[i].inputs != after[i].inputs)
            return XSL_COSIGN_SIGN_GUARD_STALE;
    XslWalletTip last;
    if (tip(pin,&last) != XSL_COSIGN_ANCHOR_OK) return XSL_COSIGN_SIGN_GUARD_ACTIVE;
    if (reviewed->height != last.height || memcmp(reviewed->hash,last.id,XSL_HASH_SIZE))
        return XSL_COSIGN_SIGN_GUARD_STALE;
    return cancelled && cancelled(context) ? XSL_COSIGN_SIGN_GUARD_CANCELLED : XSL_COSIGN_SIGN_GUARD_OK;
}
