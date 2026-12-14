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
