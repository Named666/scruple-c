#include "wallet_cosign_submit.h"

#include <stdlib.h>
#include <string.h>

static int no_peers(const XslRpcPin *node)
{
    XslRpcAnswer answer;
    if (xsl_rpc_pinned_read(node, XSL_RPC_READ_PEERS, 0, NULL, 0, &answer) != XSL_RPC_CALL_OK)
        return 0;
    XslJsonArray peers;
    XslJsonView peer;
    int empty = xsl_json_array(answer.result, &peers) && xsl_json_next(&peers, &peer) == 0;
    xsl_rpc_answer_free(&answer);
    return empty;
}

static int matches_hex(const uint8_t *wire, size_t size, const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < size; ++i) {
        if (*hex++ != digits[wire[i] >> 4] || *hex++ != digits[wire[i] & 15]) return 0;
    }
    return !*hex;
}

XslCosignSubmitStatus xsl_wallet_cosign_submit_devnet(const XslRpcPin *node,
    const XslCosignRequest *request, const XslCosignAnchor *tip, const XslHash digest,
    const char *hex, XslVerifySignature verify, void *verify_context,
    int (*cancelled)(void *), void *cancel_context, XslCosignSubmitReceipt *receipt)
{
    if (!receipt) return XSL_COSIGN_SUBMIT_BLOCKED;
    *receipt = (XslCosignSubmitReceipt){.submission = XSL_RPC_CALL_INVALID};
    if (!node || !request || !tip || !digest || !hex || !verify) return XSL_COSIGN_SUBMIT_BLOCKED;

    uint8_t *wire = NULL;
    size_t size = 0;
    XslCosignReview *result = malloc(sizeof *result);
    XslCosignSubmitStatus status = XSL_COSIGN_SUBMIT_BLOCKED;
    if (!result || xsl_cosign_review(request, XSL_DEVNET, verify, verify_context,
            cancelled, cancel_context, result, &wire, &size) != XSL_COSIGN_REVIEW_OK ||
        !wire || !size || memcmp(digest, result->digest, XSL_HASH_SIZE) ||
        !matches_hex(wire, size, hex) ||
        !no_peers(node) ||
        xsl_wallet_cosign_sign_guard(node, request, tip, cancelled, cancel_context) !=
            XSL_COSIGN_SIGN_GUARD_OK ||
        !no_peers(node) || (cancelled && cancelled(cancel_context))) goto done;

    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        receipt->txid[2*i] = digits[result->txid[i] >> 4];
        receipt->txid[2*i+1] = digits[result->txid[i] & 15];
    }
    /* Rust v0.0.7 uses relay_tx(&tx, true): originate in stem phase. */
    receipt->submission = xsl_rpc_pinned_submit(node, hex, receipt->txid, result->amounts.fee, 0);
    if (receipt->submission == XSL_RPC_CALL_REJECTED) {
        status = XSL_COSIGN_SUBMIT_REJECTED;
        goto done;
    }

    switch (xsl_wallet_observe_exact(node, XSL_DEVNET, receipt->txid, wire, size,
                                    &receipt->observation)) {
    case XSL_PENDING_STATUS_MEMPOOL: status = XSL_COSIGN_SUBMIT_MEMPOOL; break;
    case XSL_PENDING_STATUS_CONFIRMED: status = XSL_COSIGN_SUBMIT_CONFIRMED; break;
    default: status = XSL_COSIGN_SUBMIT_UNCERTAIN; break;
    }

done:
    free(wire);
    free(result);
    return status;
}
