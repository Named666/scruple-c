#include "wallet_cosign_inspect.h"

#include <string.h>

XslCosignInspectionStatus xsl_wallet_cosign_inspect(const XslRpcPin *pin, const char *code, size_t size,
    XslVerifySignature verify, void *vctx, int (*cancelled)(void *), void *ctx, XslCosignInspection *out)
{
    XslCosignInspectionStatus result = {XSL_COSIGN_REVIEW_INVALID,XSL_COSIGN_ANCHOR_INVALID};
    if (!pin || !code || !verify || !out) return result;
    if (cancelled && cancelled(ctx)) {
        result.review = XSL_COSIGN_REVIEW_CANCELLED;
        return result;
    }
    XslCosignRequest *request = NULL;
    if (!xsl_cosign_decode(code,size,&request)) return result;
    XslCosignInspection checked = {0};
    result.review = xsl_cosign_review(request,XSL_DEVNET,verify,vctx,cancelled,ctx,
                                      &checked.transaction,NULL,NULL);
    if (result.review == XSL_COSIGN_REVIEW_OK) {
        result.anchor = xsl_wallet_cosign_anchor(pin,request,cancelled,ctx,&checked.checked_tip);
        if (result.anchor == XSL_COSIGN_ANCHOR_OK) {
            checked.output_count = request->output_count;
            memcpy(checked.outputs,request->outputs,request->output_count * sizeof *request->outputs);
            *out = checked;
        }
    }
    xsl_cosign_free(request);
    return result;
}
