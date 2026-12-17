#include "sqi_verify_ref.h"
#include "wallet_cosign_submit.h"

#include <stdio.h>
#include <string.h>

static int cancel_now(void *unused) { (void)unused; return 1; }

int main(int argc, char **argv)
{
    if (argc != 7) return 2;
    int rc = 1;
    const XslRpcClient client = {argv[1], argv[2], 5000};
    XslCosignRequest *request = NULL;
    XslRpcPin *pin = NULL;
    if (!xsl_cosign_decode(argv[3], strlen(argv[3]), &request) ||
        xsl_rpc_pin(&client, &pin) != XSL_RPC_CALL_OK) goto done;
    XslCosignReview review;
    if (xsl_cosign_review(request, XSL_DEVNET, xsl_verify_signature_reference, NULL, NULL, NULL,
            &review, NULL, NULL) != XSL_COSIGN_REVIEW_OK) goto done;
    XslCosignAnchor tip;
    if (xsl_wallet_cosign_anchor(pin, request, NULL, NULL, &tip) != XSL_COSIGN_ANCHOR_OK) goto done;
    const char *hex = argv[4];
    if (!strcmp(argv[5], "digest")) review.digest[0] ^= 1;
    if (!strcmp(argv[5], "stale")) tip.hash[0] ^= 1;
    if (!strcmp(argv[5], "bytes")) hex = "00";
    XslCosignSubmitReceipt receipt;
    XslCosignSubmitStatus status = xsl_wallet_cosign_submit_devnet(pin, request, &tip, review.digest,
        hex, xsl_verify_signature_reference, NULL, !strcmp(argv[5], "cancel") ? cancel_now : NULL,
        NULL, &receipt);
    if (!strcmp(argv[6], "blocked") && status == XSL_COSIGN_SUBMIT_BLOCKED &&
        receipt.submission == XSL_RPC_CALL_INVALID && !receipt.txid[0]) {
        puts("blocked");
        rc = 0;
    } else if (!strcmp(argv[6], "accepted") && status == XSL_COSIGN_SUBMIT_MEMPOOL &&
               receipt.submission == XSL_RPC_CALL_OK) {
        puts(receipt.txid);
        rc = 0;
    } else if (!strcmp(argv[6], "uncertain") && status == XSL_COSIGN_SUBMIT_UNCERTAIN &&
               receipt.submission == XSL_RPC_CALL_UNCERTAIN) {
        puts(receipt.txid);
        rc = 0;
    } else fprintf(stderr, "submission status %d, rpc %d, observer %d\n",
        (int)status, (int)receipt.submission, (int)receipt.observation.rpc);
done:
    xsl_rpc_unpin(pin);
    xsl_cosign_free(request);
    return rc;
}
