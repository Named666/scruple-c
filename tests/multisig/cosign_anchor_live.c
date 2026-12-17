#include "wallet_cosign_inspect.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* All node-backed fixtures are unsigned; a verifier call means the fixture
 * was not what we expected. Imported signatures have their own Rust oracle. */
static int unexpected_signature(void *ctx, const uint8_t *key, const uint8_t *digest, const uint8_t *sig)
{
    (void)ctx; (void)key; (void)digest; (void)sig;
    return -1;
}

static void hex(const uint8_t field[static XSL_HASH_SIZE])
{
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) printf("%02x",(unsigned)field[i]);
}

int main(int argc, char **argv)
{
    if (argc != 4 && (argc != 5 || strcmp(argv[4],"guard"))) return 2;
    const XslRpcClient client = {.loopback=argv[1],.cookie_path=argv[2],.timeout_ms=5000};
    XslRpcPin *pin = NULL;
    if (xsl_rpc_pin(&client,&pin) != XSL_RPC_CALL_OK) return 2;
    XslCosignInspection inspection = {.checked_tip = {.height=UINT64_MAX,.hash={7}}};
    const XslCosignInspectionStatus status = xsl_wallet_cosign_inspect(pin,argv[3],strlen(argv[3]),
        unexpected_signature,NULL,NULL,NULL,&inspection);
    if (argc == 5) {
        XslCosignRequest *request;
        if (status.review != XSL_COSIGN_REVIEW_OK || status.anchor != XSL_COSIGN_ANCHOR_OK ||
            !xsl_cosign_decode(argv[3],strlen(argv[3]),&request)) { xsl_rpc_unpin(pin); return 1; }
        XslCosignAnchor wrong = inspection.checked_tip;
        wrong.hash[0] ^= 1;
        XslCosignSignGuardStatus stale = xsl_wallet_cosign_sign_guard(pin,request,&wrong,NULL,NULL);
        XslCosignSignGuardStatus checked = xsl_wallet_cosign_sign_guard(pin,request,&inspection.checked_tip,NULL,NULL);
        xsl_cosign_free(request);
        xsl_rpc_unpin(pin);
        if (stale != XSL_COSIGN_SIGN_GUARD_STALE) return 1;
        if (checked == XSL_COSIGN_SIGN_GUARD_OK) puts("guard-ok");
        else if (checked == XSL_COSIGN_SIGN_GUARD_PENDING) puts("guard-pending");
        else { fprintf(stderr,"unexpected signing guard status: %d\n",(int)checked); return 1; }
        return 0;
    }
    xsl_rpc_unpin(pin);
    if (status.review == XSL_COSIGN_REVIEW_INVALID) {
        if (status.anchor != XSL_COSIGN_ANCHOR_INVALID) return 1;
        puts("invalid");
    } else if (status.review != XSL_COSIGN_REVIEW_OK) {
        fprintf(stderr,"unexpected verification status: %d\n",(int)status.review);
        return 1;
    } else switch (status.anchor) {
    case XSL_COSIGN_ANCHOR_OK:
        if (!inspection.output_count || inspection.transaction.authorizations != 1 ||
            inspection.transaction.complete_authorizations != 0) return 1;
        printf("ok %" PRIu64 " ",inspection.checked_tip.height);
        hex(inspection.checked_tip.hash);
        putchar(' ');
        hex(inspection.transaction.txid);
        putchar(' ');
        hex(inspection.transaction.digest);
        printf(" %" PRIu64 " %zu", inspection.transaction.amounts.fee,
            inspection.transaction.amounts.final_bytes);
        for (size_t i = 0; i < inspection.output_count; ++i) {
            printf(" %" PRIu64 " %u ", inspection.outputs[i].amount, (unsigned)inspection.outputs[i].version);
            hex(inspection.outputs[i].address);
        }
        putchar('\n');
        return 0;
    case XSL_COSIGN_ANCHOR_IMMATURE: puts("immature"); break;
    case XSL_COSIGN_ANCHOR_MISMATCH: puts("mismatch"); break;
    case XSL_COSIGN_ANCHOR_MISSING: puts("missing"); break;
    default: fprintf(stderr,"unexpected anchor status: %d\n",(int)status.anchor); return 1;
    }
    return inspection.checked_tip.height != UINT64_MAX || inspection.checked_tip.hash[0] != 7 ||
        inspection.output_count != 0;
}
