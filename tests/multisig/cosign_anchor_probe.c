#include "wallet_cosign_anchor.h"
#include "wallet_payment_internal.h"
#include "network_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"cosign anchor:%d: %s\n",__LINE__,#v); exit(1); } } while (0)
struct XslRpcPin { int marker; };
enum {GOOD, EMPTY, AMOUNT, TXID, OWNER, COINBASE, REORG, DUP, IMMATURE, LIED_MATURITY,
      WRONG_NET, RPC_FAIL, VERSION, HEIGHT, CANCEL, SECOND_ADDRESS,
      GUARD_EMPTY, GUARD_UNRELATED, GUARD_CONFLICT, GUARD_MOVE, GUARD_TOO_MANY, GUARD_DUP, GUARD_BAD_TX, GUARD_TIP_MOVE};
static int scenario;
static unsigned tips, reads, pools;

XslPreviewStatus xsl_wallet_read_tip(const XslRpcPin *pin, XslNetwork net,
                                    XslWalletTip *out, XslRpcCallResult *error)
{
    CHECK(pin && net == XSL_DEVNET);
    *error = XSL_RPC_CALL_OK;
    if (scenario == WRONG_NET) return XSL_PREVIEW_CHAIN;
    ++tips;
    out->height = (scenario == IMMATURE || scenario == LIED_MATURITY) ? 40 : 200;
    memset(out->id, ((scenario == REORG && tips == 2) || (scenario == GUARD_TIP_MOVE && tips == 3)) ? 8 : 7, XSL_HASH_SIZE);
    return XSL_PREVIEW_OK;
}

static void bytes(char out[static 130], unsigned b)
{
    size_t offset = 0;
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        int n = snprintf(out+offset,130-offset,"%s%u",i ? "," : "",b);
        CHECK(n > 0 && (size_t)n < 130-offset);
        offset += (size_t)n;
    }
}

static const char fixture_id[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
int xsl_rpc_client_hash(const char *s) { return !strcmp(s,fixture_id); }

static XslRpcCallResult pend(XslRpcReadMethod method, const char *const keys[], size_t n, XslRpcAnswer *answer)
{
    char text[512];
    int len;
    if (method == XSL_RPC_READ_MEMPOOL) {
        CHECK(!keys && n == 0);
        ++pools;
        if (scenario == GUARD_EMPTY || (scenario == GUARD_MOVE && pools == 2))
            len = snprintf(text,sizeof text,"{\"count\":0,\"txs\":[]}");
        else if (scenario == GUARD_TOO_MANY)
            len = snprintf(text,sizeof text,"{\"count\":33,\"txs\":[]}");
        else if (scenario == GUARD_DUP)
            len = snprintf(text,sizeof text,"{\"count\":2,\"txs\":[{\"txid\":\"%s\",\"inputs\":1},{\"txid\":\"%s\",\"inputs\":1}]}",fixture_id,fixture_id);
        else
            len = snprintf(text,sizeof text,"{\"count\":1,\"txs\":[{\"txid\":\"%s\",\"inputs\":1}]}",fixture_id);
    } else {
        CHECK(method == XSL_RPC_READ_TX && n == 1 && !strcmp(keys[0],fixture_id));
        len = snprintf(text,sizeof text,"{\"txid\":\"%s\",\"status\":\"mempool\",\"inputs\":[{\"height\":40,\"tx_index\":3,\"out_index\":%d}]}",
            scenario == GUARD_BAD_TX ? "bad" : fixture_id, scenario == GUARD_CONFLICT ? 2 : 3);
    }
    CHECK(len > 0 && (size_t)len < sizeof text);
    answer->body = malloc((size_t)len);
    CHECK(answer->body);
    memcpy(answer->body,text,(size_t)len);
    answer->result = (XslJsonView){answer->body,answer->body+len};
    return XSL_RPC_CALL_OK;
}

XslRpcCallResult xsl_rpc_pinned_read(const XslRpcPin *pin, XslRpcReadMethod method, uint64_t height,
                                   const char *const keys[], size_t n, XslRpcAnswer *answer)
{
    if (scenario >= GUARD_EMPTY && method != XSL_RPC_READ_UTXOS) {
        CHECK(pin && !height);
        return pend(method,keys,n,answer);
    }
    CHECK(pin && method == XSL_RPC_READ_UTXOS && !height && n == (scenario == SECOND_ADDRESS ? 2u : 1u));
    CHECK(strlen(keys[0]) == 64 && !strncmp(keys[0],"03",2));
    if (n == 2) CHECK(!strncmp(keys[1],"04",2));
    ++reads;
    if (scenario == RPC_FAIL) return XSL_RPC_CALL_TIMEOUT;
    char hash[130], txid[130], row[512], extra[512];
    bytes(hash, scenario == OWNER ? 4 : 3);
    bytes(txid, scenario == TXID ? 8 : 9);
    const char *format = "{\"outpoint\":{\"height\":%u,\"tx_index\":3,\"out_index\":%d},"
        "\"utxo\":{\"output\":{\"amount\":%u,\"addr_hash\":[%s],\"addr_version\":%u},"
        "\"txid\":[%s],\"is_coinbase\":%s},\"mature\":%s}";
    const char *maturity = scenario == IMMATURE ? "false" : "true";
    int len = snprintf(row,sizeof row,format,scenario == HEIGHT ? 201u : 40u,2,
        scenario == AMOUNT ? 99999u : 100000u,hash,scenario == VERSION ? 2u : 1u,txid,
        scenario == COINBASE ? "false" : "true",maturity);
    CHECK(len > 0 && (size_t)len < sizeof row);
    if (scenario == SECOND_ADDRESS) {
        bytes(hash,4);
        len = snprintf(extra,sizeof extra,format,40u,3,100000u,hash,1u,txid,"true","true");
        CHECK(len > 0 && (size_t)len < sizeof extra);
    }
    const char *right = scenario == DUP ? row : scenario == SECOND_ADDRESS ? extra : NULL;
    answer->body = malloc(1200);
    CHECK(answer->body);
    len = snprintf((char *)answer->body,1200,"[%s%s%s]",scenario == EMPTY ? "" : row,
        right ? "," : "",right ? right : "");
    CHECK(len > 0 && len < 1200);
    answer->result.start = answer->body;
    answer->result.end = answer->body + len;
    return XSL_RPC_CALL_OK;
}

void xsl_rpc_answer_free(XslRpcAnswer *answer) { free(answer->body); }

static int stop(void *unused) { (void)unused; return scenario == CANCEL && reads > 0; }

int main(void)
{
    static const XslCosignAnchorStatus expected[] = {XSL_COSIGN_ANCHOR_OK,
        XSL_COSIGN_ANCHOR_MISSING, XSL_COSIGN_ANCHOR_MISMATCH, XSL_COSIGN_ANCHOR_MISMATCH,
        XSL_COSIGN_ANCHOR_RESPONSE, XSL_COSIGN_ANCHOR_MISMATCH, XSL_COSIGN_ANCHOR_STALE,
        XSL_COSIGN_ANCHOR_RESPONSE, XSL_COSIGN_ANCHOR_IMMATURE, XSL_COSIGN_ANCHOR_RESPONSE,
        XSL_COSIGN_ANCHOR_NETWORK, XSL_COSIGN_ANCHOR_RPC, XSL_COSIGN_ANCHOR_MISMATCH,
        XSL_COSIGN_ANCHOR_RESPONSE, XSL_COSIGN_ANCHOR_CANCELLED, XSL_COSIGN_ANCHOR_OK};
    XslCosignInput inputs[2] = {{.point={40,3,2}, .output={100000,1,{0}},.coinbase=1}};
    memset(inputs[0].txid,9,32);
    memset(inputs[0].output.address,3,32);
    inputs[1] = inputs[0];
    inputs[1].point.out_index = 3;
    memset(inputs[1].output.address,4,32);
    XslOutput output = {.version=1,.amount=90000};
    struct XslRpcPin pin = {0};
    CHECK(xsl_network_params(XSL_DEVNET)->coinbase_maturity > 1);
    for (scenario = GOOD; scenario <= SECOND_ADDRESS; ++scenario) {
        tips = reads = 0;
        const XslCosignRequest request = {.network=XSL_DEVNET,.input_count=scenario == SECOND_ADDRESS ? 2u : 1u,
            .output_count=1,.inputs=inputs,.outputs=&output};
        XslCosignAnchor anchor = {.height=88,.hash={11}};
        CHECK(xsl_wallet_cosign_anchor(&pin,&request,stop,NULL,&anchor) == expected[scenario]);
        if (expected[scenario] == XSL_COSIGN_ANCHOR_OK)
            CHECK(tips==2 && reads==1 && anchor.height==200 && anchor.hash[31]==7);
        else CHECK(anchor.height==88 && anchor.hash[0]==11);
    }
    static const XslCosignSignGuardStatus guard[] = {XSL_COSIGN_SIGN_GUARD_OK,
        XSL_COSIGN_SIGN_GUARD_OK, XSL_COSIGN_SIGN_GUARD_PENDING, XSL_COSIGN_SIGN_GUARD_STALE,
        XSL_COSIGN_SIGN_GUARD_LIMIT, XSL_COSIGN_SIGN_GUARD_RESPONSE, XSL_COSIGN_SIGN_GUARD_RESPONSE,
        XSL_COSIGN_SIGN_GUARD_STALE};
    for (scenario = GUARD_EMPTY; scenario <= GUARD_TIP_MOVE; ++scenario) {
        tips = reads = pools = 0;
        const XslCosignRequest request = {.network=XSL_DEVNET,.input_count=1,.output_count=1,
            .inputs=inputs,.outputs=&output};
        XslCosignAnchor anchor = {.height=200};
        memset(anchor.hash,7,sizeof anchor.hash);
        CHECK(xsl_wallet_cosign_sign_guard(&pin,&request,&anchor,stop,NULL) == guard[scenario-GUARD_EMPTY]);
    }
    puts("Signing guard fails closed for stale, oversized, duplicate and malformed snapshots.");
    puts("Private devnet cosign input anchor: exact fields, unspent and maturity checks, same-height reorg, cancellation.");
    return 0;
}
