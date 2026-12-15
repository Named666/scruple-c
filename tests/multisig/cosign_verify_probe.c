#define _POSIX_C_SOURCE 200809L
#include "multisig_cosign_verify.h"
#include "address.h"
#include "sqi_verify_ref.h"
#include "wallet_sqi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"cosign verify:%d: %s\n",__LINE__,#v); exit(1); } } while (0)

static int backend_failure(void *ctx, const uint8_t *key, const XslHash hash, const uint8_t *sig)
{
    (void)ctx; (void)key; (void)hash; (void)sig;
    return -1;
}

static int stop(void *data) { return data != NULL; }

static int matches(const uint8_t *bytes, size_t n, const char *hex)
{
    static const char digits[]="0123456789abcdef";
    if (strlen(hex)!=n*2) return 0;
    for (size_t i=0; i<n; ++i)
        if (hex[2*i]!=digits[bytes[i]>>4] || hex[2*i+1]!=digits[bytes[i]&15]) return 0;
    return 1;
}

static int stop_after_first(void *data)
{
    unsigned *calls = data;
    return ++*calls == 3;
}

static void merge(void)
{
    char *line = NULL;
    size_t cap = 0, cases = 0;
    while (getline(&line,&cap,stdin)>0) {
        const char *lhs = strtok(line," \n"), *rhs = strtok(NULL," \n"), *num = strtok(NULL," \n");
        CHECK(lhs && rhs && num);
        XslCosignRequest *base, *other;
        CHECK(xsl_cosign_decode(lhs,strlen(lhs),&base) && xsl_cosign_decode(rhs,strlen(rhs),&other));
        char marker, *out = &marker;
        size_t len = 99, added = 99;
        CHECK(xsl_cosign_merge(base,other,XSL_TESTNET,xsl_verify_signature_reference,NULL,
            NULL,NULL,&out,&len,&added)==XSL_COSIGN_REVIEW_INVALID);
        CHECK(xsl_cosign_merge(base,other,XSL_DEVNET,xsl_verify_signature_reference,NULL,
            stop,&marker,&out,&len,&added)==XSL_COSIGN_REVIEW_CANCELLED);
        CHECK(out == &marker && len == 99 && added == 99);
        if (!strcmp(num,"-")) {
            CHECK(xsl_cosign_merge(base,other,XSL_DEVNET,xsl_verify_signature_reference,NULL,
                NULL,NULL,&out,&len,&added)==XSL_COSIGN_REVIEW_INVALID);
            CHECK(out == &marker && len == 99 && added == 99);
        } else {
            if (!cases) {
                unsigned calls = 0;
                CHECK(xsl_cosign_merge(base,other,XSL_DEVNET,xsl_verify_signature_reference,NULL,
                    stop_after_first,&calls,&out,&len,&added)==XSL_COSIGN_REVIEW_CANCELLED);
                CHECK(calls == 3 && out == &marker && len == 99 && added == 99);
                CHECK(xsl_cosign_merge(base,other,XSL_DEVNET,backend_failure,NULL,
                    NULL,NULL,&out,&len,&added)==XSL_COSIGN_REVIEW_BACKEND);
                CHECK(out == &marker && len == 99 && added == 99);
            }
            const char *expected = strtok(NULL," \n");
            CHECK(expected && xsl_cosign_merge(base,other,XSL_DEVNET,xsl_verify_signature_reference,NULL,
                NULL,NULL,&out,&len,&added)==XSL_COSIGN_REVIEW_OK);
            CHECK(added == (size_t)strtoul(num,NULL,10) && len == strlen(expected) && !strcmp(out,expected));
            free(out);
        }
        char *original;
        CHECK(xsl_cosign_encode(base,&original,&len) && !strcmp(original,lhs));
        free(original);
        CHECK(xsl_cosign_encode(other,&original,&len) && !strcmp(original,rhs));
        free(original);
        xsl_cosign_free(other);
        xsl_cosign_free(base);
        ++cases;
    }
    free(line);
    CHECK(cases == 10);
    puts("Matched ten Rust partial merges: duplicates, stale signatures, unrelated signers and exact spend identity.");
}

typedef struct {
    uint8_t key[XSL_SQISIGN_KEY_BYTES], secret[XSL_SQISIGN_SECRET_KEY_BYTES];
    XslHash digest;
    unsigned calls;
    int corrupt;
} Signer;

static int sign_exact(void *context, const uint8_t *pk, const XslHash digest, uint8_t *signature)
{
    Signer *s = context;
    ++s->calls;
    if (memcmp(pk,s->key,sizeof s->key) || memcmp(digest,s->digest,sizeof s->digest)) return -1;
    if (!xsl_sqi_sign(s->secret,digest,XSL_HASH_SIZE,signature)) return -1;
    if (s->corrupt) signature[23] ^= 1;
    return 1;
}

static void read_hash(const char *hex, XslHash h)
{
    CHECK(strlen(hex) == 2 * XSL_HASH_SIZE);
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        unsigned octet;
        CHECK(sscanf(hex + 2*i,"%2x",&octet) == 1);
        h[i] = (uint8_t)octet;
    }
}

static void sign_reviewed(void)
{
    char *line = NULL;
    size_t cap = 0, count = 0;
    while (getline(&line,&cap,stdin) > 0) {
        const char *seed = strtok(line," \n"), *owner = strtok(NULL," \n"),
            *digest = strtok(NULL," \n"), *code = strtok(NULL," \n");
        CHECK(seed && owner && digest && code && !strtok(NULL," \n"));
        XslCosignRequest *q;
        CHECK(xsl_cosign_decode(code,strlen(code),&q));
        Signer s = {0};
        XslHash hash, wrong;
        read_hash(digest,s.digest);
        read_hash(owner,hash);
        memcpy(wrong,s.digest,sizeof wrong);
        wrong[0] ^= 1;
        uint8_t root[32];
        memset(root,(int)strtoul(seed,NULL,10),sizeof root);
        CHECK(xsl_sqi_keypair_from_seed(root,s.key,s.secret));
        char marker, *out = &marker;
        size_t len = 99, added = 99;
#define TRY(req, dg, own, cancel, ctx) xsl_cosign_sign_reviewed(req,dg,own,s.key,sign_exact,&s, \
    xsl_verify_signature_reference,NULL,cancel,ctx,&out,&len,&added)
        CHECK(TRY(q,wrong,hash,NULL,NULL) == XSL_COSIGN_REVIEW_INVALID);
        CHECK(TRY(q,s.digest,wrong,NULL,NULL) == XSL_COSIGN_REVIEW_INVALID);
        q->network = XSL_TESTNET;
        CHECK(TRY(q,s.digest,hash,NULL,NULL) == XSL_COSIGN_REVIEW_INVALID);
        q->network = XSL_DEVNET;
        CHECK(TRY(q,s.digest,hash,stop,&marker) == XSL_COSIGN_REVIEW_CANCELLED);
        CHECK(!s.calls && out == &marker && len == 99 && added == 99);
        s.corrupt = 1;
        CHECK(TRY(q,s.digest,hash,NULL,NULL) == XSL_COSIGN_REVIEW_BACKEND);
        CHECK(s.calls == 1 && out == &marker && len == 99 && added == 99);
        s.corrupt = 0;
        CHECK(TRY(q,s.digest,hash,NULL,NULL) == XSL_COSIGN_REVIEW_OK && added == 1 && s.calls == 2);
        XslCosignRequest *signed_request;
        CHECK(xsl_cosign_decode(out,len,&signed_request));
        char *signed_code = out;
        CHECK(TRY(signed_request,s.digest,hash,NULL,NULL) == XSL_COSIGN_REVIEW_OK && added == 0);
        CHECK(s.calls == 2 && !strcmp(out,signed_code));
#undef TRY
        xsl_sqi_secret_key_wipe(s.secret);
        printf("%s %s %s %s %s\n",seed,owner,digest,code,signed_code);
        free(out);
        free(signed_code);
        xsl_cosign_free(signed_request);
        xsl_cosign_free(q);
        ++count;
    }
    CHECK(count == 3);
    free(line);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1],"reviewed-sign")) { sign_reviewed(); return 0; }
    if (argc == 2 && !strcmp(argv[1],"merge")) { merge(); return 0; }
    char *line = NULL;
    size_t cap = 0;
    unsigned count = 0, complete = 0, owners = 0;
    while (getline(&line,&cap,stdin)>0) {
        const char *network = strtok(line," \n"), *id = strtok(NULL," \n"), *digest = strtok(NULL," \n");
        const char *wire = strtok(NULL," \n"), *code = strtok(NULL," \n");
        CHECK(network && id && digest && wire && code);
        XslCosignRequest *request;
        CHECK(xsl_cosign_decode(code,strlen(code),&request));
        char *encoded = NULL;
        size_t encoded_size;
        CHECK(xsl_cosign_encode(request, &encoded, &encoded_size) &&
              encoded_size == strlen(code) && !strcmp(code, encoded));
        free(encoded);
        XslNetwork expected = (XslNetwork)strtoul(network,NULL,10);
        uint8_t marker, *out = &marker;
        size_t size = 19;
        XslCosignReview result;
        CHECK(xsl_cosign_review(request,(XslNetwork)((expected+1)%3), xsl_verify_signature_reference,NULL,
            NULL,NULL,&result,&out,&size)==XSL_COSIGN_REVIEW_INVALID && out==&marker && size==19);
        CHECK(xsl_cosign_review(request,expected,xsl_verify_signature_reference,NULL,stop,&marker,
            &result,&out,&size)==XSL_COSIGN_REVIEW_CANCELLED && out==&marker && size==19);
        if (request->signature_count)
            CHECK(xsl_cosign_review(request,expected,backend_failure,NULL,NULL,NULL,&result,&out,&size)==
                XSL_COSIGN_REVIEW_BACKEND && out==&marker && size==19);
        CHECK(xsl_cosign_review(request,expected,xsl_verify_signature_reference,NULL,NULL,NULL,&result,&out,&size)==
            XSL_COSIGN_REVIEW_OK);
        CHECK(matches(result.txid,XSL_HASH_SIZE,id) && matches(result.digest,XSL_HASH_SIZE,digest));
        const size_t required_owners = request->descriptor_count + 1;
        CHECK(result.authorizations == required_owners && result.complete_authorizations <= required_owners);
        owners += (unsigned)result.authorizations;
        for (size_t i = 0; i < result.authorizations; ++i) {
            const XslCosignApproval *row = &result.approvals[i];
            char address[XSL_ADDRESS_TEXT_MAX], expected_row[XSL_ADDRESS_TEXT_MAX+28];
            CHECK(xsl_address_format_legacy(row->version,row->address,address,sizeof address));
            int n = snprintf(expected_row,sizeof expected_row,"%s,%u,%u,%u,%u",address,
                (unsigned)row->valid,(unsigned)row->threshold,(unsigned)row->key_count,
                (unsigned)row->valid_key_mask);
            CHECK(n > 0 && (size_t)n < sizeof expected_row);
            const char *rust_row = strtok(NULL," \n");
            CHECK(rust_row && !strcmp(rust_row,expected_row));
        }
        CHECK(!strtok(NULL," \n"));
        if (!strcmp(wire,"-")) CHECK(!out && !size && result.complete_authorizations<required_owners);
        else {
            CHECK(out && matches(out,size,wire) && result.complete_authorizations==required_owners);
            ++complete;
        }
        free(out);
        xsl_cosign_free(request);
        ++count;
    }
    CHECK(count==30 && owners==63 && complete==9);
    free(line);
    puts("Matched 30 Rust txids/digests, 63 owner signer masks, and nine complete witness encodings.");
    return 0;
}
