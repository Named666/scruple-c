#define _POSIX_C_SOURCE 200809L
#include "multisig_cosign_verify.h"
#include "address.h"
#include "sqi_verify_ref.h"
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

int main(void)
{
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
