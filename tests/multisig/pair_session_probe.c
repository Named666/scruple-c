#define _POSIX_C_SOURCE 200809L
#include "multisig_pair_session.h"
#include "sqi_verify_ref.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"pair session:%d: %s\n",__LINE__,#v); exit(1); } } while (0)
static int stop(void *ctx) { (void)ctx; return 1; }

static char *line(FILE *f)
{
    char *p = NULL;
    size_t cap = 0;
    ssize_t n = getline(&p, &cap, f);
    CHECK(n > 1 && p[n-1] == '\n');
    p[n-1] = 0;
    return p;
}

static void check_final(XslMultisigPairSession *s, int compact, const char *expected)
{
    XslMultisigFinal f;
    CHECK(xsl_multisig_pair_final(s, compact, &f));
    char code[5000];
    size_t n;
    CHECK(xsl_multisig_final_encode(&f, code, sizeof code, &n));
    CHECK(n == strlen(expected) && !memcmp(expected, code, n+1));
}

static XslMultisigPairStatus add(XslMultisigPairSession *s, size_t preferred,
    const XslMultisigResponse *response, int allow)
{
    return xsl_multisig_pair_accept(s, preferred, response, allow,
        xsl_verify_signature_reference, NULL, NULL, NULL, NULL);
}

int main(void)
{
    uint8_t keys[4][XSL_SQISIGN_KEY_BYTES];
    for (size_t i = 0; i < 4; ++i) {
        char *p = line(stdin);
        CHECK(strlen(p) == sizeof keys[i] * 2);
        for (size_t j = 0; j < sizeof keys[i]; ++j) {
            unsigned h;
            CHECK(sscanf(p+2*j, "%2x", &h) == 1);
            keys[i][j] = (uint8_t)h;
        }
        free(p);
    }
    char *expected_invite = line(stdin);
    XslMultisigResponse *r[10];
    for (size_t i = 0; i < 10; ++i) {
        char *p = line(stdin);
        CHECK(xsl_multisig_response_decode(p, strlen(p), &r[i]));
        free(p);
    }
    XslMultisigKeyShare share;
    char *p = line(stdin);
    CHECK(xsl_multisig_key_share_decode(p, strlen(p), &share));
    free(p);
    char *expected[3];
    for (size_t i = 0; i < 3; ++i) expected[i] = line(stdin);

    XslMultisigInvite invite = {.network=XSL_DEVNET, .threshold=2, .total_keys=3,
        .pool_size=3, .account=9, .name="Test vault", .label="Test desktop"};
    memcpy(invite.public_key, keys[0], sizeof invite.public_key);
    memset(invite.session, 7, sizeof invite.session);
    XslMultisigPublicPool local = {keys[0], keys[3], 3, 1};
    CHECK(!xsl_multisig_pair_new(&invite, &local, stop, NULL));
    for (unsigned mode = 0; mode < 3; ++mode) {
        XslMultisigPairSession *s = xsl_multisig_pair_new(&invite, &local, NULL, NULL);
        CHECK(s && xsl_multisig_pair_pending(s) == 2);
        XslMultisigFinal ignored;
        CHECK(!xsl_multisig_pair_final(s, 0, &ignored));
        XslMultisigInvite out;
        char code[XSL_MS_INVITE_TEXT];
        size_t code_len;
        CHECK(xsl_multisig_pair_invite(s, &out) && !out.callback[0]);
        CHECK(xsl_multisig_invite_encode(&out, code, sizeof code, &code_len) && !strcmp(code, expected_invite));
        CHECK(add(s, 2, r[0], 0) == XSL_MS_PAIR_OK);
        CHECK(add(s, 2, r[3], 0) == XSL_MS_PAIR_COLLISION);
        CHECK(add(s, 2, r[4], 0) == XSL_MS_PAIR_COLLISION);
        CHECK(add(s, 2, r[5], 0) == XSL_MS_PAIR_POOL);
        CHECK(add(s, 2, r[6], 1) == XSL_MS_PAIR_COLLISION);
        for (size_t i = 7; i < 10; ++i) CHECK(add(s, 2, r[i], 1) == XSL_MS_PAIR_PROOF);
        CHECK(xsl_multisig_pair_pending(s) == 1 && xsl_multisig_pair_pool_size(s) == 3);
        CHECK(xsl_multisig_pair_accept(s, 1, r[1], 0, xsl_verify_signature_reference,
            NULL, stop, NULL, NULL) == XSL_MS_PAIR_CANCELLED);
        CHECK(add(s, 2, r[2], 0) == XSL_MS_PAIR_DOWNGRADE);
        CHECK(xsl_multisig_pair_pending(s) == 1 && xsl_multisig_pair_pool_size(s) == 3);
        if (mode == 0) {
            CHECK(add(s, 2, r[1], 0) == XSL_MS_PAIR_OK);
            check_final(s, 0, expected[0]);
            check_final(s, 1, expected[1]);
        } else {
            if (mode == 1) CHECK(add(s, 2, r[2], 1) == XSL_MS_PAIR_OK);
            else {
                CHECK(xsl_multisig_pair_accept_share(s, 2, &share, 0,
                    xsl_verify_signature_reference, NULL, NULL, NULL, NULL) == XSL_MS_PAIR_DOWNGRADE);
                CHECK(xsl_multisig_pair_accept_share(s, 2, &share, 1,
                    xsl_verify_signature_reference, NULL, NULL, NULL, NULL) == XSL_MS_PAIR_OK);
            }
            CHECK(xsl_multisig_pair_pool_size(s) == 1);
            check_final(s, 0, expected[2]);
            check_final(s, 1, expected[2]);
        }
        CHECK(!xsl_multisig_pair_pending(s) && !xsl_multisig_pair_invite(s, &out));
        xsl_multisig_pair_free(s);
    }
    free(expected_invite);
    for (size_t i = 0; i < 10; ++i) xsl_multisig_response_free(r[i]);
    for (size_t i = 0; i < 3; ++i) free(expected[i]);
    puts("Guided offline acceptance and unchanged failures passed; full/compact/downgraded vault wire matched Rust v0.0.7.");
    return 0;
}
