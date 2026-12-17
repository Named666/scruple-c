#define _POSIX_C_SOURCE 200809L
#include "multisig_key_share.h"
#include "sqi_verify_ref.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "key-share:%d: %s\n", __LINE__, #v); exit(1); } } while (0)

static int unavailable(void *ctx, const uint8_t *pk, const XslHash digest, const uint8_t *sig)
{
    (void)ctx; (void)pk; (void)digest; (void)sig;
    return -1;
}

static int cancel(void *ctx) { (void)ctx; return 1; }

int main(int argc, char **argv)
{
    REQUIRE(argc == 1 || (argc == 2 && !strcmp(argv[1], "parse")));
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) >= 0) {
        if (n && line[n-1] == '\n') line[--n] = 0;
        const char *payload = line;
        unsigned expected = 0, verdict = 0;
        if (argc == 1) {
            int offset;
            REQUIRE(sscanf(line, "%u %u %n", &expected, &verdict, &offset) == 2);
            payload += offset;
        }
        XslMultisigKeyShare share;
        memset(&share, 0x5a, sizeof share);
        unsigned char previous[sizeof share];
        memcpy(previous, &share, sizeof share);
        if (!xsl_multisig_key_share_decode(payload, (size_t)(line+n-payload), &share)) {
            REQUIRE(argc == 2 && !memcmp(previous, &share, sizeof share));
            puts("invalid");
            continue;
        }
        size_t size, written = 77;
        REQUIRE(xsl_multisig_key_share_encode(&share, NULL, 0, &size));
        char out[512] = {0};
        REQUIRE(size < sizeof out);
        REQUIRE(!xsl_multisig_key_share_encode(&share, out, size, &written) && written == 77 && out[0] == 0);
        REQUIRE(xsl_multisig_key_share_encode(&share, out, size+1, &written) && written == size);
        if (argc == 1) {
            REQUIRE(!strcmp(out, payload));
            REQUIRE(xsl_multisig_key_share_verify(&share, (XslNetwork)expected,
                xsl_verify_signature_reference, NULL, NULL, NULL) == (XslMultisigProofStatus)verdict);
            if (!verdict) {
                REQUIRE(xsl_multisig_key_share_verify(&share, (XslNetwork)expected,
                    unavailable, NULL, NULL, NULL) == XSL_MS_POP_BACKEND);
                REQUIRE(xsl_multisig_key_share_verify(&share, (XslNetwork)expected,
                    unavailable, NULL, cancel, NULL) == XSL_MS_POP_CANCELLED);
            }
        }
        puts(out);
    }
    free(line);
    return 0;
}
