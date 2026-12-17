#define _POSIX_C_SOURCE 200809L
#include "multisig_final.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(n) do { if (!(n)) { fprintf(stderr, "final:%d: %s\n", __LINE__, #n); return 1; } } while (0)

static int cancel(void *arg)
{
    return arg != NULL;
}

int main(int argc, char **argv)
{
    if (argc > 2) return 1;
    const int inspect = argc == 2 && !strcmp(argv[1], "inspect");
    char *line = NULL;
    size_t cap = 0;
    ssize_t raw;
    while ((raw = getline(&line, &cap, stdin)) >= 0) {
        size_t n = (size_t)raw;
        if (n && line[n-1] == '\n') --n;
        XslMultisigFinal marker;
        XslMultisigFinal *f = &marker;
        if (!xsl_multisig_final_decode(line, n, &f)) {
            REQUIRE(f == &marker);
            puts("invalid");
            continue;
        }
        if (inspect) {
            XslMultisigFinalView verified, unchanged;
            memset(&verified, 0x5a, sizeof verified);
            memcpy(&unchanged, &verified, sizeof unchanged);
            XslNetwork wrong = f->network == XSL_DEVNET ? XSL_MAINNET : XSL_DEVNET;
            uint8_t session[8];
            memcpy(session, f->session, sizeof session);
            session[7] ^= 1;
            REQUIRE(xsl_multisig_final_inspect(f, wrong, NULL, NULL, NULL, NULL,
                                             &verified) == XSL_MS_FINAL_WRONG_NETWORK);
            REQUIRE(xsl_multisig_final_inspect(f, f->network, session, NULL, NULL, NULL,
                                             &verified) == XSL_MS_FINAL_WRONG_SESSION);
            REQUIRE(xsl_multisig_final_inspect(f, f->network, f->session, NULL, cancel, f,
                                             &verified) == XSL_MS_FINAL_CANCELLED);
            REQUIRE(!memcmp(&unchanged, &verified, sizeof verified));
            XslMultisigFinalStatus status = xsl_multisig_final_inspect(f, f->network, f->session,
                f->pools[f->count-1].active, NULL, NULL, &verified);
            if (status == XSL_MS_FINAL_OK) {
                printf("%s %s %d\n", verified.identity.address,
                    verified.identity.security_code, verified.known_key_index);
                REQUIRE(xsl_multisig_final_inspect(f, f->network, NULL, NULL, NULL, NULL,
                                                 &verified) == XSL_MS_FINAL_OK && verified.known_key_index == -1);
            } else {
                REQUIRE(status == XSL_MS_FINAL_BAD_CURVE && !memcmp(&unchanged, &verified, sizeof verified));
                puts("invalid");
            }
        } else {
            size_t need, written;
            REQUIRE(xsl_multisig_final_encode(f, NULL, 0, &need));
            char *text = malloc(need+1);
            REQUIRE(text);
            REQUIRE(xsl_multisig_final_encode(f, text, need+1, &written) && written == need);
            puts(text);
            free(text);
        }
        xsl_multisig_final_free(f);
    }
    free(line);
    return 0;
}
