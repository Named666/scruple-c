#include "sqi_verify_ref.h"

#include <stdio.h>
#include <string.h>

static int from_hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

int main(void)
{
    enum { N = XSL_SQISIGN_KEY_BYTES + XSL_HASH_SIZE + XSL_SQISIGN_SIG_BYTES };
    char line[10 + 2 * N + 2]; /* "signature " prefix, newline and terminator. */
    uint8_t bytes[N];
    while (fgets(line, sizeof line, stdin)) {
        if (strlen(line) != 10 + 2 * N + 1 || strncmp(line, "signature ", 10) ||
            line[10 + 2 * N] != '\n') return 2;
        for (size_t i = 0; i < N; ++i) {
            int a = from_hex(line[10 + 2 * i]), b = from_hex(line[11 + 2 * i]);
            if (a < 0 || b < 0) return 2;
            bytes[i] = (uint8_t)(a * 16 + b);
        }
        int ok = xsl_verify_signature_reference(NULL, bytes, bytes + XSL_SQISIGN_KEY_BYTES,
                                               bytes + XSL_SQISIGN_KEY_BYTES + XSL_HASH_SIZE);
        puts(ok == 1 ? "yes" : "no");
    }
    return ferror(stdin) ? 2 : 0;
}
