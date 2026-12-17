#include "base64url.h"
#include <stdio.h>
#include <string.h>

int main(void)
{
    char line[2048], out[2048];
    uint8_t decoded[1536];
    while (fgets(line, sizeof line, stdin)) {
        size_t len = strlen(line), n = 777;
        if (!len || line[--len] != '\n') return 1;
        if (!xsl_base64url_decode(line, len, decoded, sizeof decoded, &n)) {
            if (n != 777) return 1;
            puts("!");
            continue;
        }
        size_t query = 0, encoded = 0;
        if (!xsl_base64url_decode(line, len, NULL, 0, &query) || n != query ||
            !xsl_base64url_encode(decoded, n, out, sizeof out, &encoded) ||
            encoded != len || memcmp(out, line, len)) return 1;
        puts(out);
    }
    return ferror(stdin) || ferror(stdout);
}
