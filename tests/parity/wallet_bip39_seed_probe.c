#include "bip39.h"

#include <stdio.h>
#include <string.h>

static void print_hex(const uint8_t *p, size_t n)
{
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) printf("%c%c", h[p[i] >> 4], h[p[i] & 15]);
}

int main(void)
{
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        char *end = strpbrk(line, "\r\n");
        if (end) *end = '\0';
        char *separator = strchr(line, '|');
        if (!separator) return 2;
        *separator++ = '\0';
        uint8_t seed[64];
        if (!xsl_bip39_mnemonic_to_seed(line, separator, seed)) return 1;
        print_hex(seed, sizeof seed);
        putchar('\n');
        memset(seed, 0, sizeof seed);
    }
    return ferror(stdin) ? 1 : 0;
}
