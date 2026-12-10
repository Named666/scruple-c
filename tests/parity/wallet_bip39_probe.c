#include "bip39.h"

#include <stdio.h>
#include <string.h>

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void print_hex(const uint8_t *p, size_t n)
{
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) printf("%c%c", h[p[i] >> 4], h[p[i] & 15]);
}

int main(void)
{
    char line[256], phrase[XSL_BIP39_PHRASE_MAX];
    while (fgets(line, sizeof line, stdin)) {
        uint8_t entropy[32], recovered[32];
        size_t len = strcspn(line, "\r\n");
        if (len != 64) return 2;
        for (size_t i = 0; i < 32; ++i) {
            int hi = hexval(line[2 * i]), lo = hexval(line[2 * i + 1]);
            if (hi < 0 || lo < 0) return 2;
            entropy[i] = (uint8_t)((hi << 4) | lo);
        }
        if (!xsl_bip39_entropy_to_mnemonic(entropy, phrase, sizeof phrase) ||
            !xsl_bip39_mnemonic_to_entropy(phrase, recovered) ||
            memcmp(entropy, recovered, sizeof entropy) != 0) return 1;
        printf("%s ", phrase);
        print_hex(recovered, sizeof recovered);
        putchar('\n');
    }
    return ferror(stdin) ? 1 : 0;
}
