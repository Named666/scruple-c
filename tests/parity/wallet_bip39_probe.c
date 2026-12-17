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
        uint8_t entropy[32] = {0}, recovered[32];
        size_t len = strcspn(line, "\r\n");
        size_t entropy_len = len / 2, recovered_len = 0;
        if (len % 2 || (entropy_len != 16 && entropy_len != 20 &&
                        entropy_len != 24 && entropy_len != 28 && entropy_len != 32))
            return 2;
        for (size_t i = 0; i < entropy_len; ++i) {
            int hi = hexval(line[2 * i]), lo = hexval(line[2 * i + 1]);
            if (hi < 0 || lo < 0) return 2;
            entropy[i] = (uint8_t)((hi << 4) | lo);
        }
        if (!xsl_bip39_entropy_to_mnemonic_n(entropy, entropy_len,
                                             phrase, sizeof phrase) ||
            !xsl_bip39_mnemonic_to_entropy_n(phrase, recovered, &recovered_len) ||
            entropy_len != recovered_len || memcmp(entropy, recovered, entropy_len) != 0)
            return 1;
        printf("%s ", phrase);
        print_hex(recovered, recovered_len);
        putchar('\n');
    }
    return ferror(stdin) ? 1 : 0;
}
