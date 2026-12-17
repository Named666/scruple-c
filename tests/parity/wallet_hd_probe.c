#include "wallet_hd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_seed(const char *s, uint8_t out[64])
{
    if (strlen(s) != 128) return 0;
    for (size_t i = 0; i < 64; ++i) {
        int hi = hexval(s[i * 2]), lo = hexval(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void print_hex(const uint8_t *p, size_t n)
{
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) printf("%c%c", h[p[i] >> 4], h[p[i] & 15]);
}

int main(void)
{
    char line[256], seed_hex[129], extra;
    unsigned long account, index;
    while (fgets(line, sizeof line, stdin)) {
        uint8_t master[64], single[32], multi[32];
        if (sscanf(line, "%128s %lu %lu %c", seed_hex, &account, &index, &extra) != 3 ||
            account > UINT32_MAX || index > UINT32_MAX || !decode_seed(seed_hex, master))
            return 2;
        xsl_wallet_child_seed(master, (uint32_t)index, single);
        xsl_wallet_multisig_child_seed(master, (uint32_t)account, (uint32_t)index, multi);
        print_hex(single, sizeof single);
        putchar(' ');
        print_hex(multi, sizeof multi);
        putchar('\n');
    }
    return ferror(stdin) ? 1 : 0;
}
