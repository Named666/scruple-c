#include "address.h"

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
    char line[256];
    unsigned network, version;
    while (fgets(line, sizeof line, stdin)) {
        if (line[0] == 'F') {
            char hash_hex[65], extra;
            uint8_t hash[32];
            char bech[XSL_ADDRESS_TEXT_MAX], legacy[XSL_ADDRESS_TEXT_MAX];
            if (sscanf(line, "F %u %u %64s %c", &network, &version, hash_hex, &extra) != 3 ||
                network > XSL_DEVNET || version > 255 || strlen(hash_hex) != 64) return 2;
            for (size_t i = 0; i < sizeof hash; ++i) {
                int hi = hexval(hash_hex[2 * i]), lo = hexval(hash_hex[2 * i + 1]);
                if (hi < 0 || lo < 0) return 2;
                hash[i] = (uint8_t)((hi << 4) | lo);
            }
            if (!xsl_address_format_bech32m((XslNetwork)network, (uint8_t)version,
                                            hash, bech, sizeof bech) ||
                !xsl_address_format_legacy((uint8_t)version, hash, legacy, sizeof legacy))
                return 1;
            printf("%s %s\n", bech, legacy);
        } else if (line[0] == 'P') {
            int net;
            uint8_t ver, hash[32];
            size_t line_len = strlen(line);
            while (line_len && (line[line_len - 1] == '\n' || line[line_len - 1] == '\r'))
                line[--line_len] = '\0';
            if (line_len < 3 || line[1] != ' ') return 2;
            if (!xsl_address_parse(line + 2, &net, &ver, hash)) {
                puts("invalid");
            } else {
                printf("%d %u ", net, (unsigned)ver);
                print_hex(hash, sizeof hash);
                putchar('\n');
            }
        } else {
            return 2;
        }
    }
    return ferror(stdin) ? 1 : 0;
}
