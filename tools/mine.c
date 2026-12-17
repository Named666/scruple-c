#include "mining.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int nibble(char c)
{
    const char *digits = "0123456789abcdef";
    const char *p = strchr(digits, c);
    if (p && *p) return (int)(p - digits);
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_seed(const char *text, XslHash seed)
{
    if (strlen(text) != 2 * XSL_HASH_SIZE) return 0;
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        int hi = nibble(text[2 * i]), lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return 0;
        seed[i] = (uint8_t)(16 * hi + lo);
    }
    return 1;
}

static int parse_count(const char *text, uint64_t *count)
{
    if (!*text || strspn(text, "0123456789") != strlen(text)) return 0;
    errno = 0;
    uintmax_t n = strtoumax(text, NULL, 10);
    if (errno || n == 0 || n > UINT64_MAX) return 0;
    *count = (uint64_t)n;
    return 1;
}

int main(int argc, char **argv)
{
    XslHash seed, id;
    uint64_t attempts;
    if (argc != 3 || !parse_seed(argv[1], seed) || !parse_count(argv[2], &attempts)) {
        fputs("usage: scruple-c-mine SEED_HEX MAX_NONCES < template.block > mined.block\n", stderr);
        return 2;
    }
    uint8_t *block = malloc(XSL_MAX_BLOCK_BYTES + 1);
    if (!block) return 1;
    size_t len = fread(block, 1, XSL_MAX_BLOCK_BYTES + 1, stdin);
    if (ferror(stdin)) {
        fputs("cannot read block template\n", stderr);
        free(block);
        return 1;
    }
    XslProof *proof = xsl_proof_create();
    XslMineStatus status = xsl_mine_block(proof, seed, block, len, attempts, id);
    xsl_proof_destroy(proof);
    int code = 0;
    switch (status) {
    case XSL_MINE_EXHAUSTED: fputs("nonce budget exhausted\n", stderr); code = 3; break;
    case XSL_MINE_BAD_TEMPLATE: fputs("invalid block template\n", stderr); code = 2; break;
    case XSL_MINE_CANCELLED: fputs("mining cancelled\n", stderr); code = 1; break;
    case XSL_MINE_RESOURCE: fputs("RandomX resource unavailable\n", stderr); code = 1; break;
    case XSL_MINE_FOUND:
        if (fwrite(block, 1, len, stdout) != len || fflush(stdout) == EOF) {
            fputs("cannot write mined block\n", stderr);
            code = 1;
        } else {
            fputs("block ", stderr);
            for (size_t i = 0; i < sizeof id; ++i) fprintf(stderr, "%02x", (unsigned)id[i]);
            fputc('\n', stderr);
        }
        break;
    }
    free(block);
    return code;
}
