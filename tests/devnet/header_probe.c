#include "proof.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    XslIndexedHeader entries[128];
    size_t len;
} Replay;

static int lookup(void *opaque, const XslHash hash, XslIndexedHeader *out)
{
    const Replay *r = opaque;
    for (size_t i = r->len; i--;) {
        if (memcmp(r->entries[i].id, hash, XSL_HASH_SIZE) == 0) {
            *out = r->entries[i];
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || !*argv[1] || strspn(argv[1], "0123456789") != strlen(argv[1])) return 2;
    errno = 0;
    uintmax_t now = strtoumax(argv[1], NULL, 10);
    if (errno || now > UINT64_MAX) return 2;
    Replay r = {0};
    if (!xsl_genesis_entry(XSL_DEVNET, &r.entries[r.len++])) return 1;
    XslProof *proof = xsl_proof_create();
    if (!proof) return 1;
    int code = 0;
    for (;;) {
        uint8_t bytes[XSL_HEADER_SIZE];
        size_t n = fread(bytes, 1, sizeof bytes, stdin);
        if (!n && feof(stdin) && !ferror(stdin)) break;
        XslHeader h;
        if (ferror(stdin) || n != XSL_HEADER_SIZE || r.len >= sizeof r.entries / sizeof *r.entries ||
            xsl_header_decode(bytes, n, &h) != XSL_WIRE_OK) {
            code = 2;
            break;
        }
        XslIndexedHeader next;
        XslHeaderStatus status = xsl_verify_header(proof, XSL_DEVNET, &h, (uint64_t)now,
                                                  lookup, &r, &next);
        if (status != XSL_HEADER_OK) {
            fprintf(stderr, "header %zu rejected: %d\n", r.len, (int)status);
            code = 1;
            break;
        }
        if (next.height != r.len || memcmp(h.prev_hash, r.entries[r.len - 1].id, XSL_HASH_SIZE)) {
            fputs("expected an ordered devnet chain\n", stderr);
            code = 2;
            break;
        }
        r.entries[r.len++] = next;
        printf("%" PRIu64 " ", next.height);
        for (size_t i = 0; i < XSL_HASH_SIZE; ++i) printf("%02x", (unsigned)next.id[i]);
        putchar('\n');
    }
    xsl_proof_destroy(proof);
    return code;
}
