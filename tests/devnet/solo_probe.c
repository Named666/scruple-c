#include "mining.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    XslIndexedHeader headers[129];
    size_t len;
} ActiveHeaders;

static int lookup(void *ctx, const XslHash id, XslIndexedHeader *out)
{
    const ActiveHeaders *view = ctx;
    for (size_t i = view->len; i--;) {
        if (memcmp(view->headers[i].id, id, XSL_HASH_SIZE) == 0) {
            *out = view->headers[i];
            return 1;
        }
    }
    return 0;
}

static int parse(const char *s, uintmax_t *number)
{
    if (!*s || strspn(s, "0123456789") != strlen(s)) return 0;
    errno = 0;
    *number = strtoumax(s, NULL, 10);
    return !errno;
}

static int mine(XslProof *proof, ActiveHeaders *active, XslNetwork network, uint64_t now, const XslHash payout)
{
    const XslIndexedHeader *parent = &active->headers[active->len - 1];
    XslHeader header = {0}, recent[61];
    size_t count = active->len < 61 ? active->len : 61;
    for (size_t i = 0; i < count; ++i)
        recent[i] = active->headers[active->len - count + i].header;
    header.version = 1;
    memcpy(header.prev_hash, parent->id, XSL_HASH_SIZE);
    if (parent->header.timestamp == UINT64_MAX) return 0;
    header.timestamp = parent->header.timestamp + 1;
    if (now > header.timestamp) header.timestamp = now;
    header.target_bits = xsl_next_target(network, recent, count);

    uint8_t bytes[XSL_COINBASE_TEMPLATE_MAX];
    size_t len = xsl_build_coinbase_template(&header, parent->height + 1, 1, payout, bytes);
    if (!len || xsl_header_decode(bytes, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK)
        return 0;
    XslHeaderContext context;
    if (xsl_check_header_context(network, &header, now, lookup, active, &context) != XSL_HEADER_OK)
        return 0;
    XslHash id;
    if (xsl_mine_block(proof, context.seed, bytes, len, network == XSL_TESTNET ? 65536 : 8192, id) != XSL_MINE_FOUND ||
        xsl_header_decode(bytes, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK)
        return 0;

    XslIndexedHeader solved;
    if (xsl_verify_header(proof, network, &header, now, lookup, active, &solved) != XSL_HEADER_OK)
        return 0;
    XslBlockDelta *delta;
    if (xsl_validate_block_body(network, bytes, len, solved.id, solved.height,
                               NULL, NULL, NULL, NULL, &delta) != XSL_BLOCK_OK)
        return 0;
    xsl_block_delta_free(delta);
    active->headers[active->len++] = solved;
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)bytes[i]);
    putchar('\n');
    return fflush(stdout) != EOF;
}

int main(int argc, char **argv)
{
    uintmax_t now, n;
    XslNetwork network = XSL_DEVNET;
    if (argc == 4 && !strcmp(argv[3], "testnet")) network = XSL_TESTNET;
    else if (argc != 3) return 2;
    if (!parse(argv[1], &now) || now > UINT64_MAX ||
        !parse(argv[2], &n) || !n || n > 128 || (network == XSL_TESTNET && n != 1)) return 2;
    ActiveHeaders active = {0};
    if (!xsl_genesis_entry(network, &active.headers[active.len++])) return 1;
    XslHash payout;
    memset(payout, 0x42, sizeof payout); /* Disposable isolated-network test address. */
    XslProof *proof = xsl_proof_create();
    if (!proof) return 1;
    int status = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!mine(proof, &active, network, (uint64_t)now, payout)) {
            fprintf(stderr, "native template failed at block %zu\n", i + 1);
            status = 1;
            break;
        }
    }
    xsl_proof_destroy(proof);
    return status;
}
