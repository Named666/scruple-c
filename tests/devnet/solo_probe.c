#include "mining.h"

#include <assert.h>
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

static int cancel_after(void *context)
{
    unsigned *remaining = context;
    if (!*remaining) return 1;
    --*remaining;
    return 0;
}

static int cancellation_fixture(void)
{
    ActiveHeaders active = {0};
    const uint64_t timestamp = UINT64_C(1796256300);
    assert(xsl_genesis_entry(XSL_TESTNET, &active.headers[active.len++]));
    uint8_t raw[XSL_COINBASE_TEMPLATE_MAX], work[XSL_COINBASE_TEMPLATE_MAX];
    XslHeaderContext ready;
    XslHash payout, id, empty = {0};
    memset(payout, 0x42, sizeof payout);
    size_t len = xsl_prepare_coinbase_template(XSL_TESTNET, &active.headers[0], lookup,
                                               &active, timestamp, 1, payout, raw, &ready);
    assert(len > 0);
    XslProof *proof = xsl_proof_create();
    assert(proof);
    ready.entry.header.nonce = 3046;
    xsl_header_encode(&ready.entry.header, raw);

    memcpy(work, raw, len);
    memcpy(id, empty, sizeof id);
    unsigned remaining = 0;
    assert(xsl_mine_block_cancellable(NULL, ready.seed, work, len, 8, id, cancel_after,
                                      &remaining) == XSL_MINE_CANCELLED);
    assert(!memcmp(raw, work, len) && !memcmp(id, empty, sizeof id));

    assert(xsl_mine_block(proof, ready.seed, work, len, 8, id) == XSL_MINE_FOUND);
    XslHeader solved;
    assert(xsl_header_decode(work, XSL_HEADER_SIZE, &solved) == XSL_WIRE_OK);
    assert(solved.nonce > 0);
    for (unsigned i = 0; i < 2; ++i) {
        /* First cancel between unsuccessful attempts, then cancel at the
         * winning nonce before it becomes visible to the caller. */
        XslHeader start = solved;
        start.nonce -= 1 - i;
        xsl_header_encode(&start, raw);
        memcpy(work, raw, len);
        memcpy(id, empty, sizeof id);
        if (i == 0)
            assert(xsl_mine_block(proof, ready.seed, work, len, 1, id) == XSL_MINE_EXHAUSTED);
        remaining = 1;
        assert(xsl_mine_block_cancellable(proof, ready.seed, work, len, 2, id, cancel_after,
                                          &remaining) == XSL_MINE_CANCELLED);
        assert(!memcmp(raw, work, len) && !memcmp(id, empty, sizeof id));
    }
    /* Return exact block bytes for comparison with the Rust node's active block. */
    remaining = 2;
    assert(xsl_mine_block_cancellable(proof, ready.seed, work, len, 1, id, cancel_after,
                                      &remaining) == XSL_MINE_FOUND);
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)work[i]);
    putchar('\n');
    xsl_proof_destroy(proof);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "cancel-fixture")) return cancellation_fixture();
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
