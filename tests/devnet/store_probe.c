#include "mining.h"
#include "sqi_verify_ref.h"
#include "store.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Trusted-index unit fixture. These candidate headers stay inside this test
 * and exercise storage dependency handling, not the network/PoW boundary. */
static size_t fixture(XslStore *s, const XslIndexedHeader *parent, int full,
                      uint8_t *wire, XslIndexedHeader *out)
{
    XslHeader h = {0};
    h.version = 1;
    h.timestamp = parent->header.timestamp + 300;
    h.target_bits = parent->header.target_bits;
    memcpy(h.prev_hash, parent->id, 32);
    xsl_header_encode(&h, wire);
    size_t n = XSL_HEADER_SIZE;
    wire[n++] = (uint8_t)full;
    if (full) {
        wire[n++] = 1;
        n += xsl_varint_encode(parent->height + 1, wire + n);
        wire[n++] = 1;
        wire[n++] = 1;
        memset(wire + n, 0x42, 32);
        n += 32;
        n += xsl_varint_encode(XSL_BLOCK_SUBSIDY, wire + n);
    }
    assert(xsl_block_root(wire, n, h.merkle_root) == XSL_WIRE_OK);
    xsl_header_encode(&h, wire);
    XslHeaderContext ctx;
    assert(xsl_check_header_context(XSL_DEVNET, &h, h.timestamp, xsl_store_header, s, &ctx)
           == XSL_HEADER_OK);
    *out = ctx.entry;
    return n;
}

static int eligibility(const char *path)
{
    XslStore *s = NULL;
    XslIndexedHeader genesis, bad, descendant, good, best;
    uint8_t bad_wire[180], other[180], good_wire[180];
    assert(xsl_store_open(path, XSL_DEVNET, &s) == XSL_STORE_OK);
    assert(xsl_store_tip(s, &genesis) && genesis.height == 0);
    size_t bad_len = fixture(s, &genesis, 0, bad_wire, &bad);
    size_t good_len = fixture(s, &genesis, 1, good_wire, &good);
    assert(xsl_store_add_header(s, &bad, NULL) == XSL_STORE_OK);
    fixture(s, &bad, 0, other, &descendant);
    assert(xsl_store_add_header(s, &descendant, NULL) == XSL_STORE_OK);
    assert(xsl_store_add_header(s, &good, NULL) == XSL_STORE_OK);
    assert(xsl_store_best_header(s, &best, NULL) && !memcmp(descendant.id, best.id, 32));
    /* The active parent is still genesis. A second writer advanced only the
     * verified best-header chain, so locally solved work must not commit. */
    {
        XslStore *miner = NULL;
        assert(xsl_store_open(path, XSL_DEVNET, &miner) == XSL_STORE_OK);
        assert(xsl_store_connect_mined(miner, &good, good_wire, good_len, NULL, NULL, NULL)
               == XSL_STORE_STALE);
        assert(xsl_store_tip(miner, &best) && !memcmp(best.id, genesis.id, XSL_HASH_SIZE));
        assert(xsl_store_has_block(miner, good.id) == 0);
        xsl_store_close(miner);
    }
    XslBlockStatus why;
    memcpy(other, bad_wire, bad_len);
    other[bad_len] = 0;
    assert(xsl_store_submit(s, &bad, other, bad_len + 1, NULL, NULL, &why, NULL) == XSL_STORE_BODY);
    assert(why == XSL_BLOCK_WIRE && xsl_store_invalid_header(s, bad.id) == 0);
    assert(xsl_store_best_header(s, &best, NULL) && !memcmp(descendant.id, best.id, 32));

    assert(xsl_store_submit(s, &bad, bad_wire, bad_len, NULL, NULL, &why, NULL) == XSL_STORE_BODY);
    assert(why == XSL_BLOCK_COINBASE);
    assert(xsl_store_invalid_header(s, bad.id) == 1 && xsl_store_invalid_header(s, descendant.id) == 1);
    assert(xsl_store_invalid_header(s, good.id) == 0);
    assert(xsl_store_best_header(s, &best, NULL) && !memcmp(good.id, best.id, 32));
    assert(xsl_store_best_hash_at(s, 2, best.id) == 0);
    assert(xsl_store_tip(s, &best) && !memcmp(genesis.id, best.id, 32));
    xsl_store_close(s);

    assert(xsl_store_open(path, XSL_DEVNET, &s) == XSL_STORE_OK);
    assert(xsl_store_invalid_header(s, bad.id) == 1 && xsl_store_invalid_header(s, descendant.id) == 1);
    assert(xsl_store_add_header(s, &descendant, NULL) == XSL_STORE_INVALID_HEADER);
    assert(!xsl_store_header(s, descendant.id, &best));
    assert(xsl_store_submit(s, &good, good_wire, good_len, NULL, NULL, NULL, NULL) == XSL_STORE_OK);
    assert(xsl_store_tip(s, &best) && !memcmp(good.id, best.id, 32));
    assert(xsl_store_best_header(s, &best, NULL) && !memcmp(good.id, best.id, 32));
    xsl_store_close(s);
    puts("Header eligibility persisted; healthy branch became best.");
    return 0;
}

/* Test-only binary input: LE u64 timestamp followed by LE u32 length
 * and raw transaction bytes, repeating until EOF. Output is the template. */
static int template_fixture(XslStore *store, const char *advance)
{
    XslIndexedHeader tip;
    uint8_t stamp[8], size[4];
    if (fread(stamp, 1, sizeof stamp, stdin) != sizeof stamp || !xsl_store_read_begin(store))
        return 1;
    int snapshot = 1;
    uint64_t now = 0;
    for (size_t i = 0; i < sizeof stamp; ++i) now |= (uint64_t)stamp[i] << (i * 8);
    XslMempool *pool = xsl_mempool_new(XSL_DEVNET, XSL_DEFAULT_MEMPOOL_BYTES,
                                      XSL_DEFAULT_MEMPOOL_TTL_SECONDS);
    uint8_t *bytes = malloc(XSL_MAX_BLOCK_BYTES);
    int result = 1;
    if (!pool || !bytes || !xsl_store_tip(store, &tip) || tip.height == UINT64_MAX) goto done;
    size_t step;
    while ((step = fread(size, 1, sizeof size, stdin)) != 0) {
        if (step != sizeof size) goto done;
        uint32_t len = (uint32_t)size[0] | ((uint32_t)size[1] << 8) |
                       ((uint32_t)size[2] << 16) | ((uint32_t)size[3] << 24);
        if (!len || len > XSL_MAX_TRANSACTION_BYTES || fread(bytes, 1, len, stdin) != len)
            goto done;
        XslHash txid;
        uint64_t fee;
        if (xsl_mempool_add(pool, bytes, len, tip.height + 1, 0, xsl_store_utxo, store,
                            xsl_verify_signature_reference, NULL, NULL, txid, &fee) != XSL_MEMPOOL_ACCEPTED)
            goto done;
    }
    if (ferror(stdin)) goto done;
    if (advance) {
        /* Move to a new committed tip after admission, leaving the old pool
         * intact. This models a template worker that still has old entries. */
        snapshot = 0;
        if (!xsl_store_read_end(store)) goto done;
        FILE *file = fopen(advance, "rb");
        if (!file) goto done;
        size_t n = fread(bytes, 1, XSL_MAX_BLOCK_BYTES, file);
        int io = fgetc(file) != EOF || ferror(file);
        fclose(file);
        XslHeader raw;
        if (io || n <= XSL_HEADER_SIZE ||
            xsl_header_decode(bytes, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK) goto done;
        XslIndexedHeader accepted;
        XslProof *proof = xsl_proof_create();
        if (!proof) goto done;
        XslHeaderStatus verified = xsl_verify_header(proof, XSL_DEVNET, &raw, now,
                                                       xsl_store_header, store, &accepted);
        xsl_proof_destroy(proof);
        if (verified != XSL_HEADER_OK ||
            xsl_store_connect_mined(store, &accepted, bytes, n, xsl_verify_signature_reference,
                                     NULL, NULL) != XSL_STORE_OK ||
            !xsl_store_read_begin(store)) goto done;
        snapshot = 1;
        if (!xsl_store_tip(store, &tip)) goto done;
    }
    XslHeaderContext context;
    XslHash payout;
    memset(payout, 0x42, sizeof payout);
    size_t len = xsl_prepare_mempool_template(XSL_DEVNET, &tip, xsl_store_header, xsl_store_utxo,
                                              store, now, 1, payout, pool, bytes, &context, NULL);
    if (len && fwrite(bytes, 1, len, stdout) == len && fflush(stdout) == 0) result = 0;
done:
    xsl_mempool_free(pool);
    free(bytes);
    if (snapshot && !xsl_store_read_end(store)) result = 1;
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 4 || argc > 5) return 2;
    XslNetwork net;
    if (!strcmp(argv[2], "devnet")) net = XSL_DEVNET;
    else if (!strcmp(argv[2], "testnet")) net = XSL_TESTNET;
    else return 2;
    if (argc == 4 && net == XSL_DEVNET && !strcmp(argv[3], "eligibility"))
        return eligibility(argv[1]);
    XslStore *s = NULL;
    XslStoreStatus status = xsl_store_open(argv[1], net, &s);
    if (status != XSL_STORE_OK) { fprintf(stderr, "open %d\n", (int)status); return 1; }
    if (net == XSL_DEVNET && !strcmp(argv[3], "template")) {
        int result = template_fixture(s, argc == 5 ? argv[4] : NULL);
        xsl_store_close(s);
        return result;
    }
    XslIndexedHeader tip;
    int error = 1;
    if (argc == 4 && !strcmp(argv[3], "missing")) {
        XslHash ids[64];
        size_t n = 0;
        if (!xsl_store_missing_bodies(s, ids, 64, &n)) goto done;
        for (size_t i = 0; i < n; ++i) {
            if (i) putchar(',');
            for (size_t j = 0; j < sizeof ids[i]; ++j) printf("%02x", (unsigned)ids[i][j]);
        }
        putchar('\n');
        error = 0;
        goto done;
    }
    if (!xsl_store_tip(s, &tip)) goto done;
    int submit = !strcmp(argv[3], "submit");
    int header_only = !strcmp(argv[3], "header");
    int backend = !strcmp(argv[3], "backend");
    if ((submit || backend || header_only || !strcmp(argv[3], "connect")) && argc == 5) {
        static uint8_t data[XSL_MAX_BLOCK_BYTES + 1];
        FILE *f = fopen(argv[4], "rb");
        if (!f) goto done;
        size_t len = fread(data, 1, sizeof data, f);
        int io = ferror(f);
        fclose(f);
        XslHeader raw;
        if (io || len < XSL_HEADER_SIZE || len > XSL_MAX_BLOCK_BYTES ||
            xsl_header_decode(data, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK) goto done;
        XslProof *proof = xsl_proof_create();
        if (!proof) goto done;
        XslIndexedHeader accepted;
        time_t now = time(NULL);
        XslHeaderStatus h = xsl_verify_header(proof, net, &raw, (uint64_t)now,
                                              xsl_store_header, s, &accepted);
        xsl_proof_destroy(proof);
        if (h != XSL_HEADER_OK) { fprintf(stderr, "header %d\n", (int)h); goto done; }
        XslBlockStatus body = XSL_BLOCK_OK;
        status = header_only ? xsl_store_add_header(s, &accepted, NULL)
               : (submit || backend) ? xsl_store_submit(s, &accepted, data, len,
                     backend ? NULL : xsl_verify_signature_reference, NULL, &body, NULL)
                        : xsl_store_connect(s, &accepted, data, len,
                                            xsl_verify_signature_reference, NULL, &body);
        if (status != XSL_STORE_OK) {
            fprintf(stderr, "connect %d body %d\n", (int)status, (int)body);
            goto done;
        }
    } else if (!strcmp(argv[3], "disconnect") && argc == 4) {
        status = xsl_store_disconnect(s, tip.id);
        if (status != XSL_STORE_OK) { fprintf(stderr, "disconnect %d\n", (int)status); goto done; }
    } else if (!strcmp(argv[3], "best-at") && argc == 5) {
        if (sscanf(argv[4], "%" SCNu64, &tip.height) != 1 ||
            xsl_store_best_hash_at(s, tip.height, tip.id) != 1) goto done;
    } else if ((strcmp(argv[3], "tip") && strcmp(argv[3], "best")) || argc != 4) goto done;

    if (!strcmp(argv[3], "best") || header_only) {
        if (!xsl_store_best_header(s, &tip, NULL)) goto done;
    } else if (strcmp(argv[3], "best-at") && !xsl_store_tip(s, &tip)) goto done;
    printf("%" PRIu64 " ", tip.height);
    for (size_t i = 0; i < sizeof tip.id; ++i) printf("%02x", (unsigned)tip.id[i]);
    putchar('\n');
    error = 0;
done:
    xsl_store_close(s);
    return error;
}
