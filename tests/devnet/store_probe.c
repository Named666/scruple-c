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

static int cancel_after_first_check(void *ctx)
{
    unsigned *checks = ctx;
    return ++*checks > 1;
}

static int eligibility(const char *path)
{
    XslStore *s = NULL;
    XslIndexedHeader genesis, bad, descendant, good, best;
    uint8_t bad_wire[180], other[180], good_wire[180];
    assert(xsl_store_open(path, XSL_DEVNET, &s) == XSL_STORE_OK);
    assert(xsl_store_tip(s, &genesis) && genesis.height == 0);
    XslStoreUtxoAnalytics stats, after;
    assert(xsl_store_utxo_analytics(s, &stats) && stats.height == 0 && !memcmp(stats.tip, genesis.id, 32));
    size_t bad_len = fixture(s, &genesis, 0, bad_wire, &bad);
    size_t good_len = fixture(s, &genesis, 1, good_wire, &good);
    assert(xsl_store_add_header(s, &bad, NULL) == XSL_STORE_OK);
    fixture(s, &bad, 0, other, &descendant);
    assert(xsl_store_add_header(s, &descendant, NULL) == XSL_STORE_OK);
    assert(xsl_store_add_header(s, &good, NULL) == XSL_STORE_OK);
    assert(xsl_store_best_header(s, &best, NULL) && !memcmp(descendant.id, best.id, 32));
    after.height = UINT64_MAX;
    assert(!xsl_store_utxo_analytics_bounded(s, genesis.id, NULL, NULL, &after));
    assert(after.height == UINT64_MAX); /* Header-only sync doesn't produce a chart. */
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
    XslStore *reader = NULL;
    assert(xsl_store_open_readonly(path, XSL_TESTNET, &reader) == XSL_STORE_NETWORK && !reader);
    assert(xsl_store_open_readonly(path, XSL_DEVNET, &reader) == XSL_STORE_OK);
    assert(!xsl_store_utxo_analytics_bounded(reader, genesis.id, NULL, NULL, &after));
    assert(after.height == UINT64_MAX);
    unsigned checks = 0;
    assert(!xsl_store_utxo_analytics_bounded(reader, good.id, cancel_after_first_check, &checks, &after));
    assert(checks == 2 && after.height == UINT64_MAX);
    assert(xsl_store_utxo_analytics_bounded(reader, good.id, NULL, NULL, &after));
    assert(after.height == 1 && !memcmp(after.tip, good.id, 32));
    assert(!xsl_store_txindex_enable(reader, 1));
    assert(!xsl_store_has_txindex(s));
    xsl_store_close(reader);
    assert(after.summary.total_supply_grains == stats.summary.total_supply_grains + XSL_BLOCK_SUBSIDY);
    assert(after.summary.rich_count && after.summary.rich[0].grains >= XSL_BLOCK_SUBSIDY);
    for (size_t i = 0; i < sizeof after.summary.rich[0].hash; ++i)
        assert(after.summary.rich[0].hash[i] == 0x42);
    xsl_store_close(s);
    puts("Header eligibility and active-tip UTXO analytics checked.");
    return 0;
}

static int retention(const char *path, int keep_tip)
{
    XslStore *store, *other;
    assert(xsl_store_open(path, XSL_DEVNET, &store) == XSL_STORE_OK);
    assert(xsl_store_open(path, XSL_DEVNET, &other) == XSL_STORE_OK);
    assert(xsl_store_txindex_enable(store, 1));
    assert(xsl_store_prune_configure(other, 2) == XSL_STORE_PRUNED);
    assert(xsl_store_txindex_enable(store, 0));
    assert(xsl_store_prune_configure(store, 2) == XSL_STORE_OK);
    assert(!xsl_store_txindex_enable(other, 1));
    XslIndexedHeader blocks[5], parent;
    uint8_t wire[180], data[180];
    uint64_t below = 0, coins = 0;
    assert(xsl_store_tip(store, &blocks[0]) && blocks[0].height == 0);
    for (size_t i = 1; i < 5; ++i) {
        size_t len = fixture(other, &blocks[i - 1], 1, wire, &blocks[i]);
        assert(xsl_store_submit(other, &blocks[i], wire, len, NULL, NULL, NULL, NULL) == XSL_STORE_OK);
        assert(xsl_store_pruned_below(store, &below) && below == (i > 2 ? i - 1 : 0));
    }
    assert(xsl_store_utxo_count(store, &coins) && coins == 4);
    XslStoreMinerDominance dominance;
    assert(xsl_store_miner_dominance(store, &dominance) && dominance.height == 4 &&
           !memcmp(dominance.tip, blocks[4].id, XSL_HASH_SIZE));
    assert(dominance.summary.window == 2 && dominance.summary.unique_miners == 1 &&
           dominance.summary.top[0].version == 1 && dominance.summary.top[0].blocks_won == 2 &&
           dominance.summary.top[0].hash[0] == 0x42);
    XslHash owner;
    memset(owner, 0x42, sizeof owner);
    assert(xsl_store_seen_address(store, owner) == 1);
    XslOutPoint first = {1, 0, 0};
    XslUtxo output;
    assert(xsl_store_utxo(store, &first, &output) == 1);
    assert(xsl_store_header(store, blocks[1].id, &parent) && parent.height == 1);
    size_t copied;
    assert(xsl_store_block_validated(store, blocks[1].id) == 1);
    assert(xsl_store_has_block(store, blocks[1].id) == 0);
    assert(xsl_store_block(store, blocks[1].id, data, sizeof data, &copied) == 0);
    assert(xsl_store_block(store, blocks[0].id, data, sizeof data, &copied) == 1);
    assert(xsl_store_block(store, blocks[3].id, data, sizeof data, &copied) == 1);
    XslActiveHeader headers[5];
    assert(xsl_store_active_headers(store, 0, 5, headers, &copied) && copied == 5);
    assert(headers[0].block_bytes && !headers[1].block_bytes && !headers[2].have_tx_count &&
           headers[3].have_tx_count && headers[4].block_bytes);

    /* Fork at height 1 requires rewinding the pruned height-2 block. */
    XslIndexedHeader divergent;
    size_t length = fixture(store, &blocks[1], 1, wire, &divergent);
    divergent.header.nonce++;
    xsl_header_encode(&divergent.header, wire);
    xsl_header_id(&divergent.header, divergent.id);
    XslPrunedReorg pruned = {0};
    assert(xsl_store_submit_tracked(store, &divergent, wire, length, NULL, NULL, NULL,
                                    NULL, NULL, &pruned) == XSL_STORE_PRUNED);
    assert(pruned.fork_height == 1 && pruned.pruned_below == 3);
    assert(xsl_store_tip(store, &parent) && !memcmp(parent.id, blocks[4].id, 32));
    length = fixture(store, &blocks[2], 1, wire, &divergent);
    divergent.header.nonce++;
    xsl_header_encode(&divergent.header, wire);
    xsl_header_id(&divergent.header, divergent.id);
    int won = -1;
    assert(xsl_store_submit(store, &divergent, wire, length, NULL, NULL, NULL, &won) == XSL_STORE_OK);
    assert(!won && xsl_store_has_block(store, divergent.id) == 1);
    assert(xsl_store_tip(store, &parent) && !memcmp(parent.id, blocks[4].id, 32));
    xsl_store_close(other);
    xsl_store_close(store);

    if (keep_tip) return 0;

    assert(xsl_store_open(path, XSL_DEVNET, &store) == XSL_STORE_OK);
    assert(xsl_store_prune_configure(store, 0) == XSL_STORE_OK);
    assert(xsl_store_pruned_below(store, &below) && below == 3);
    assert(!xsl_store_txindex_enable(store, 1));
    assert(xsl_store_disconnect(store, blocks[4].id) == XSL_STORE_OK);
    assert(xsl_store_disconnect(store, blocks[3].id) == XSL_STORE_OK);
    assert(xsl_store_disconnect(store, blocks[2].id) == XSL_STORE_PRUNED);
    assert(xsl_store_tip(store, &parent) && !memcmp(parent.id, blocks[2].id, 32));
    assert(xsl_store_miner_dominance(store, &dominance) && dominance.height == 2 &&
           !memcmp(dominance.tip, blocks[2].id, XSL_HASH_SIZE) && !dominance.summary.window);
    xsl_store_close(store);
    puts("Pruning keeps headers and UTXOs, persists across handles, and rejects deep reorgs.");
    return 0;
}

static int side_retention(const char *path, int startup, int protect_best)
{
    XslStore *store;
    assert(xsl_store_open(path, XSL_DEVNET, &store) == XSL_STORE_OK);
    if (!startup) assert(xsl_store_prune_configure(store, 2) == XSL_STORE_OK);

    XslIndexedHeader tip, active, side, recent;
    uint8_t wire[180];
    assert(xsl_store_tip(store, &tip) && tip.height == 0);
    for (uint64_t height = 1; height <= 5; ++height) {
        size_t len = fixture(store, &tip, 1, wire, &active);
        assert(xsl_store_submit(store, &active, wire, len, NULL, NULL, NULL, NULL) == XSL_STORE_OK);
        if (height == 3 || height == 4) {
            XslIndexedHeader *alternate = height == 3 ? &side : &recent;
            *alternate = active;
            alternate->header.nonce++;
            xsl_header_encode(&alternate->header, wire);
            xsl_header_id(&alternate->header, alternate->id);
            int won = -1;
            assert(xsl_store_submit(store, alternate, wire, len, NULL, NULL, NULL, &won) == XSL_STORE_OK);
            assert(!won && xsl_store_has_block(store, alternate->id) == 1);
            if (height == 3 && protect_best) {
                XslIndexedHeader parent = side, next;
                for (int j = 0; j < 3; ++j) {
                    (void)fixture(store, &parent, 1, wire, &next);
                    assert(xsl_store_add_header(store, &next, NULL) == XSL_STORE_OK);
                    parent = next;
                }
            }
        }
        if (height == 4) assert(xsl_store_has_block(store, side.id) == 1); /* At floor: keep. */
        tip = active;
    }
    assert(xsl_store_has_block(store, side.id) == (startup || protect_best));
    if (protect_best) {
        assert(xsl_store_best_header(store, &active, NULL) && active.height == 6);
        /* The active branch overtakes the proposed branch; then its old side body
         * is no longer protected. */
        for (int j = 0; j < 2; ++j) {
            size_t len = fixture(store, &tip, 1, wire, &active);
            assert(xsl_store_submit(store, &active, wire, len, NULL, NULL, NULL, NULL) == XSL_STORE_OK);
            tip = active;
        }
        assert(xsl_store_has_block(store, side.id) == 0);
    }
    xsl_store_close(store);

    assert(xsl_store_open(path, XSL_DEVNET, &store) == XSL_STORE_OK);
    assert(xsl_store_prune_configure(store, 2) == XSL_STORE_OK);
    uint64_t below;
    size_t size;
    assert(xsl_store_pruned_below(store, &below) && below == tip.height - 1);
    assert(xsl_store_has_block(store, side.id) == 0);
    assert(xsl_store_block(store, side.id, wire, sizeof wire, &size) == 0 && size == 0);
    assert(xsl_store_header(store, side.id, &active) && active.height == 3);
    assert(xsl_store_has_block(store, recent.id) == !protect_best);
    assert(xsl_store_tip(store, &active) && !memcmp(active.id, tip.id, 32));
    assert(xsl_store_best_header(store, &active, NULL) && !memcmp(active.id, tip.id, 32));
    assert(xsl_store_utxo_count(store, &below) && below == tip.height);
    xsl_store_close(store);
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
    if (argc == 4 && net == XSL_DEVNET && !strcmp(argv[3], "retention"))
        return retention(argv[1], 0);
    if (argc == 4 && net == XSL_DEVNET && !strcmp(argv[3], "retained-chain"))
        return retention(argv[1], 1);
    if (argc == 4 && net == XSL_DEVNET && !strcmp(argv[3], "side-retention-live"))
        return side_retention(argv[1], 0, 0);
    if (argc == 4 && net == XSL_DEVNET && !strcmp(argv[3], "side-retention-startup"))
        return side_retention(argv[1], 1, 0);
    if (argc == 4 && net == XSL_DEVNET && !strcmp(argv[3], "side-retention-best"))
        return side_retention(argv[1], 0, 1);
    XslStore *s = NULL;
    XslStoreStatus status = xsl_store_open(argv[1], net, &s);
    if (status != XSL_STORE_OK) { fprintf(stderr, "open %d\n", (int)status); return 1; }
    if (argc == 4 && !strcmp(argv[3], "check-retained")) {
        XslStoreStatus checked = xsl_store_check_retained_active(s);
        xsl_store_close(s);
        fprintf(stderr, "retained active %d\n", (int)checked);
        return checked == XSL_STORE_OK ? 0 : 1;
    }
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
