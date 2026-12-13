#include "header_index.h"
#include "block.h"
#include "sqisign.h"
#include "sqi_curve.h"
#include "sqi_pairing.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void varints(void)
{
    static const uint64_t boundaries[] = {
        0, 1, 127, 128, 129, 16383, 16384, (1u << 21) - 1, 1u << 21,
        UINT32_MAX, (uint64_t)UINT32_MAX + 1, UINT64_MAX >> 1,
        (UINT64_MAX >> 1) + 1, UINT64_MAX - 1, UINT64_MAX
    };
    uint8_t bytes[11];
    uint64_t value;
    for (size_t i = 0; i < sizeof boundaries / sizeof boundaries[0]; ++i) {
        size_t n = xsl_varint_encode(boundaries[i], bytes);
        assert(xsl_varint_decode(bytes, n, &value) == XSL_WIRE_OK);
        assert(value == boundaries[i]);
        bytes[n] = 0;
        assert(xsl_varint_decode(bytes, n + 1, &value) == XSL_WIRE_TRAILING);
        for (size_t j = 0; j < n; ++j)
            assert(xsl_varint_decode(bytes, j, &value) == XSL_WIRE_EOF);
    }
    assert(xsl_varint_encode(128, bytes) == 2);
    assert(bytes[0] == 0x80 && bytes[1] == 0x01);
    memset(bytes, 0x80, 10);
    bytes[9] = 2;
    assert(xsl_varint_decode(bytes, 10, &value) == XSL_WIRE_OVERFLOW);
    bytes[9] = 0x80;
    bytes[10] = 1;
    assert(xsl_varint_decode(bytes, 11, &value) == XSL_WIRE_OVERFLOW);
    bytes[9] = 0;
    value = 42;
    assert(xsl_varint_decode(bytes, 10, &value) == XSL_WIRE_NONCANONICAL);
    assert(value == 42);
}

static void headers(void)
{
    XslHeader h = {0}, result;
    uint8_t bytes[XSL_HEADER_SIZE + 1] = {0}, reencoded[XSL_HEADER_SIZE];
    h.version = 1;
    memset(h.prev_hash, 0xab, sizeof h.prev_hash);
    memset(h.merkle_root, 0xcd, sizeof h.merkle_root);
    h.timestamp = UINT64_C(0x1122334455667788);
    h.target_bits = UINT32_C(0x1e0fffff);
    h.nonce = UINT64_C(0x0102030405060708);
    xsl_header_encode(&h, bytes);
    assert(bytes[0] == 1 && bytes[1] == 0xab && bytes[32] == 0xab);
    assert(bytes[33] == 0xcd && bytes[64] == 0xcd);
    assert(memcmp(bytes + 65, "\x88\x77\x66\x55\x44\x33\x22\x11"
                             "\xff\xff\x0f\x1e"
                             "\x08\x07\x06\x05\x04\x03\x02\x01", 20) == 0);
    assert(xsl_header_decode(bytes, XSL_HEADER_SIZE, &result) == XSL_WIRE_OK);
    xsl_header_encode(&result, reencoded);
    assert(memcmp(bytes, reencoded, XSL_HEADER_SIZE) == 0);
    assert(xsl_header_decode(bytes, sizeof bytes, &result) == XSL_WIRE_TRAILING);
    for (size_t i = 0; i < XSL_HEADER_SIZE; ++i)
        assert(xsl_header_decode(bytes, i, &result) == XSL_WIRE_EOF);
}

static void transactions(void)
{
    uint8_t coinbase[37] = {1, 3, 1, 1};
    uint8_t single[264] = {0, 0, 0, 1, 1};
    uint8_t multi[4 + 607] = {0, 0, 0, 1, 2, 2, 3};
    XslTxWire tx;

    coinbase[36] = 1;
    assert(xsl_tx_inspect(coinbase, sizeof coinbase, &tx) == XSL_WIRE_OK);
    assert(tx.is_coinbase && tx.height == 3 && tx.output_count == 1);
    assert(tx.body_len == sizeof coinbase && tx.auth_count == 0);
    assert(xsl_tx_inspect(single, sizeof single, &tx) == XSL_WIRE_OK);
    assert(!tx.is_coinbase && tx.body_len == 3 && tx.auth_count == 1);
    multi[7 + 83] = 1;
    multi[7 + 2 * 83] = 2;
    multi[7 + 3 * 83] = 2;
    multi[8 + 3 * 83 + 177] = 2;
    assert(xsl_tx_inspect(multi, sizeof multi, &tx) == XSL_WIRE_OK);
    for (size_t i = 0; i < sizeof multi; ++i)
        assert(xsl_tx_inspect(multi, i, &tx) == XSL_WIRE_EOF);
    multi[8 + 3 * 83 + 177] = 0;
    assert(xsl_tx_inspect(multi, sizeof multi, &tx) == XSL_WIRE_BOUNDS);
    multi[8 + 3 * 83 + 177] = 2;
    multi[7 + 2 * 83] = 1;
    assert(xsl_tx_inspect(multi, sizeof multi, &tx) == XSL_WIRE_BOUNDS);
    assert(xsl_tx_inspect((const uint8_t[]){0, 0x81, 0x08}, 3, &tx) == XSL_WIRE_BOUNDS);
    assert(xsl_tx_inspect((const uint8_t[]){0, 0x80, 0}, 3, &tx) == XSL_WIRE_NONCANONICAL);
    assert(xsl_tx_inspect((const uint8_t[]){0, 0, 0, 1, 3}, 5, &tx) == XSL_WIRE_BOUNDS);
}

static void tx_bump(void)
{
    const uint8_t tx[264] = {0, 0, 0, 1, 1};
    const uint8_t auth[260] = {1, 0x31};
    const XslRbfShrinkProof proofs[] = {
        {.old_txid = {0x42}, .auth = auth, .auth_len = sizeof auth},
        {.old_txid = {0x43}, .auth = auth, .auth_len = sizeof auth},
    };
    uint8_t wire[sizeof tx + 1 + 2 * (32 + sizeof auth)];
    XslTxBumpWire parsed;
    size_t n = xsl_tx_bump_encode(tx, sizeof tx, NULL, 0, wire, sizeof wire);
    assert(n == sizeof tx + 1 && xsl_tx_bump_inspect(wire, n, &parsed) == XSL_WIRE_OK);
    assert(!parsed.proof_count && parsed.tx_len == sizeof tx && !memcmp(wire, tx, sizeof tx));
    n = xsl_tx_bump_encode(tx, sizeof tx, proofs, 2, wire, sizeof wire);
    assert(n == sizeof wire && xsl_tx_bump_inspect(wire, n, &parsed) == XSL_WIRE_OK);
    assert(parsed.proof_count == 2 && parsed.tx_len == sizeof tx && wire[sizeof tx] == 2);
    for (size_t i = 0; i < parsed.proof_count; ++i) {
        assert(parsed.proofs[i].auth_len == sizeof auth);
        assert(!memcmp(parsed.proofs[i].old_txid, proofs[i].old_txid, 32));
        assert(!memcmp(parsed.proofs[i].auth, auth, sizeof auth));
    }
    uint8_t expected[sizeof wire];
    memcpy(expected, wire, sizeof expected);
    assert(!xsl_tx_bump_encode(tx, sizeof tx, proofs, 2, wire, sizeof wire - 1));
    assert(!xsl_tx_bump_encode(tx, sizeof tx - 1, proofs, 2, wire, sizeof wire));
    const XslRbfShrinkProof truncated = {.auth = auth, .auth_len = sizeof auth - 1};
    assert(!xsl_tx_bump_encode(tx, sizeof tx, &truncated, 1, wire, sizeof wire));
    assert(!memcmp(expected, wire, sizeof expected));
}

static void blocks(void)
{
    uint8_t bytes[XSL_HEADER_SIZE + 1 + 3 + 4 + 1] = {0};
    XslBlockWire block;
    bytes[0] = 1;
    bytes[XSL_HEADER_SIZE] = 2;
    bytes[XSL_HEADER_SIZE + 1] = 1; /* Coinbase body followed by an empty spend. */
    assert(xsl_block_inspect(bytes, sizeof bytes - 1, &block) == XSL_WIRE_OK);
    assert(block.header.version == 1 && block.tx_count == 2);
    assert(xsl_block_inspect(bytes, sizeof bytes, &block) == XSL_WIRE_TRAILING);
    for (size_t i = 0; i < sizeof bytes - 1; ++i)
        assert(xsl_block_inspect(bytes, i, &block) == XSL_WIRE_EOF);
    bytes[XSL_HEADER_SIZE] = 0x91; /* 10001 */
    bytes[XSL_HEADER_SIZE + 1] = 0x4e;
    assert(xsl_block_inspect(bytes, sizeof bytes, &block) == XSL_WIRE_BOUNDS);
}

static void commitments(void)
{
    uint8_t bytes[XSL_GENESIS_SIZE];
    XslBlockWire block;
    XslHash seed, id, computed;
    for (int network = XSL_MAINNET; network <= XSL_DEVNET; ++network) {
        assert(xsl_genesis((XslNetwork)network, bytes, seed));
        assert(xsl_block_inspect(bytes, sizeof bytes, &block) == XSL_WIRE_OK);
        assert(block.tx_count == 1);
        assert(xsl_block_root(bytes, sizeof bytes, computed) == XSL_WIRE_OK);
        assert(memcmp(block.header.merkle_root, computed, sizeof computed) == 0);
        xsl_header_id(&block.header, id);
        assert(memcmp(id, seed, sizeof id) != 0);
    }
}

static void difficulty(void)
{
    XslHash bytes;
    XslHeader history[2] = {{0}};
    assert(xsl_target_from_bits(0x01010000, bytes));
    assert(bytes[31] == 1 && xsl_target_bits(bytes) == 0x01010000);
    assert(!xsl_target_from_bits(0x01000100, bytes));
    assert(bytes[31] == 1); /* Failed decode does not write output. */
    assert(xsl_work_from_bits(0x01010000, bytes));
    assert(bytes[0] == 0x80 && bytes[31] == 0);
    assert(xsl_next_target(XSL_MAINNET, NULL, 0) == 0x1e0fffff);
    history[0].timestamp = UINT64_MAX;
    history[1].timestamp = UINT64_MAX;
    history[1].target_bits = 0x1e0fffff;
    assert(xsl_next_target(XSL_MAINNET, history, 2) == 0x1e07ffff);
    assert(xsl_epoch_seed_height(2111) == 0);
    assert(xsl_epoch_seed_height(2112) == 2048);
}

typedef struct {
    XslIndexedHeader *records;
    size_t count;
} TestView;

static int find_header(void *opaque, const XslHash hash, XslIndexedHeader *out)
{
    TestView *view = opaque;
    for (size_t i = view->count; i--;) {
        if (memcmp(view->records[i].id, hash, XSL_HASH_SIZE) == 0) {
            *out = view->records[i];
            return 1;
        }
    }
    return 0;
}

static void header_context(void)
{
    XslIndexedHeader genesis;
    assert(xsl_genesis_entry(XSL_DEVNET, &genesis));
    TestView view = {&genesis, 1};
    XslHeader h = {0};
    XslHeaderContext result = {0};
    h.version = 1;
    h.timestamp = genesis.header.timestamp + 1;
    h.target_bits = genesis.header.target_bits;
    memcpy(h.prev_hash, genesis.id, sizeof h.prev_hash);
    assert(xsl_check_header_context(XSL_DEVNET, &h, h.timestamp, find_header, &view, &result)
           == XSL_HEADER_OK);
    assert(result.entry.height == 1 && genesis.chain_work[31] == 1);
    assert(result.entry.chain_work[31] == 17);
    h.timestamp = genesis.header.timestamp;
    assert(xsl_check_header_context(XSL_DEVNET, &h, h.timestamp, find_header, &view, &result)
           == XSL_HEADER_TIME);
    h.timestamp = genesis.header.timestamp + 1201;
    assert(xsl_check_header_context(XSL_DEVNET, &h, genesis.header.timestamp,
                                    find_header, &view, &result) == XSL_HEADER_TIME);
    h.timestamp--;
    assert(xsl_check_header_context(XSL_DEVNET, &h, genesis.header.timestamp,
                                    find_header, &view, &result) == XSL_HEADER_OK);
    h.target_bits = 0x207fffff;
    assert(xsl_check_header_context(XSL_DEVNET, &h, h.timestamp, find_header, &view, &result)
           == XSL_HEADER_BITS);
    view.count = 0;
    assert(xsl_check_header_context(XSL_DEVNET, &h, h.timestamp, find_header, &view, &result)
           == XSL_HEADER_PARENT);
}

static void epoch_context(void)
{
    /* Two forks have the same height and time schedule, but distinct seeds. */
    enum { FORK_START = 2047, TIP = 2111, N = TIP - FORK_START + 1 };
    XslIndexedHeader records[2 * N];
    memset(records, 0, sizeof records);
    TestView view = {records, 2 * N};
    XslHash seeds[2];
    for (size_t fork = 0; fork < 2; ++fork) {
        XslHeader recent[61];
        for (size_t i = 0; i < N; ++i) {
            XslIndexedHeader *e = &records[fork * N + i];
            e->height = FORK_START + i;
            e->header.timestamp = 2000000 + i * 300;
            e->header.version = 1;
            e->header.target_bits = 0x200fffff;
            e->header.nonce = fork;
            if (i) memcpy(e->header.prev_hash, records[fork * N + i - 1].id, XSL_HASH_SIZE);
            xsl_header_id(&e->header, e->id);
            if (i >= N - 61) recent[i - (N - 61)] = e->header;
        }
        XslIndexedHeader *tip = &records[fork * N + N - 1];
        XslHeader next = tip->header;
        memcpy(next.prev_hash, tip->id, sizeof next.prev_hash);
        next.timestamp += 300;
        next.target_bits = xsl_next_target(XSL_DEVNET, recent, 61);
        XslHeaderContext context;
        assert(xsl_check_header_context(XSL_DEVNET, &next, next.timestamp, find_header, &view,
                                        &context) == XSL_HEADER_OK);
        assert(context.entry.height == 2112);
        assert(memcmp(context.seed, records[fork * N + 1].id, XSL_HASH_SIZE) == 0);
        memcpy(seeds[fork], context.seed, sizeof context.seed);
        /* Losing the required epoch ancestor is an availability error, not
         * an instruction to verify using the wrong seed. */
        records[fork * N + 1].id[0] ^= 1;
        assert(xsl_check_header_context(XSL_DEVNET, &next, next.timestamp, find_header, &view,
                                        &context) == XSL_HEADER_HISTORY);
        records[fork * N + 1].id[0] ^= 1;
    }
    assert(memcmp(seeds[0], seeds[1], XSL_HASH_SIZE) != 0);
}

static void spend_commitment(void)
{
    const uint8_t spend[] = {0, 1, 1, 0, 0, 0, 0};
    const uint8_t coinbase[] = {1, 1, 0};
    XslSpentOutput previous = {0};
    XslHash before, after;
    previous.amount = 100000000;
    previous.address_version = 1;
    assert(xsl_spend_sighash(spend, sizeof spend, &previous, 1, before) == XSL_WIRE_OK);
    previous.creating_txid[0] = 1;
    assert(xsl_spend_sighash(spend, sizeof spend, &previous, 1, after) == XSL_WIRE_OK);
    assert(memcmp(before, after, sizeof before) != 0);
    assert(xsl_spend_sighash(spend, sizeof spend, NULL, 0, before) == XSL_WIRE_BOUNDS);
    assert(xsl_spend_sighash(coinbase, sizeof coinbase, NULL, 0, before) == XSL_WIRE_BOUNDS);
}

static void coinbase_delta(void)
{
    uint8_t bytes[XSL_GENESIS_SIZE];
    XslHash seed, id;
    XslHeader header;
    XslBlockDelta *out = NULL;
    size_t count;
    assert(xsl_genesis(XSL_DEVNET, bytes, seed));
    assert(xsl_header_decode(bytes, XSL_HEADER_SIZE, &header) == XSL_WIRE_OK);
    xsl_header_id(&header, id);
    assert(xsl_validate_block_body(XSL_DEVNET, bytes, sizeof bytes, id, 0,
                                  NULL, NULL, NULL, NULL, &out) == XSL_BLOCK_COINBASE);
    assert(!out);

    /* Reuse only the wire shape for a valid height-one coinbase fixture. */
    bytes[XSL_HEADER_SIZE + 2] = 1;
    assert(xsl_block_root(bytes, sizeof bytes, header.merkle_root) == XSL_WIRE_OK);
    xsl_header_encode(&header, bytes);
    assert(xsl_validate_block_body(XSL_DEVNET, bytes, sizeof bytes, id, 1,
                                  NULL, NULL, NULL, NULL, &out) == XSL_BLOCK_HEADER);
    xsl_header_id(&header, id);
    assert(xsl_validate_block_body(XSL_DEVNET, bytes, sizeof bytes, id, 1,
                                  NULL, NULL, NULL, NULL, &out) == XSL_BLOCK_OK);
    const XslUtxo *created = xsl_block_created(out, &count);
    assert(count == 1 && created[0].coinbase && created[0].point.height == 1);
    assert(created[0].output.amount == 100000000 && xsl_block_fees(out) == 0);
    (void)xsl_block_spent(out, &count);
    assert(count == 0);
    xsl_block_delta_free(out);
}

static void sqisign_encoding(void)
{
    uint8_t key_bytes[XSL_SQISIGN_KEY_BYTES] = {0};
    uint8_t compressed[XSL_SQISIGN_SIG_BYTES] = {0};
    XslSqiPublicKey key;
    XslSqiCompressed sig;
    uint8_t determinant[XSL_SQI_RESPONSE_BYTES] = {3};
    uint8_t matrix[4][XSL_SQI_RESPONSE_BYTES];
    assert(xsl_sqi_decode_key(key_bytes, sizeof key_bytes, &key));
    compressed[2 * XSL_SQI_FIELD_BYTES] = 1; /* m00 */
    compressed[2 * XSL_SQI_FIELD_BYTES + 2 * XSL_SQI_RESPONSE_BYTES] = 4; /* m10 */
    assert(xsl_sqi_decode_compressed(compressed, sizeof compressed, &sig));
    assert(xsl_sqi_recover_matrix(&sig, determinant, matrix));
    assert(matrix[0][0] == 1 && matrix[1][0] == 0 && matrix[2][0] == 4 && matrix[3][0] == 3);
    assert(!xsl_sqi_decode_compressed(compressed, sizeof compressed - 1, &sig));
}

static void sqisign_arithmetic(void)
{
    XslFp a = xsl_fp_small(2), b = xsl_fp_small(3);
    assert(xsl_fp_equal(xsl_fp_mul(a, b), xsl_fp_small(6)));
    assert(xsl_fp_equal(xsl_fp_mul(a, xsl_fp_inv(a)), xsl_fp_small(1)));
    assert(xsl_fp_equal(xsl_fp_half(a), xsl_fp_small(1)));
    XslFp2 z = {a, b}, root;
    assert(xsl_fp2_sqrt(xsl_fp2_square(z), &root));
    assert(xsl_fp2_equal(xsl_fp2_square(z), xsl_fp2_square(root)));
    XslSqiCurve curve;
    XslSqiBasis basis;
    assert(!xsl_sqi_curve_from_a(xsl_fp2_small(2), &curve));
    assert(xsl_sqi_curve_from_a(xsl_fp2_small(0), &curve));
    assert(xsl_sqi_basis_from_hint(&curve, 2, 0, &basis));
    XslSqiPoint twice = xsl_sqi_double(basis.p, &curve);
    assert(xsl_sqi_point_is_two_torsion(twice, &curve));
    assert(xsl_sqi_point_is_infinity(xsl_sqi_double(twice, &curve)));
    assert(xsl_sqi_basis_from_hint(&curve, 4, 0, &basis));
    XslFp2 g;
    uint8_t dlog[XSL_SQI_FIELD_BYTES];
    assert(xsl_sqi_weil(&curve, &basis, 4, &g));
    assert(xsl_sqi_dlog_2e(xsl_fp2_square(g), xsl_fp2_inv(g), 4, dlog));
    assert(dlog[0] == 2);
}

int main(void)
{
    varints();
    headers();
    transactions();
    tx_bump();
    blocks();
    commitments();
    difficulty();
    header_context();
    epoch_context();
    spend_commitment();
    coinbase_delta();
    sqisign_encoding();
    sqisign_arithmetic();
    puts("wire, commitments, difficulty, header context, block body and SQIsign: 13 groups passed");
    return 0;
}
