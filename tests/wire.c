#include "difficulty.h"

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

int main(void)
{
    varints();
    headers();
    transactions();
    blocks();
    commitments();
    difficulty();
    puts("wire, commitments and difficulty: 6 groups passed");
    return 0;
}
