#include "difficulty.h"
#include "sqisign.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t unhex(char *s)
{
    size_t chars = strlen(s);
    assert(chars % 2 == 0);
    for (size_t i = 0; i < chars; i += 2) {
        char pair[3] = {s[i], s[i + 1], 0};
        s[i / 2] = (char)strtoul(pair, NULL, 16);
    }
    return chars / 2;
}

static void hex(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)bytes[i]);
}

static XslWireStatus run(const char *mode, char *value)
{
    XslWireStatus s;
    XslHash id, seed;
    XslHeader header;
    if (!strcmp(mode, "genesis")) {
        uint8_t bytes[XSL_GENESIS_SIZE];
        int ok = xsl_genesis((XslNetwork)atoi(value), bytes, seed);
        assert(ok);
        s = xsl_header_decode(bytes, XSL_HEADER_SIZE, &header);
        assert(s == XSL_WIRE_OK);
        xsl_header_id(&header, id);
        hex(bytes, sizeof bytes); putchar(' '); hex(id, sizeof id);
        putchar(' '); hex(seed, sizeof seed);
        return XSL_WIRE_OK;
    }
    size_t len = unhex(value);
    const uint8_t *data = (const uint8_t *)value;
    if (!strcmp(mode, "sqikey")) {
        XslSqiPublicKey key;
        if (!xsl_sqi_decode_key(data, len, &key)) return XSL_WIRE_BOUNDS;
        hex(key.curve, sizeof key.curve);
        hex(&key.hint, 1);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqisig") || !strcmp(mode, "sqimatrix")) {
        XslSqiCompressed sig;
        int matrix_mode = !strcmp(mode, "sqimatrix");
        size_t sig_len = len;
        if (matrix_mode) {
            if (len != XSL_SQISIGN_SIG_BYTES + XSL_SQI_RESPONSE_BYTES) return XSL_WIRE_BOUNDS;
            sig_len = XSL_SQISIGN_SIG_BYTES;
        }
        if (!xsl_sqi_decode_compressed(data, sig_len, &sig)) return XSL_WIRE_BOUNDS;
        if (matrix_mode) {
            uint8_t matrix[4][XSL_SQI_RESPONSE_BYTES];
            if (!xsl_sqi_recover_matrix(&sig, data + sig_len, matrix)) return XSL_WIRE_BOUNDS;
            for (size_t i = 0; i < 4; ++i) hex(matrix[i], sizeof matrix[i]);
        } else {
            hex(sig.auxiliary_curve, sizeof sig.auxiliary_curve);
            for (size_t i = 0; i < 3; ++i) hex(sig.scalar[i], sizeof sig.scalar[i]);
            hex(sig.challenge, sizeof sig.challenge);
            hex(&sig.high_bits, 1); hex(&sig.auxiliary_hint, 1); hex(&sig.challenge_hint, 1);
        }
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sighash")) {
        XslSpentOutput spent[1024];
        assert(len >= 4);
        size_t tx_len = 0;
        for (size_t i = 0; i < 4; ++i) tx_len = (tx_len << 8) | data[i];
        assert(tx_len <= len - 4 && (len - 4 - tx_len) % 73 == 0);
        size_t n = (len - 4 - tx_len) / 73;
        assert(n <= sizeof spent / sizeof *spent);
        for (size_t i = 0; i < n; ++i) {
            const uint8_t *row = data + 4 + tx_len + i * 73;
            memcpy(spent[i].creating_txid, row, 32);
            spent[i].address_version = row[32];
            memcpy(spent[i].address_hash, row + 33, 32);
            spent[i].amount = 0;
            for (size_t j = 0; j < 8; ++j) spent[i].amount |= (uint64_t)row[65 + j] << (8 * j);
        }
        s = xsl_spend_sighash(data + 4, tx_len, spent, n, id);
        if (s == XSL_WIRE_OK) hex(id, sizeof id);
        return s;
    }
    if (!strcmp(mode, "compact") || !strcmp(mode, "work")) {
        uint32_t bits = 0;
        int work = !strcmp(mode, "work");
        assert(len == 4);
        for (size_t i = 0; i < len; ++i) bits = (bits << 8) | data[i];
        if (!(work ? xsl_work_from_bits(bits, id) : xsl_target_from_bits(bits, id)))
            return XSL_WIRE_BOUNDS;
        hex(id, sizeof id);
        if (!work) printf(" %08" PRIx32, xsl_target_bits(id));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "target")) {
        assert(len == 32);
        printf("%08" PRIx32, xsl_target_bits(data));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "epoch")) {
        uint64_t height = 0;
        assert(len == 8);
        for (size_t i = 0; i < len; ++i) height = (height << 8) | data[i];
        printf("%" PRIu64, xsl_epoch_seed_height(height));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "lwma")) {
        XslHeader history[128];
        assert(len >= 1 && (len - 1) % XSL_HEADER_SIZE == 0);
        size_t n = (len - 1) / XSL_HEADER_SIZE;
        assert(n <= sizeof history / sizeof history[0]);
        for (size_t i = 0; i < n; ++i) {
            s = xsl_header_decode(data + 1 + i * XSL_HEADER_SIZE, XSL_HEADER_SIZE, &history[i]);
            if (s != XSL_WIRE_OK) return s;
        }
        printf("%08" PRIx32, xsl_next_target((XslNetwork)data[0], history, n));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "varint")) {
        uint64_t v;
        s = xsl_varint_decode(data, len, &v);
        if (s == XSL_WIRE_OK) printf("%" PRIu64, v);
        return s;
    }
    if (!strcmp(mode, "header")) {
        uint8_t encoded[XSL_HEADER_SIZE];
        s = xsl_header_decode(data, len, &header);
        if (s == XSL_WIRE_OK) {
            xsl_header_encode(&header, encoded);
            xsl_header_id(&header, id);
            hex(encoded, sizeof encoded); putchar(' '); hex(id, sizeof id);
        }
        return s;
    }
    if (!strcmp(mode, "tx")) {
        XslTxIds tx;
        s = xsl_tx_ids(data, len, &tx);
        if (s == XSL_WIRE_OK) {
            hex(tx.txid, sizeof tx.txid); putchar(' '); hex(tx.wtxid, sizeof tx.wtxid);
        }
        return s;
    }
    assert(!strcmp(mode, "block"));
    s = xsl_block_root(data, len, id);
    if (s == XSL_WIRE_OK) hex(id, sizeof id);
    return s;
}

int main(void)
{
    static char line[100000];
    static const char *error[] = {"", "eof", "noncanonical", "overflow", "trailing", "bounds"};
    while (fgets(line, sizeof line, stdin)) {
        char *newline = strchr(line, '\n');
        char *value = strchr(line, ' ');
        if (!newline || !value) return 2;
        *newline = *value++ = 0;
        XslWireStatus s = run(line, value);
        puts(error[s]);
    }
    return ferror(stdin) ? 1 : 0;
}
