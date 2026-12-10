#include "commitment.h"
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
