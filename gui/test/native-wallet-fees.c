#include "wallet_fee_presets.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int parse(const char *buf, ScrupleFeePresets *presets)
{
    XslJsonView json;
    return xsl_json_object((const unsigned char *)buf, strlen(buf), &json) &&
           scruple_fee_presets(json, presets);
}

static void uniform(unsigned each_bytes, uint64_t each_fee, unsigned normal, unsigned priority)
{
    char json[1024];
    int len = snprintf(json, sizeof json, "{\"count\":5,\"bytes\":%u,\"txs\":[", 5 * each_bytes);
    assert(len > 0 && (size_t)len < sizeof json);
    for (unsigned i = 0; i < 5; ++i) {
        int n = snprintf(json + len, sizeof json - (size_t)len,
                         "%s{\"fee\":%llu,\"bytes\":%u}", i ? "," : "",
                         (unsigned long long)each_fee, each_bytes);
        assert(n > 0 && (size_t)n < sizeof json - (size_t)len);
        len += n;
    }
    strcpy(json + len, "]}");
    ScrupleFeePresets p;
    assert(parse(json, &p));
    assert(p.economy == 1 && p.normal == normal && p.priority == priority && p.count == 5);
}

int main(void)
{
    ScrupleFeePresets p;
    assert(parse("{\"count\":0,\"bytes\":0,\"txs\":[]}", &p));
    assert(p.economy == 1 && p.normal == 2 && p.priority == 5);
    uniform(99999, UINT64_MAX, 2, 5);
    uniform(100000, 700001, 8, 9);
    uniform(100000, UINT64_MAX, 100, 100);
    assert(parse("{\"count\":5,\"bytes\":500000,\"txs\":["
        "{\"fee\":1100000,\"bytes\":100000},{\"fee\":300000,\"bytes\":100000},"
        "{\"fee\":700001,\"bytes\":100000},{\"fee\":1100001,\"bytes\":100000},"
        "{\"fee\":100000,\"bytes\":100000}]}", &p));
    assert(p.normal == 8 && p.priority == 12);
    assert(parse("{\"count\":0,\"bytes\":0,\"txs\":[]}", &p));
    assert(!parse("{\"count\":1,\"bytes\":0,\"txs\":[]}", &p));
    assert(!parse("{\"count\":1,\"bytes\":1,\"txs\":[{\"fee\":9,\"bytes\":2}]}", &p));
    assert(p.count == 0 && p.priority == 5);
    puts("Fee presets: empty, half-block boundary, ceil, cap, malformed snapshots passed.");
    return 0;
}
