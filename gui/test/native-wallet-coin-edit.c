#include "wallet_coin_edit.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define A "{\"height\":1,\"tx_index\":2,\"out_index\":3}"
#define B "{\"height\":2,\"tx_index\":3,\"out_index\":4}"
#define C "{\"height\":3,\"tx_index\":4,\"out_index\":5}"
#define PAYLOAD(set) "{\"keys\":[],\"frozen_outpoints\":" set ",\"labels\":{\"1:2:3\":\"note\"}}"

static void check(const char *original, int observed, int desired, XslCoinEdit expected,
                  const char *expected_payload)
{
    XslOutPoint point = {.height = 1, .tx_index = 2, .out_index = 3};
    XslJsonView payload;
    assert(xsl_json_object((const unsigned char *)original, strlen(original), &payload));
    XslWalletBytes updated = {NULL, 42};
    assert(xsl_wallet_edit_frozen(payload, &point, observed, desired, &updated) == expected);
    if (expected_payload) {
        assert(updated.size == strlen(expected_payload));
        assert(memcmp(updated.data, expected_payload, updated.size) == 0);
        free(updated.data);
    } else assert(updated.data == NULL && updated.size == 42);
}

int main(void)
{
    check("{\"keys\":[]}", 0, 1, XSL_COIN_EDIT_CHANGED, "{\"keys\":[],\"frozen_outpoints\":[" A "]}");
    check(PAYLOAD("[]"), 0, 1, XSL_COIN_EDIT_CHANGED, PAYLOAD("[" A "]"));
    check(PAYLOAD("[" B "]"), 0, 1, XSL_COIN_EDIT_CHANGED, PAYLOAD("[" B "," A "]"));
    check(PAYLOAD("[" A "]"), 1, 0, XSL_COIN_EDIT_CHANGED, PAYLOAD("[]"));
    check(PAYLOAD("[" A " \n, " B "," C "]"), 1, 0, XSL_COIN_EDIT_CHANGED, PAYLOAD("[" B "," C "]"));
    check(PAYLOAD("[" B ", " A "," C "]"), 1, 0, XSL_COIN_EDIT_CHANGED, PAYLOAD("[" B "," C "]"));
    check(PAYLOAD("[" C " , " A " ]"), 1, 0, XSL_COIN_EDIT_CHANGED, PAYLOAD("[" C " ]"));
    check(PAYLOAD("[" A "]"), 1, 1, XSL_COIN_EDIT_UNCHANGED, NULL);
    check(PAYLOAD("[]"), 0, 0, XSL_COIN_EDIT_UNCHANGED, NULL);
    check(PAYLOAD("[" A "]"), 0, 1, XSL_COIN_EDIT_STALE, NULL);
    check(PAYLOAD("[]"), 1, 0, XSL_COIN_EDIT_STALE, NULL);
    check(PAYLOAD("[" A "," A "]"), 1, 0, XSL_COIN_EDIT_INVALID, NULL);
    check(PAYLOAD("[42]"), 0, 1, XSL_COIN_EDIT_INVALID, NULL);
    return 0;
}
