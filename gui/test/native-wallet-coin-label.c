#include "wallet_coin_label.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define A "\"1:2:3\""
#define B "\"2:3:4\""
#define C "\"3:4:5\""
#define PAYLOAD(fields) "{\"keys\":[],\"labels\":{" fields "},\"frozen_outpoints\":[]}"

static void check(const char *input, const char *observed, const char *draft, XslCoinEdit status,
                  const char *expected)
{
    const XslOutPoint point = {.height = 1, .tx_index = 2, .out_index = 3};
    XslJsonView payload;
    assert(xsl_json_object((const unsigned char *)input, strlen(input), &payload));
    XslWalletBytes changed = {NULL, 42};
    assert(xsl_wallet_edit_coin_label(payload, &point, observed, draft, &changed) == status);
    if (expected) {
        assert(changed.size == strlen(expected));
        assert(!memcmp(changed.data, expected, changed.size));
        assert(xsl_json_object(changed.data, changed.size, &payload));
        free(changed.data);
    } else assert(changed.data == NULL && changed.size == 42);
}

int main(void)
{
    check("{\"keys\":[]}", "", "備考", XSL_COIN_EDIT_CHANGED,
          "{\"keys\":[],\"labels\":{" A ":\"備考\"}}");
    check("{}", "", "new", XSL_COIN_EDIT_CHANGED, "{\"labels\":{" A ":\"new\"}}");
    check(PAYLOAD(""), "", " \t\xc2\x85\xe3\x80\x80" "new" "\xc2\xa0 ", XSL_COIN_EDIT_CHANGED,
          PAYLOAD(A ":\"new\""));
    check(PAYLOAD(B ":\"keep\""), "", "a\\b\"c\td", XSL_COIN_EDIT_CHANGED,
          PAYLOAD(B ":\"keep\"," A ":\"a\\\\b\\\"c\\u0009d\""));
    check(PAYLOAD(B ":\"keep\"," A ": \"old\""), "old", " new value ", XSL_COIN_EDIT_CHANGED,
          PAYLOAD(B ":\"keep\"," A ": \"new value\""));
    check(PAYLOAD(A ":\"drop\", " B ":\"keep\""), "drop", " \xc2\xa0 ", XSL_COIN_EDIT_CHANGED,
          PAYLOAD(B ":\"keep\""));
    check(PAYLOAD(B ":\"keep\", " A ":\"drop\", " C ":\"keep\""), "drop", "", XSL_COIN_EDIT_CHANGED,
          PAYLOAD(B ":\"keep\", " C ":\"keep\""));
    check(PAYLOAD(B ":\"keep\", " A ":\"drop\""), "drop", "", XSL_COIN_EDIT_CHANGED,
          PAYLOAD(B ":\"keep\""));
    check(PAYLOAD(A ":\"drop\""), "drop", "", XSL_COIN_EDIT_CHANGED, PAYLOAD(""));
    check(PAYLOAD(A ":\"\""), "", "", XSL_COIN_EDIT_CHANGED, PAYLOAD(""));
    check(PAYLOAD(A ":\"before\""), "old", "new", XSL_COIN_EDIT_STALE, NULL);
    check(PAYLOAD(A ":\"same\""), "same", "\t same \t", XSL_COIN_EDIT_UNCHANGED, NULL);
    check(PAYLOAD(""), "", "\xe2\x80\x87", XSL_COIN_EDIT_UNCHANGED, NULL);
    check(PAYLOAD(A ":\"one\"," " \"1:2:\\u0033\":\"two\""), "one", "new", XSL_COIN_EDIT_INVALID, NULL);
    check(PAYLOAD(A ":\"one\\u0020\""), "one", "new", XSL_COIN_EDIT_STALE, NULL);
    check(PAYLOAD(A ":42"), "", "new", XSL_COIN_EDIT_INVALID, NULL);
    check(PAYLOAD(""), "", "\xff", XSL_COIN_EDIT_INVALID, NULL);
    char long_label[129];
    memset(long_label, 'a', 128);
    long_label[128] = 0;
    check(PAYLOAD(""), "", long_label, XSL_COIN_EDIT_INVALID, NULL);
    return 0;
}
