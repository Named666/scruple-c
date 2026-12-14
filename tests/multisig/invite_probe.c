#include "multisig_invite.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "invite:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static int other(void)
{
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strlen(line);
        if (n && line[n-1] == '\n') --n;
        XslMultisigInvite value, marker;
        memset(&value, 0xa5, sizeof value);
        memcpy(&marker, &value, sizeof value);
        if (!xsl_multisig_invite_decode(line, n, &value)) {
            REQUIRE(!memcmp(&value, &marker, sizeof value));
            puts("invalid");
            continue;
        }
        char encoded[XSL_MS_INVITE_TEXT];
        size_t size = 0;
        REQUIRE(xsl_multisig_invite_encode(&value, encoded, sizeof encoded, &size));
        puts(encoded);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "decode")) return other();
    REQUIRE(argc == 1);
    for (unsigned i = 0; i < 1001; ++i) {
        static const char *const names[] = {
            "", "Wallet snow 雪", "子🔒", "12345678901234567890123456789012",
            "123456789012345678901234567890123", "tab\t", "\x7f",
            "\xf0\x9f\x98\x83", "éñàö", " a "
        };
        static const char *const urls[] = {
            "", "http://10.3.4.5:1024/pair", "http://172.31.255.255:65535/pair",
            "http://192.168.1.2:8080/pair", "http://172.32.1.1:1024/pair", "http://10.03.4.5:1024/pair",
            "http://10.3.4.5:01024/pair", "http://10.3.4.5:65536/pair",
            "http://127.0.0.1:1024/pair", "https://10.3.4.5:1024/pair", "http://10.3.4.5:1023/pair"
        };
        XslMultisigInvite v = {
            .network = (XslNetwork)(i % 3), .threshold = (uint8_t)(1 + i % 3),
            .total_keys = (uint8_t)(1 + i % 15), .role = (uint8_t)(i % 4),
            .pool_size = (uint16_t)(i % 6 == 1 ? 20000 : i % 6 == 2 ? 20001 : i % 6 == 3 ? 17 :
                i % 6 == 4 ? 2 : i % 6 == 5 ? 1 : 0),
            .account = i % 7 == 0 ? UINT32_MAX : i % 7 == 1 ? i : 0,
        };
        if (i % 47) { v.session[0] = (uint8_t)i; v.session[7] = 254; }
        snprintf(v.name, sizeof v.name, "%s", names[i % 10]);
        if (i % 10 == 4) memset(v.name, 'x', sizeof v.name); /* Unbounded input rejected. */
        snprintf(v.label, sizeof v.label, "%s", names[i % 5 == 1 ? 2 : (i % 5) + 5]);
        strcpy(v.callback, urls[i % 11]);
        for (size_t key = 0; key < sizeof v.public_key; ++key) v.public_key[key] = (uint8_t)(i + key);
        char encoded[XSL_MS_INVITE_TEXT], shorter[XSL_MS_INVITE_TEXT];
        size_t n, unchanged = 123;
        if (!xsl_multisig_invite_encode(&v, NULL, 0, &n)) {
            puts("invalid");
            continue;
        }
        memset(shorter, 0x31, sizeof shorter);
        REQUIRE(!xsl_multisig_invite_encode(&v, shorter, n, &unchanged) && unchanged == 123 && shorter[0] == '1');
        REQUIRE(xsl_multisig_invite_encode(&v, encoded, sizeof encoded, &unchanged) && n == unchanged);
        XslMultisigInvite round;
        REQUIRE(xsl_multisig_invite_decode(encoded, n, &round) && round.account == v.account &&
            round.pool_size == (v.pool_size ? v.pool_size : 1) && !strcmp(round.callback, v.callback));
        puts(encoded);
    }
    return 0;
}
