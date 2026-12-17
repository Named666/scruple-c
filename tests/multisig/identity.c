#include "multisig_descriptor.h"

#include <stdio.h>

static int digit(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* Read public-only descriptor fixtures; no keys generated, saved or used
 * for signing. Commands: network threshold count then count hex pubkeys. */
int main(void)
{
    unsigned network, threshold, count;
    while (scanf("%u %u %u", &network, &threshold, &count) == 3) {
        if (count > XSL_MAX_MULTISIG_KEYS + 1) return 2;
        uint8_t keys[XSL_MAX_MULTISIG_KEYS + 1][XSL_SQISIGN_KEY_BYTES] = {{0}};
        int ok = 1;
        for (size_t i = 0; i < count; ++i) {
            char key[2 * XSL_SQISIGN_KEY_BYTES + 1];
            if (scanf("%166s", key) != 1) return 2;
            for (size_t j = 0; j < XSL_SQISIGN_KEY_BYTES; ++j) {
                int hi = digit(key[2*j]), lo = digit(key[2*j+1]);
                if (hi < 0 || lo < 0) { ok = 0; break; }
                keys[i][j] = (uint8_t)(hi * 16 + lo);
            }
        }
        XslMultisigDescriptor desc;
        XslMultisigIdentity id;
        if (!ok || threshold > UINT8_MAX ||
            !xsl_multisig_descriptor((uint8_t)threshold, count, (const uint8_t *)&keys, &desc) ||
            !xsl_multisig_identity((XslNetwork)network, &desc, &id)) {
            puts("invalid");
            continue;
        }
        for (size_t i = 0; i < sizeof id.hash; ++i) printf("%02x", id.hash[i]);
        printf(" %s %s %zu\n", id.address, id.security_code, id.auth_bytes);
    }
    return 0;
}
