#include "multisig_public_pool.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    int print = argc == 2 && !strcmp(argv[1], "--print");
    if (argc != 1 && !print) return 2;
    for (uint32_t i = 0; i < 501; ++i) {
        size_t n = 1 + i % 15;
        uint8_t threshold = (uint8_t)(1 + i / 5 % n);
        uint32_t active = 1 + (i / 7) % 11;
        uint8_t keys[15][15][XSL_SQISIGN_KEY_BYTES] = {{{0}}};
        uint8_t reserve[15][5][XSL_SQISIGN_KEY_BYTES] = {{{0}}};
        XslMultisigPublicPool rows[15] = {{0}};
        for (size_t k = 0; k < n; ++k) {
            size_t reserve_count = (i + k) % 5;
            for (size_t j = 0; j < active; ++j) {
                keys[k][j][0] = (uint8_t)(j ? n - k : k + 1);
                for (size_t b = 1; b < XSL_SQISIGN_KEY_BYTES; ++b)
                    keys[k][j][b] = (uint8_t)(i * 13 + k * 11 + j * 17 + b);
            }
            for (size_t j = 0; j < reserve_count; ++j)
                for (size_t b = 0; b < XSL_SQISIGN_KEY_BYTES; ++b)
                    reserve[k][j][b] = (uint8_t)(i + k * 7 + j * 13 + b);
            rows[k] = (XslMultisigPublicPool){
                (const uint8_t *)&keys[k], (const uint8_t *)&reserve[k], active, (uint32_t)reserve_count};
        }
        XslMultisigPublicVault vault = {threshold, i * 1234, n, rows};
        XslNetwork net = (XslNetwork)(i % 3);
        XslMultisigDescriptor descriptor;
        XslMultisigIdentity identity, rotated;
        assert(xsl_multisig_pool_descriptor(&vault, 0, &descriptor));
        assert(xsl_multisig_identity(net, &descriptor, &identity));
        assert(xsl_multisig_pool_descriptor(&vault, active - 1, &descriptor));
        assert(xsl_multisig_identity(net, &descriptor, &rotated));
        XslHash sum, prev;
        assert(xsl_multisig_pool_checksum(net, &vault, identity.hash, sum));
        if (print) {
            for (size_t j = 0; j < sizeof sum; ++j) printf("%02x", sum[j]);
            printf(" %s\n", rotated.address);
        }
        memcpy(prev, sum, sizeof prev);
        assert(!xsl_multisig_pool_checksum((XslNetwork)255, &vault, identity.hash, sum));
        assert(!xsl_multisig_pool_checksum(net, &vault, rotated.hash, sum) || active == 1);
        assert(!xsl_multisig_pool_descriptor(&vault, active, &descriptor));
        if (active > 1 && n > 1) {
            memcpy(keys[0][1], keys[1][1], XSL_SQISIGN_KEY_BYTES);
            assert(!xsl_multisig_pool_descriptor(&vault, 1, &descriptor));
            assert(!xsl_multisig_pool_checksum(net, &vault, identity.hash, sum));
        }
        assert(!memcmp(sum, prev, sizeof sum));
    }
    return 0;
}
