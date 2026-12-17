#include "multisig_backup_check.h"
#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "backup-check:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static int decode(const char *hex, size_t count, uint8_t *out)
{
    static const char digits[] = "0123456789abcdef";
    if (strlen(hex) != 2 * count) return 0;
    for (size_t i = 0; i < count; ++i) {
        const char *a = strchr(digits, hex[2*i]), *b = strchr(digits, hex[2*i+1]);
        if (!a || !b) return 0;
        out[i] = (uint8_t)((a - digits) * 16 + (b - digits));
    }
    return 1;
}

static int cancel(void *opaque)
{
    int *remaining = opaque;
    return --*remaining == 0;
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 8);
    uint8_t active[2 * XSL_SQISIGN_KEY_BYTES], reserve[XSL_SQISIGN_KEY_BYTES];
    XslHash id, checksum, invalid_checksum;
    REQUIRE(decode(argv[1], XSL_SQISIGN_KEY_BYTES, active));
    REQUIRE(decode(argv[2], XSL_SQISIGN_KEY_BYTES, active + XSL_SQISIGN_KEY_BYTES));
    REQUIRE(decode(argv[3], XSL_SQISIGN_KEY_BYTES, reserve));
    REQUIRE(decode(argv[4], XSL_HASH_SIZE, id));
    REQUIRE(decode(argv[6], XSL_HASH_SIZE, checksum));
    const XslMultisigPublicPool pool = {active, reserve, 2, 1};
    const XslMultisigPublicVault vault = {1, 3, 1, &pool};
    XslMultisigIdentity out;
    REQUIRE(xsl_multisig_backup_check(XSL_DEVNET, &vault, id, argv[5], checksum, NULL, NULL, &out) == XSL_BACKUP_OK);
    REQUIRE(!strcmp(out.address, argv[7]) && !strcmp(out.security_code, argv[5]));
    unsigned char old[sizeof out];
    memcpy(old, &out, sizeof out);
    REQUIRE(xsl_multisig_backup_check(XSL_TESTNET, &vault, id, argv[5], checksum, NULL, NULL, &out) == XSL_BACKUP_CODE);
    memcpy(invalid_checksum, checksum, sizeof checksum);
    invalid_checksum[0] ^= 1;
    REQUIRE(xsl_multisig_backup_check(XSL_DEVNET, &vault, id, argv[5], invalid_checksum, NULL, NULL, &out) == XSL_BACKUP_CHECKSUM);
    int stop = 3;
    REQUIRE(xsl_multisig_backup_check(XSL_DEVNET, &vault, id, argv[5], checksum, cancel, &stop, &out) == XSL_BACKUP_CANCELLED);
    memset(reserve, 0xff, sizeof reserve);
    REQUIRE(xsl_multisig_pool_checksum(XSL_DEVNET, &vault, id, invalid_checksum));
    REQUIRE(xsl_multisig_backup_check(XSL_DEVNET, &vault, id, argv[5], invalid_checksum, NULL, NULL, &out) == XSL_BACKUP_CURVE);
    REQUIRE(!memcmp(old, &out, sizeof out));
    return 0;
}
