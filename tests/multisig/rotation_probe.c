#include "multisig_rotation.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "rotation:%d: %s\n", __LINE__, #v); return 1; } } while (0)

typedef struct { uint32_t count; XslHash hash[19]; } Seen;

static int used(void *arg, const XslHash key)
{
    Seen *set = arg;
    for (uint32_t i = 0; i < set->count; ++i)
        if (!memcmp(key, set->hash[i], XSL_HASH_SIZE)) return 1;
    return 0;
}
static int unavailable(void *arg, const XslHash key) { (void)arg; (void)key; return -1; }

int main(void)
{
    for (uint32_t i = 0; i < 1001; ++i) {
        uint32_t n = 1 + i % 19;
        uint8_t keys[19 * XSL_SQISIGN_KEY_BYTES];
        for (uint32_t k = 0; k < n; ++k)
            memset(keys + k * XSL_SQISIGN_KEY_BYTES, (int)k + 1, XSL_SQISIGN_KEY_BYTES);
        XslMultisigPublicPool pool = {keys, NULL, n, 0};
        XslMultisigPublicVault vault = {1, 0, 1, &pool};
        XslMultisigCursors cursors = {i % 11 == 0 ? UINT32_MAX : i * 3 % 29,
                                     i % 13 == 0 ? UINT32_MAX : i * 11 % 27};
        uint32_t gap = i % 17 == 0 ? UINT32_MAX : i % 6;
        uint32_t highest = i % 9 == 1 ? UINT32_MAX : i * 17 % 41;
        Seen seen = {0};
        for (uint32_t k = 0; k < n; ++k) if (i % 7 == 0 || (i + k * 3) % 5 < 3) {
            XslMultisigDescriptor d;
            REQUIRE(xsl_multisig_pool_descriptor(&vault, k, &d));
            REQUIRE(xsl_address_hash_multisig(d.threshold, d.key_count, (const uint8_t *)&d.keys, seen.hash[seen.count++]));
        }
        XslMultisigReceive saved, r, c;
        REQUIRE(xsl_multisig_saved_receive(XSL_DEVNET, &vault, cursors, &saved));
        REQUIRE(xsl_multisig_next_unused(XSL_DEVNET, &vault, cursors, 0, used, &seen, &r));
        REQUIRE(xsl_multisig_next_unused(XSL_DEVNET, &vault, cursors, 1, used, &seen, &c));
        if (n > 1 && i % 7 == 0) REQUIRE(r.exhausted && c.exhausted);
        if (n > 1) {
            XslMultisigReceive unchanged = r;
            REQUIRE(!xsl_multisig_next_unused(XSL_DEVNET, &vault, cursors, 0, unavailable, NULL, &r));
            REQUIRE(r.index == unchanged.index && !strcmp(r.identity.address, unchanged.identity.address));
        }
        printf("%" PRIu32 " %" PRIu32 " %" PRIu32 " %" PRIu32 " %s %s %s\n", i,
            xsl_multisig_scan_window_end(n, cursors, i % 9 ? &highest : NULL, gap),
            r.index, c.index, saved.identity.address, r.identity.address, c.identity.address);
    }
    return 0;
}
