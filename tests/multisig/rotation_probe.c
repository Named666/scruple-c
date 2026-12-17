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

static int used_batch(void *arg, const XslHash *keys, size_t n, unsigned char *flags)
{
    if (!n || n > XSL_VAULT_SEEN_BATCH) return 0;
    for (size_t i = 0; i < n; ++i) flags[i] = (unsigned char)used(arg, keys[i]);
    return 1;
}

typedef struct { size_t checked, calls; int leave_unwritten; } Count;

static int count_batch(void *arg, const XslHash *keys, size_t n, unsigned char *flags)
{
    (void)keys;
    Count *q = arg;
    if (!n || n > XSL_VAULT_SEEN_BATCH) return 0;
    ++q->calls;
    for (size_t i = 0; i < n; ++i)
        if (!q->leave_unwritten) flags[i] = (unsigned char)(q->checked++ < 65);
    return 1;
}

static int batch_boundaries(void)
{
    enum { N = 133 };
    uint8_t keys[N * XSL_SQISIGN_KEY_BYTES];
    for (uint32_t i = 0; i < N; ++i)
        memset(keys + i*XSL_SQISIGN_KEY_BYTES, (int)i + 1, XSL_SQISIGN_KEY_BYTES);
    XslMultisigPublicPool pool = {keys, NULL, N, 0};
    XslMultisigPublicVault vault = {1, 0, 1, &pool};
    XslMultisigReceive got;
    Count q = {0};
    REQUIRE(xsl_multisig_next_unused_batch(XSL_DEVNET, &vault, (XslMultisigCursors){0, 1},
        0, count_batch, &q, &got));
    REQUIRE(got.index == 130 && !got.exhausted && q.calls == 2 && q.checked == 67);
    q = (Count){.leave_unwritten = 1};
    REQUIRE(!xsl_multisig_next_unused_batch(XSL_DEVNET, &vault, (XslMultisigCursors){0, 1},
        0, count_batch, &q, &got));
    REQUIRE(got.index == 130 && q.calls == 1);
    return 0;
}

int main(void)
{
    REQUIRE(batch_boundaries() == 0);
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
        XslMultisigReceive batched;
        REQUIRE(xsl_multisig_next_unused_batch(XSL_DEVNET, &vault, cursors, 0, used_batch, &seen, &batched));
        REQUIRE(batched.index == r.index && batched.exhausted == r.exhausted &&
            !strcmp(batched.identity.address, r.identity.address));
        REQUIRE(xsl_multisig_next_unused_batch(XSL_DEVNET, &vault, cursors, 1, used_batch, &seen, &batched));
        REQUIRE(batched.index == c.index && batched.exhausted == c.exhausted &&
            !strcmp(batched.identity.address, c.identity.address));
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
