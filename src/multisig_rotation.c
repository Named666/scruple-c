#include "multisig_rotation.h"

static uint32_t max32(uint32_t a, uint32_t b) { return a > b ? a : b; }
static uint32_t min32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static uint32_t sat_add(uint32_t a, uint32_t b) { return a > UINT32_MAX - b ? UINT32_MAX : a + b; }

uint32_t xsl_multisig_scan_window_end(uint32_t pool, XslMultisigCursors cursors,
                                      const uint32_t *highest, uint32_t gap)
{
    if (pool <= 1) return 1;
    uint32_t span = max32(sat_add(gap, gap), 2);
    uint32_t from_used = sat_add(highest ? sat_add(*highest, 1) : 0, span);
    uint32_t from_next = sat_add(max32(cursors.receive, cursors.change), span);
    return min32(pool, max32(from_used, from_next));
}

static int at(XslNetwork network, const XslMultisigPublicVault *vault,
    uint32_t index, int exhausted, XslMultisigReceive *out)
{
    XslMultisigDescriptor descriptor;
    XslMultisigReceive result = {.index = index, .exhausted = exhausted};
    if (!xsl_multisig_pool_descriptor(vault, index, &descriptor) ||
        !xsl_multisig_identity(network, &descriptor, &result.identity)) return 0;
    *out = result;
    return 1;
}

int xsl_multisig_saved_receive(XslNetwork network, const XslMultisigPublicVault *vault,
                              XslMultisigCursors cursors, XslMultisigReceive *out)
{
    if (!out || !vault || !vault->count || !vault->cosigners) return 0;
    uint32_t index = cursors.receive & ~UINT32_C(1);
    const uint32_t pool = vault->cosigners[0].active_count;
    return at(network, vault, index < pool ? index : 0, 0, out);
}

static int next_unused(XslNetwork network, const XslMultisigPublicVault *vault,
    XslMultisigCursors cursors, int change, size_t batch_limit,
    XslMultisigSeenQuery used, void *ctx, XslMultisigReceive *out)
{
    if (!out || !vault || !vault->count || !vault->cosigners || !used ||
        (change != 0 && change != 1) ||
        (network != XSL_MAINNET && network != XSL_TESTNET && network != XSL_DEVNET)) return 0;
    const uint32_t pool = vault->cosigners[0].active_count;
    if (pool <= 1) return at(network, vault, 0, 0, out);
    const uint32_t last_even = (pool - 1) & ~UINT32_C(1);
    uint32_t idx = change ? (cursors.change | UINT32_C(1)) :
                            min32(cursors.receive & ~UINT32_C(1), last_even);
    while (idx < pool) {
        XslHash hashes[XSL_VAULT_SEEN_BATCH];
        unsigned char flags[XSL_VAULT_SEEN_BATCH];
        size_t count = 0;
        uint32_t offset = idx;
        for (; idx < pool && count < batch_limit; idx += 2, ++count) {
            XslMultisigDescriptor d;
            if (!xsl_multisig_pool_descriptor(vault, idx, &d) ||
                !xsl_address_hash_multisig(d.threshold, d.key_count,
                    (const uint8_t *)&d.keys, hashes[count])) return 0;
            flags[count] = 255;
        }
        if (!used(ctx, (const XslHash *)hashes, count, flags)) return 0;
        for (size_t i = 0; i < count; ++i) if (flags[i] > 1) return 0;
        for (size_t i = 0; i < count; ++i)
            if (!flags[i]) return at(network, vault, offset + (uint32_t)i * 2, 0, out);
    }
    /* Keep Rust's exact odd-pool fallback (which can be even). Expose
     * exhaustion so a spend flow never mistakes it for fresh change. */
    return at(network, vault, change ? pool - 1 : last_even, 1, out);
}

int xsl_multisig_next_unused_batch(XslNetwork network, const XslMultisigPublicVault *vault,
    XslMultisigCursors cursors, int change, XslMultisigSeenQuery used, void *ctx,
    XslMultisigReceive *out)
{
    return next_unused(network, vault, cursors, change, XSL_VAULT_SEEN_BATCH, used, ctx, out);
}

typedef struct { int (*query)(void *, const XslHash); void *context; } One;

static int one_seen(void *opaque, const XslHash *hashes, size_t count, unsigned char *out)
{
    One *one = opaque;
    if (count != 1) return 0;
    int found = one->query(one->context, hashes[0]);
    if (found < 0) return 0;
    *out = (unsigned char)(found != 0);
    return 1;
}

int xsl_multisig_next_unused(XslNetwork network, const XslMultisigPublicVault *vault,
    XslMultisigCursors cursors, int change, int (*used)(void *, const XslHash), void *ctx,
    XslMultisigReceive *out)
{
    if (!used) return 0;
    One one = {used, ctx};
    return next_unused(network, vault, cursors, change, 1, one_seen, &one, out);
}
