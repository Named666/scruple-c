#include "wallet_scan.h"

enum { COUNT = XSL_SCAN_MAX_INDEX + 1 };

typedef struct {
    uint32_t cur, unused;
    int max_existing, highest_used;
} Chain;

static void take(Chain *c, unsigned char flags)
{
    if (flags & XSL_SCAN_SEEN) {
        c->highest_used = (int)c->cur;
        c->unused = 0;
    } else ++c->unused;
    c->cur += 2;
}

static size_t need(const Chain *c, uint32_t gap)
{
    if (c->unused < gap) return gap - c->unused;
    if ((int)c->cur <= c->max_existing)
        return ((uint32_t)c->max_existing - c->cur) / 2 + 1;
    return 0;
}

int xsl_wallet_scan_indices(unsigned char index[static COUNT], uint32_t gap,
                            XslScanBatch batch, void *ctx, XslScanCursors *out)
{
    if (gap > XSL_SCAN_MAX_GAP || !batch || !out) return 0;
    Chain chains[2] = {{0, 0, -1, -1}, {1, 0, -1, -1}};
    for (uint32_t i = 0; i < COUNT; ++i)
        if (index[i] & XSL_SCAN_PRESENT) chains[i % 2].max_existing = (int)i;
    for (unsigned p = 0; p < 2; ++p) {
        Chain *c = &chains[p];
        while (c->cur < COUNT && (index[c->cur] & XSL_SCAN_PRESENT)) take(c, index[c->cur]);
    }
    for (;;) {
        size_t n[2] = {need(&chains[0], gap), need(&chains[1], gap)};
        if (!n[0] && !n[1]) break;
        uint32_t missing[COUNT];
        size_t count = 0;
        for (unsigned p = 0; p < 2; ++p) {
            uint32_t cur = chains[p].cur;
            if (cur > COUNT + 1 || n[p] > (COUNT + 1 - cur) / 2) return 0;
            for (size_t j = 0; j < n[p]; ++j, cur += 2)
                if (!(index[cur] & XSL_SCAN_PRESENT)) missing[count++] = cur;
        }
        if (count && !batch(ctx, missing, count, index)) return 0;
        for (unsigned p = 0; p < 2; ++p)
            for (size_t j = 0; j < n[p]; ++j) {
                Chain *c = &chains[p];
                if (!(index[c->cur] & XSL_SCAN_PRESENT)) return 0;
                take(c, index[c->cur]);
            }
    }
    *out = (XslScanCursors){
        chains[0].highest_used > chains[1].highest_used ? chains[0].highest_used : chains[1].highest_used,
        chains[0].highest_used >= 0 ? (uint32_t)chains[0].highest_used + 2
            : (index[0] & XSL_SCAN_PRESENT) ? 2u : 0u,
        chains[1].highest_used >= 0 ? (uint32_t)chains[1].highest_used + 2 : 1u,
    };
    return 1;
}
