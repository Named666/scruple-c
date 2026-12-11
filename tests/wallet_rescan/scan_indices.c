#include "wallet_scan.h"
#include <assert.h>
#include <string.h>

typedef struct {
    unsigned calls;
    uint32_t seen_a, seen_b;
    int fail;
} Fixture;

static int derive(void *opaque, const uint32_t *idx, size_t n, unsigned char *flags)
{
    Fixture *f = opaque;
    ++f->calls;
    if (f->fail) return 0;
    for (size_t i = 0; i < n; ++i) {
        assert(idx[i] <= XSL_SCAN_MAX_INDEX);
        assert(!flags[idx[i]]);
        flags[idx[i]] = XSL_SCAN_PRESENT;
        if (idx[i] == f->seen_a || idx[i] == f->seen_b) flags[idx[i]] |= XSL_SCAN_SEEN;
    }
    return 1;
}

int main(void)
{
    unsigned char flags[XSL_SCAN_MAX_INDEX + 1] = {0};
    XslScanCursors c;
    Fixture f = {.seen_a = 4, .seen_b = 5};
    flags[0] = XSL_SCAN_PRESENT;
    assert(xsl_wallet_scan_indices(flags, 3, derive, &f, &c));
    assert(f.calls == 2 && c.highest_used == 5 && c.receive == 6 && c.change == 7);
    assert(flags[10] && flags[11] && !flags[12]);
    assert(xsl_wallet_scan_indices(flags, 3, derive, &f, &c));
    assert(f.calls == 2 && c.highest_used == 5);

    memset(flags, 0, sizeof flags);
    f = (Fixture){.seen_a = 42, .seen_b = 43};
    flags[8] = XSL_SCAN_PRESENT;
    assert(xsl_wallet_scan_indices(flags, 0, derive, &f, &c));
    assert(f.calls == 1 && c.highest_used == -1 && c.receive == 2 && c.change == 1);
    assert(flags[0] && flags[6] && !flags[1] && !flags[10]);
    assert(!xsl_wallet_scan_indices(flags, XSL_SCAN_MAX_GAP + 1, derive, &f, &c));

    memset(flags, 0, sizeof flags);
    f = (Fixture){.fail = 1};
    assert(!xsl_wallet_scan_indices(flags, 1, derive, &f, &c));
    assert(f.calls == 1 && !flags[0] && !flags[1]);

    memset(flags, XSL_SCAN_PRESENT, sizeof flags);
    flags[XSL_SCAN_MAX_INDEX] |= XSL_SCAN_SEEN;
    f = (Fixture){0};
    assert(!xsl_wallet_scan_indices(flags, 1, derive, &f, &c));
    assert(f.calls == 0);
    assert(xsl_wallet_scan_indices(flags, 0, derive, &f, &c));
    assert(c.highest_used == XSL_SCAN_MAX_INDEX && c.change == XSL_SCAN_MAX_INDEX + 2);
    return 0;
}
