#ifndef XSL_WALLET_SCAN_H
#define XSL_WALLET_SCAN_H

#include <stddef.h>
#include <stdint.h>

enum { XSL_SCAN_MAX_INDEX = 8191, XSL_SCAN_MAX_GAP = 1024 };

typedef struct {
    /* derivation index; -1 when no used HD address was found */
    int highest_used;
    uint32_t receive, change;
} XslScanCursors;

enum { XSL_SCAN_PRESENT = 1, XSL_SCAN_SEEN = 2 };

/* Expand the receive (even) and change (odd) chains against one shared
 * index map. The callback fills newly planned entries, including seen
 * bits, before either chain's streak advances. */
typedef int (*XslScanBatch)(void *, const uint32_t *, size_t, unsigned char *);
int xsl_wallet_scan_indices(unsigned char index[static XSL_SCAN_MAX_INDEX + 1],
                            uint32_t gap, XslScanBatch, void *, XslScanCursors *);
#endif
