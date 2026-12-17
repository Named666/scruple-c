#ifndef SCRUPLE_GUI_COSIGN_SCAN_H
#define SCRUPLE_GUI_COSIGN_SCAN_H

#include <stddef.h>
#include <stdint.h>

enum { SCRUPLE_SCAN_QR_MAX = 2953 };

typedef struct ScrupleCosignScanner ScrupleCosignScanner;
typedef enum {
    SCRUPLE_SCAN_NONE, SCRUPLE_SCAN_FOUND, SCRUPLE_SCAN_AMBIGUOUS,
    SCRUPLE_SCAN_INVALID, SCRUPLE_SCAN_RESOURCE
} ScrupleCosignScanStatus;

ScrupleCosignScanner *scruple_cosign_scanner_new(void);
void scruple_cosign_scanner_free(ScrupleCosignScanner *);

/* Scan a bounded grayscale frame for a cosign request, response or animated frame.
 * This recognizes text only. The caller must reassemble, decode, and verify
 * it before treating it as a request. This has no device, wallet or network
 * access. With FOUND, out receives one NUL-terminated code; otherwise it
 * is untouched. The scanner belongs to one worker at a time. */
ScrupleCosignScanStatus scruple_cosign_scan_gray(ScrupleCosignScanner *,
    const uint8_t *pixels, size_t length, size_t width, size_t height, size_t stride,
    char out[static SCRUPLE_SCAN_QR_MAX + 1]);

#endif
