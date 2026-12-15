#ifndef SCRUPLE_GUI_CAMERA_JPEG_H
#define SCRUPLE_GUI_CAMERA_JPEG_H

#include <stddef.h>
#include <stdint.h>

/* Decode one bounded, complete JPEG frame of the negotiated dimensions.
 * Returns 0 for malformed or unsupported frames without modifying out. */
int scruple_camera_jpeg_gray(const uint8_t *, size_t, size_t width, size_t height,
    uint8_t *out, size_t out_size);

#endif
