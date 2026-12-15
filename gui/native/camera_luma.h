#ifndef SCRUPLE_GUI_CAMERA_LUMA_H
#define SCRUPLE_GUI_CAMERA_LUMA_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    SCRUPLE_CAMERA_GRAY8,
    SCRUPLE_CAMERA_YUYV422
} ScrupleCameraPixels;

/* Convert a complete pitched V4L2 frame to a tightly packed Y800 image.
 * Source and destination must not overlap. Rejected frames never write out. */
int scruple_camera_luma(ScrupleCameraPixels format, const uint8_t *src,
    size_t src_size, size_t width, size_t height, size_t stride,
    uint8_t *out, size_t out_size);

#endif
