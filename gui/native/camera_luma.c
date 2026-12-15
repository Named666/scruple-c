#include "camera_luma.h"

#include <string.h>

int scruple_camera_luma(ScrupleCameraPixels format, const uint8_t *src,
    size_t src_size, size_t width, size_t height, size_t stride,
    uint8_t *out, size_t out_size)
{
    enum { MAX_AXIS = 1920, MAX_PIXELS = 1920 * 1080 };
    if (!src || !out || !width || width > MAX_AXIS || !height || height > MAX_AXIS ||
        width * height > MAX_PIXELS || out_size < width * height)
        return 0;
    size_t row;
    switch (format) {
    case SCRUPLE_CAMERA_GRAY8:
        row = width;
        break;
    case SCRUPLE_CAMERA_YUYV422:
        if (width % 2) return 0;
        row = width * 2;
        break;
    default:
        return 0;
    }
    if (stride < row || src_size / stride < height) return 0;
    for (size_t y = 0; y < height; ++y) {
        const uint8_t *line = src + y * stride;
        uint8_t *dst = out + y * width;
        if (format == SCRUPLE_CAMERA_GRAY8) {
            memcpy(dst, line, width);
        } else {
            for (size_t x = 0; x < width; ++x)
                dst[x] = line[x * 2];
        }
    }
    return 1;
}
