#include "camera_luma.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t gray[] = {1,2,3,4,255,255, 5,6,7,8,255,255};
    const uint8_t yuyv[] = {1,11,2,13,3,15,4,17,255,255,
                           5,21,6,23,7,25,8,27,255,255};
    const uint8_t want[] = {1,2,3,4,5,6,7,8};
    uint8_t result[9] = {0};
    assert(scruple_camera_luma(SCRUPLE_CAMERA_GRAY8, gray, sizeof gray, 4, 2, 6,
        result, sizeof result));
    assert(!memcmp(result, want, sizeof want) && !result[8]);
    memset(result, 0, sizeof result);
    assert(scruple_camera_luma(SCRUPLE_CAMERA_YUYV422, yuyv, sizeof yuyv, 4, 2, 10,
        result, sizeof result));
    assert(!memcmp(result, want, sizeof want) && !result[8]);
    assert(!scruple_camera_luma(SCRUPLE_CAMERA_YUYV422, yuyv, sizeof yuyv, 3, 2, 10,
        result, sizeof result));
    assert(!scruple_camera_luma(SCRUPLE_CAMERA_YUYV422, yuyv, sizeof yuyv-1, 4, 2, 10,
        result, sizeof result));
    assert(!scruple_camera_luma(SCRUPLE_CAMERA_GRAY8, gray, sizeof gray, 4, 2, 3,
        result, sizeof result));
    assert(!scruple_camera_luma(SCRUPLE_CAMERA_GRAY8, gray, sizeof gray, 4, 2, SIZE_MAX,
        result, sizeof result));
    assert(!scruple_camera_luma(SCRUPLE_CAMERA_GRAY8, gray, sizeof gray, 4, 2, 6,
        result, sizeof want-1));
    assert(!scruple_camera_luma((ScrupleCameraPixels)20, gray, sizeof gray, 4, 2, 6,
        result, sizeof result));
    assert(!memcmp(result, want, sizeof want) && !result[8]);
    puts("V4L2 luma: GREY and YUYV pitch, bounds, and unchanged output on rejection.");
    return 0;
}
