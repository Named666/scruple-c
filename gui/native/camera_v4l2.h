#ifndef SCRUPLE_GUI_CAMERA_V4L2_H
#define SCRUPLE_GUI_CAMERA_V4L2_H

#include <stddef.h>
#include <stdint.h>

typedef struct ScrupleCamera ScrupleCamera;
typedef enum {
    SCRUPLE_CAMERA_AGAIN, SCRUPLE_CAMERA_FRAME, SCRUPLE_CAMERA_FAILED
} ScrupleCameraRead;

/* Explicitly start a Linux video device. No camera is opened by discovery,
 * no filesystem output, and no display or network action. */
typedef int (*ScrupleCameraJpeg)(const uint8_t *, size_t, size_t width, size_t height,
    uint8_t *out, size_t out_size);
ScrupleCamera *scruple_camera_open(unsigned index, ScrupleCameraJpeg);
void scruple_camera_close(ScrupleCamera *);

/* Single nonblocking attempt. Returned luma is owned by the camera until
 * the next call or close. Other results do not change the caller's outputs.
 * On FAILED, the caller must close and may open a new stream. */
ScrupleCameraRead scruple_camera_read(ScrupleCamera *, const uint8_t **luma,
    size_t *width, size_t *height);

#endif
