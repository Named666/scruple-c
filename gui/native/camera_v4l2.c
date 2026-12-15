#define _POSIX_C_SOURCE 200809L
#include "camera_v4l2.h"
#include "camera_luma.h"

#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <linux/videodev2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

enum { CAMERA_BUFFERS = 4, MAX_MAPPED_BUFFER = 16 * 1024 * 1024 };

struct ScrupleCamera {
    int fd, streaming;
    struct { void *address; size_t length; } buffers[CAMERA_BUFFERS];
    unsigned count;
    uint8_t *gray;
    size_t width, height, stride;
    ScrupleCameraPixels format;
    ScrupleCameraJpeg jpeg;
    int mjpeg;
};

static int camera_ioctl(int fd, unsigned long command, void *arg)
{
    int rc;
    do { rc = ioctl(fd, command, arg); } while (rc < 0 && errno == EINTR);
    return rc;
}

void scruple_camera_close(ScrupleCamera *c)
{
    if (!c) return;
    if (c->streaming) {
        enum v4l2_buf_type type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        (void)camera_ioctl(c->fd, VIDIOC_STREAMOFF, &type);
    }
    for (unsigned i = 0; i < c->count; ++i)
        (void)munmap(c->buffers[i].address, c->buffers[i].length);
    if (c->fd >= 0) (void)close(c->fd);
    free(c->gray);
    free(c);
}

static int choose_format(ScrupleCamera *c)
{
    static const struct { uint32_t code, w, h; } choices[] = {
        {V4L2_PIX_FMT_MJPEG, 1920, 1080}, {V4L2_PIX_FMT_MJPEG, 1280, 720},
        {V4L2_PIX_FMT_YUYV, 1280, 720}, {V4L2_PIX_FMT_MJPEG, 640, 480},
        {V4L2_PIX_FMT_YUYV, 640, 480}, {V4L2_PIX_FMT_GREY, 640, 360}
    };
    for (size_t i = 0; i < sizeof choices / sizeof *choices; ++i) {
        if (!c->jpeg && choices[i].code == V4L2_PIX_FMT_MJPEG) continue;
        struct v4l2_format fmt = {0};
        fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        fmt.fmt.pix.width = choices[i].w;
        fmt.fmt.pix.height = choices[i].h;
        fmt.fmt.pix.pixelformat = choices[i].code;
        fmt.fmt.pix.field = V4L2_FIELD_ANY;
        if (camera_ioctl(c->fd, VIDIOC_S_FMT, &fmt) < 0) continue;
        const struct v4l2_pix_format *p = &fmt.fmt.pix;
        const size_t w = p->width, h = p->height;
        if (w < 21 || h < 21 || w > 1920 || h > 1920 || w * h > 1920u * 1080u)
            continue;
        if (p->pixelformat == V4L2_PIX_FMT_MJPEG && c->jpeg) {
            c->width = w;
            c->height = h;
            c->mjpeg = 1;
            return 1;
        }
        size_t row = w;
        if (p->pixelformat == V4L2_PIX_FMT_YUYV && !(w % 2)) {
            c->format = SCRUPLE_CAMERA_YUYV422;
            row *= 2;
        } else if (p->pixelformat == V4L2_PIX_FMT_GREY) {
            c->format = SCRUPLE_CAMERA_GRAY8;
        } else continue;
        const size_t stride = p->bytesperline ? p->bytesperline : row;
        if (stride < row || stride > MAX_MAPPED_BUFFER / h) continue;
        c->width = w;
        c->height = h;
        c->stride = stride;
        return 1;
    }
    errno = ENOTSUP;
    return 0;
}

static struct v4l2_buffer camera_buffer(unsigned index)
{
    struct v4l2_buffer b = {0};
    b.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    b.memory = V4L2_MEMORY_MMAP;
    b.index = index;
    return b;
}

ScrupleCamera *scruple_camera_open(unsigned index, ScrupleCameraJpeg jpeg)
{
    char path[32];
    if (index > 255) { errno = EINVAL; return NULL; }
    (void)snprintf(path, sizeof path, "/dev/video%u", index);
    ScrupleCamera *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->jpeg = jpeg;
    c->fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (c->fd < 0) goto fail;
    struct stat st;
    if (fstat(c->fd, &st) < 0) goto fail;
    if (!S_ISCHR(st.st_mode)) { errno = ENOTTY; goto fail; }
    struct v4l2_capability info = {0};
    if (camera_ioctl(c->fd, VIDIOC_QUERYCAP, &info) < 0) goto fail;
    const uint32_t caps = (info.capabilities & V4L2_CAP_DEVICE_CAPS)
                              ? info.device_caps : info.capabilities;
    const uint32_t required = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;
    if ((caps & required) != required) { errno = ENOTSUP; goto fail; }
    if (!choose_format(c)) goto fail;
    c->gray = malloc(c->width * c->height);
    if (!c->gray) goto fail;
    struct v4l2_requestbuffers req = {0};
    req.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    req.memory = V4L2_MEMORY_MMAP;
    req.count = CAMERA_BUFFERS;
    if (camera_ioctl(c->fd, VIDIOC_REQBUFS, &req) < 0) goto fail;
    if (!req.count || req.count > CAMERA_BUFFERS) { errno = ENOTSUP; goto fail; }
    for (unsigned i = 0; i < req.count; ++i) {
        struct v4l2_buffer b = camera_buffer(i);
        if (camera_ioctl(c->fd, VIDIOC_QUERYBUF, &b) < 0) goto fail;
        if (b.index != i || !b.length || (!c->mjpeg && b.length < c->stride * c->height) ||
            b.length > MAX_MAPPED_BUFFER) { errno = EIO; goto fail; }
        void *address = mmap(NULL, b.length, PROT_READ | PROT_WRITE, MAP_SHARED, c->fd, b.m.offset);
        if (address == MAP_FAILED) goto fail;
        c->buffers[i].address = address;
        c->buffers[i].length = b.length;
        ++c->count;
        b = camera_buffer(i);
        if (camera_ioctl(c->fd, VIDIOC_QBUF, &b) < 0) goto fail;
    }
    enum v4l2_buf_type type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (camera_ioctl(c->fd, VIDIOC_STREAMON, &type) < 0) goto fail;
    c->streaming = 1;
    return c;
fail: {
        const int saved = errno;
        scruple_camera_close(c);
        errno = saved;
        return NULL;
    }
}

ScrupleCameraRead scruple_camera_read(ScrupleCamera *c, const uint8_t **luma,
    size_t *width, size_t *height)
{
    if (!c || !luma || !width || !height) return SCRUPLE_CAMERA_FAILED;
    struct v4l2_buffer b = camera_buffer(0);
    if (camera_ioctl(c->fd, VIDIOC_DQBUF, &b) < 0)
        return errno == EAGAIN ? SCRUPLE_CAMERA_AGAIN : SCRUPLE_CAMERA_FAILED;
    if (b.index >= c->count) return SCRUPLE_CAMERA_FAILED;
    const int valid = !(b.flags & V4L2_BUF_FLAG_ERROR) &&
        b.bytesused <= c->buffers[b.index].length &&
        (c->mjpeg
         ? c->jpeg(c->buffers[b.index].address, b.bytesused, c->width, c->height,
                   c->gray, c->width * c->height)
         : scruple_camera_luma(c->format, c->buffers[b.index].address, b.bytesused,
             c->width, c->height, c->stride, c->gray, c->width * c->height));
    b = camera_buffer(b.index);
    if (camera_ioctl(c->fd, VIDIOC_QBUF, &b) < 0) return SCRUPLE_CAMERA_FAILED;
    if (!valid) return SCRUPLE_CAMERA_AGAIN;
    *luma = c->gray;
    *width = c->width;
    *height = c->height;
    return SCRUPLE_CAMERA_FRAME;
}
