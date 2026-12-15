#define _POSIX_C_SOURCE 200809L
#include "camera_v4l2.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <linux/videodev2.h>
#include <sys/mman.h>
#include <sys/stat.h>

enum { FD = 100, W = 24, H = 22, PITCH = W*2+4, SIZE = PITCH*H };
static unsigned opened, closed, mapped, unmapped, queued, started, stopped;
static int fail_map, fail_stream, fail_requeue, bad_caps, action, gray, jpeg_calls;
static unsigned char data[2][SIZE];

int __wrap_open(const char *path, int flags, ...)
{
    assert(!strcmp(path, "/dev/video7"));
    assert(flags == (O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
    ++opened;
    return FD;
}

int __wrap_fstat(int fd, struct stat *st)
{
    assert(fd == FD);
    st->st_mode = S_IFCHR;
    return 0;
}

int __wrap_close(int fd)
{
    assert(fd == FD);
    ++closed;
    return 0;
}

void *__wrap_mmap(void *addr, size_t n, int prot, int flags, int fd, off_t off)
{
    assert(!addr && n == SIZE && prot == (PROT_READ | PROT_WRITE) &&
        flags == MAP_SHARED && fd == FD && (off == 0 || off == SIZE));
    if (fail_map && off == SIZE) { errno = ENOMEM; return MAP_FAILED; }
    ++mapped;
    return data[off == SIZE];
}

int __wrap_munmap(void *addr, size_t n)
{
    assert((addr == data[0] || addr == data[1]) && n == SIZE);
    ++unmapped;
    return 0;
}

int __wrap_ioctl(int fd, unsigned long command, ...)
{
    assert(fd == FD);
    va_list args;
    va_start(args, command);
    void *arg = va_arg(args, void *);
    va_end(args);
    switch (command) {
    case VIDIOC_QUERYCAP: {
        struct v4l2_capability *p = arg;
        p->capabilities = V4L2_CAP_DEVICE_CAPS | V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;
        p->device_caps = bad_caps ? V4L2_CAP_STREAMING :
            V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;
        return 0;
    }
    case VIDIOC_S_FMT: {
        struct v4l2_format *p = arg;
        assert(p->type == V4L2_BUF_TYPE_VIDEO_CAPTURE);
        p->fmt.pix.width = W;
        p->fmt.pix.height = H;
        p->fmt.pix.bytesperline = PITCH;
        if (gray == 2) assert(p->fmt.pix.pixelformat == V4L2_PIX_FMT_MJPEG);
        p->fmt.pix.pixelformat = gray == 2 ? V4L2_PIX_FMT_MJPEG : gray ? V4L2_PIX_FMT_GREY : V4L2_PIX_FMT_YUYV;
        return 0;
    }
    case VIDIOC_REQBUFS: {
        struct v4l2_requestbuffers *p = arg;
        assert(p->count == 4 && p->type == V4L2_BUF_TYPE_VIDEO_CAPTURE &&
               p->memory == V4L2_MEMORY_MMAP);
        p->count = 2;
        return 0;
    }
    case VIDIOC_QUERYBUF: {
        struct v4l2_buffer *p = arg;
        assert(p->index < 2);
        p->m.offset = p->index * SIZE;
        p->length = SIZE;
        return 0;
    }
    case VIDIOC_QBUF: {
        struct v4l2_buffer *p = arg;
        assert(p->index < 2 && p->bytesused == 0);
        if (fail_requeue) { errno = EIO; return -1; }
        ++queued;
        return 0;
    }
    case VIDIOC_STREAMON:
        assert(*(enum v4l2_buf_type *)arg == V4L2_BUF_TYPE_VIDEO_CAPTURE);
        if (fail_stream) { errno = EBUSY; return -1; }
        ++started;
        return 0;
    case VIDIOC_STREAMOFF:
        assert(*(enum v4l2_buf_type *)arg == V4L2_BUF_TYPE_VIDEO_CAPTURE);
        ++stopped;
        return 0;
    case VIDIOC_DQBUF: {
        struct v4l2_buffer *p = arg;
        if (action == 0) { errno = EAGAIN; return -1; }
        if (action == 6) { errno = ENODEV; return -1; }
        p->index = action == 5 ? 2 : 1;
        p->bytesused = action == 2 ? SIZE-1 : action == 3 ? SIZE+1 : gray == 2 ? 20 : SIZE;
        p->flags = action == 4 ? V4L2_BUF_FLAG_ERROR : 0;
        return 0;
    }
    default:
        assert(0);
        return -1;
    }
}

static void write_fixture(int as_gray)
{
    memset(data, 255, sizeof data);
    for (size_t y = 0; y < H; ++y)
        for (size_t x = 0; x < W; ++x)
            data[1][y*PITCH+x*(as_gray ? 1 : 2)] = (uint8_t)(x+y);
}

static int fake_jpeg(const uint8_t *src, size_t size, size_t w, size_t h,
    uint8_t *out, size_t capacity)
{
    ++jpeg_calls;
    assert(src == data[1] && w == W && h == H && capacity == W*H);
    if (size != 20) return 0;
    memset(out, 192, capacity);
    return 1;
}

int main(void)
{
    assert(!scruple_camera_open(256, NULL) && errno == EINVAL && !opened);
    bad_caps = 1;
    assert(!scruple_camera_open(7, NULL) && errno == ENOTSUP && opened == 1 && closed == 1);
    bad_caps = 0;
    fail_map = 1;
    assert(!scruple_camera_open(7, NULL) && errno == ENOMEM && opened == 2 && closed == 2);
    assert(mapped == 1 && unmapped == 1 && started == 0 && stopped == 0);
    fail_map = 0;
    fail_stream = 1;
    assert(!scruple_camera_open(7, NULL) && errno == EBUSY && opened == 3 && closed == 3);
    assert(mapped == 3 && unmapped == 3 && started == 0 && stopped == 0);
    fail_stream = 0;
    for (gray = 0; gray <= 1; ++gray) {
        write_fixture(gray);
        ScrupleCamera *c = scruple_camera_open(7, NULL);
        assert(c);
        const uint8_t *pixels = NULL;
        size_t w = 1, h = 1;
        const unsigned before = queued;
        action = 0;
        assert(scruple_camera_read(c, &pixels, &w, &h) == SCRUPLE_CAMERA_AGAIN);
        assert(!pixels && w == 1 && h == 1 && queued == before);
        for (action = 2; action <= 4; ++action)
            assert(scruple_camera_read(c, &pixels, &w, &h) == SCRUPLE_CAMERA_AGAIN);
        assert(!pixels && w == 1 && h == 1 && queued == before+3);
        action = 1;
        assert(scruple_camera_read(c, &pixels, &w, &h) == SCRUPLE_CAMERA_FRAME);
        assert(w == W && h == H && queued == before+4);
        for (size_t y = 0; y < h; ++y)
            for (size_t x = 0; x < w; ++x)
                assert(pixels[y*w+x] == x+y);
        action = 5;
        assert(scruple_camera_read(c, &pixels, &w, &h) == SCRUPLE_CAMERA_FAILED);
        action = 6;
        assert(scruple_camera_read(c, &pixels, &w, &h) == SCRUPLE_CAMERA_FAILED);
        action = 1;
        fail_requeue = 1;
        assert(scruple_camera_read(c, &pixels, &w, &h) == SCRUPLE_CAMERA_FAILED);
        assert(queued == before+4);
        fail_requeue = 0;
        scruple_camera_close(c);
    }
    assert(started == 2 && stopped == 2 && opened == 5 && closed == 5);
    assert(mapped == 7 && unmapped == 7);
    ScrupleCamera *c = scruple_camera_open(7, fake_jpeg);
    assert(c);
    const uint8_t *pixels = NULL;
    size_t w = 1, h = 1;
    action = 2;
    assert(scruple_camera_read(c,&pixels,&w,&h) == SCRUPLE_CAMERA_AGAIN && jpeg_calls == 1);
    action = 3;
    assert(scruple_camera_read(c,&pixels,&w,&h) == SCRUPLE_CAMERA_AGAIN && jpeg_calls == 1);
    action = 1;
    assert(scruple_camera_read(c,&pixels,&w,&h) == SCRUPLE_CAMERA_FRAME &&
           jpeg_calls == 2 && pixels && pixels[0] == 192 && w == W && h == H);
    scruple_camera_close(c);
    assert(started == 3 && stopped == 3 && opened == 6 && closed == 6);
    assert(mapped == 9 && unmapped == 9);
    puts("Mocked Linux camera: pitched luma, nonblocking reads, bad frames, and bounded stream cleanup.");
    return 0;
}
