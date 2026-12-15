#include "camera_jpeg.h"

#include <gdk-pixbuf/gdk-pixbuf.h>

enum { MAX_JPEG = 8*1024*1024, MAX_AXIS = 1920, MAX_PIXELS = 1920*1080 };

static unsigned big16(const uint8_t *p)
{
    return (unsigned)p[0]*256u + p[1];
}

/* Check the SOF before invoking the decoder, which is allowed to allocate
 * during header processing. Accept baseline, extended and progressive JPEG. */
static int bounded_header(const uint8_t *p, size_t n, size_t width, size_t height)
{
    if (n < 8 || p[0] != 0xff || p[1] != 0xd8) return 0;
    while (n > 2 && p[n-1] == 0) --n;
    if (n < 8 || p[n-2] != 0xff || p[n-1] != 0xd9) return 0;
    size_t pos = 2;
    int have_frame = 0;
    while (pos < n-2) {
        if (p[pos++] != 0xff) return 0;
        while (pos < n-2 && p[pos] == 0xff) ++pos;
        if (pos >= n-4) return 0;
        const unsigned marker = p[pos++];
        if (marker < 0xc0u || (marker >= 0xd0u && marker <= 0xd9u)) return 0;
        const size_t bytes = big16(p+pos);
        if (bytes < 2 || bytes > n-2-pos) return 0;
        if (marker == 0xdau) return have_frame;
        if (marker >= 0xc0u && marker <= 0xcfu && marker != 0xc4u &&
            marker != 0xc8u && marker != 0xccu) {
            if (have_frame || marker > 0xc2u || bytes < 8 || p[pos+2] != 8 ||
                big16(p+pos+3) != height || big16(p+pos+5) != width) return 0;
            const unsigned components = p[pos+7];
            if ((components != 1 && components != 3) || bytes != 8 + 3*components) return 0;
            have_frame = 1;
        }
        pos += bytes;
    }
    return 0;
}

int scruple_camera_jpeg_gray(const uint8_t *src, size_t size, size_t w, size_t h,
    uint8_t *out, size_t out_size)
{
    if (!src || !out || !w || !h || w > MAX_AXIS || h > MAX_AXIS ||
        w*h > MAX_PIXELS || size > MAX_JPEG || out_size < w*h ||
        !bounded_header(src, size, w, h)) return 0;
    GdkPixbufLoader *loader = gdk_pixbuf_loader_new_with_type("jpeg", NULL);
    if (!loader) return 0;
    const gboolean written = gdk_pixbuf_loader_write(loader, src, size, NULL);
    const gboolean closed = gdk_pixbuf_loader_close(loader, NULL);
    GdkPixbuf *pixbuf = written && closed ? gdk_pixbuf_loader_get_pixbuf(loader) : NULL;
    int valid = 0;
    if (pixbuf && gdk_pixbuf_get_width(pixbuf) == (int)w &&
        gdk_pixbuf_get_height(pixbuf) == (int)h &&
        gdk_pixbuf_get_colorspace(pixbuf) == GDK_COLORSPACE_RGB &&
        gdk_pixbuf_get_bits_per_sample(pixbuf) == 8 &&
        gdk_pixbuf_get_n_channels(pixbuf) == 3) {
        const uint8_t *pixels = gdk_pixbuf_read_pixels(pixbuf);
        const int pitch = gdk_pixbuf_get_rowstride(pixbuf);
        if (pixels && pitch >= (int)(3*w)) {
            for (size_t y = 0; y < h; ++y) {
                const uint8_t *row = pixels + y*(size_t)pitch;
                for (size_t x = 0; x < w; ++x)
                    out[y*w+x] = (uint8_t)((77u*row[3*x]+150u*row[3*x+1]+29u*row[3*x+2]) >> 8);
            }
            valid = 1;
        }
    }
    g_object_unref(loader);
    return valid;
}
