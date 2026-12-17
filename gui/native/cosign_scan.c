#include "cosign_scan.h"

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

/* Linux libzbar.so.0 C ABI. Load only on scanner creation so a normal
 * desktop build needs neither ZBar headers nor its runtime. The API is
 * documented at https://zbar.sourceforge.net/api/zbar_8h.html. */
typedef struct zbar_image_scanner_s Scanner;
typedef struct zbar_image_s Image;
typedef struct zbar_symbol_s Symbol;
enum { ZBAR_ENABLE = 0, ZBAR_ALL = 0, ZBAR_QR = 64 };

struct ScrupleCosignScanner {
    void *library;
    Scanner *instance;
    Scanner *(*create)(void);
    void (*destroy)(Scanner *);
    int (*config)(Scanner *, unsigned, unsigned, int);
    Image *(*image)(void);
    void (*release)(Image *);
    void (*format)(Image *, unsigned long);
    void (*size)(Image *, unsigned, unsigned);
    void (*data)(Image *, const void *, unsigned long, void (*)(Image *));
    int (*scan)(Scanner *, Image *);
    const Symbol *(*first)(const Image *);
    const Symbol *(*next)(const Symbol *);
    unsigned (*type)(const Symbol *);
    const char *(*payload)(const Symbol *);
    unsigned (*length)(const Symbol *);
};

ScrupleCosignScanner *scruple_cosign_scanner_new(void)
{
    ScrupleCosignScanner *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->library = dlopen("libzbar.so.0", RTLD_LOCAL | RTLD_NOW);
    if (!s->library) goto fail;
    /* POSIX guarantees that dlsym can return a callable pointer. Transfer
     * its representation without an ISO C object-to-function cast. */
#define LOAD(member, name) do { \
    void *symbol = dlsym(s->library, "zbar_" #name); \
    if (!symbol || sizeof s->member != sizeof symbol) goto fail; \
    memcpy(&s->member, &symbol, sizeof s->member); \
} while (0)
    LOAD(create, image_scanner_create);
    LOAD(destroy, image_scanner_destroy);
    LOAD(config, image_scanner_set_config);
    LOAD(image, image_create);
    LOAD(release, image_destroy);
    LOAD(format, image_set_format);
    LOAD(size, image_set_size);
    LOAD(data, image_set_data);
    LOAD(scan, scan_image);
    LOAD(first, image_first_symbol);
    LOAD(next, symbol_next);
    LOAD(type, symbol_get_type);
    LOAD(payload, symbol_get_data);
    LOAD(length, symbol_get_data_length);
#undef LOAD
    s->instance = s->create();
    if (!s->instance || s->config(s->instance, ZBAR_ALL, ZBAR_ENABLE, 0) ||
        s->config(s->instance, ZBAR_QR, ZBAR_ENABLE, 1)) goto fail;
    return s;
fail:
    scruple_cosign_scanner_free(s);
    return NULL;
}

void scruple_cosign_scanner_free(ScrupleCosignScanner *s)
{
    if (!s) return;
    if (s->instance) s->destroy(s->instance);
    if (s->library) dlclose(s->library);
    free(s);
}

static unsigned ascii_lower(unsigned c)
{
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int cosign_payload(const char *data, size_t n)
{
    static const char header[] = "xslms1:";
    if (!data || n <= 9 || n > SCRUPLE_SCAN_QR_MAX) return 0;
    for (size_t i = 0; i < sizeof header - 1; ++i)
        if (ascii_lower((unsigned char)data[i]) != (unsigned char)header[i]) return 0;
    const unsigned kind = ascii_lower((unsigned char)data[7]);
    if ((kind != 'p' && kind != 'r' && kind != 'c') || data[8] != ':') return 0;
    for (size_t i = 9; i < n; ++i) {
        const unsigned c = (unsigned char)data[i], lower = ascii_lower(c);
        if ((c >= '0' && c <= '9') || (lower >= 'a' && lower <= 'z') ||
            c == '-' || c == '_') continue;
        if (kind == 'c' && (c == '/' || c == ':')) continue;
        return 0;
    }
    return 1;
}

ScrupleCosignScanStatus scruple_cosign_scan_gray(ScrupleCosignScanner *s,
    const uint8_t *pixels, size_t length, size_t width, size_t height, size_t stride,
    char out[static SCRUPLE_SCAN_QR_MAX + 1])
{
    enum { MAX_AXIS = 1920, MAX_PIXELS = 1920 * 1080 };
    if (!s || !pixels || width < 21 || height < 21 || width > MAX_AXIS ||
        height > MAX_AXIS || width * height > MAX_PIXELS || stride < width ||
        length < width || (length - width) / stride < height - 1)
        return SCRUPLE_SCAN_INVALID;

    Image *image = s->image();
    if (!image) return SCRUPLE_SCAN_RESOURCE;
    uint8_t *packed = NULL;
    if (stride != width) {
        packed = malloc(width * height);
        if (!packed) {
            s->release(image);
            return SCRUPLE_SCAN_RESOURCE;
        }
        for (size_t y = 0; y < height; ++y)
            memcpy(packed + y * width, pixels + y * stride, width);
        pixels = packed;
    }
    s->format(image, 0x30303859UL); /* Y800 fourcc */
    s->size(image, (unsigned)width, (unsigned)height);
    s->data(image, pixels, (unsigned long)(width * height), NULL);
    ScrupleCosignScanStatus status = SCRUPLE_SCAN_NONE;
    const char *found = NULL;
    size_t found_n = 0;
    int scanned = s->scan(s->instance, image);
    if (scanned < 0) status = SCRUPLE_SCAN_RESOURCE;
    if (scanned > 0) for (const Symbol *sym = s->first(image); sym; sym = s->next(sym)) {
        if (s->type(sym) != ZBAR_QR) continue;
        const char *payload = s->payload(sym);
        const size_t n = s->length(sym);
        if (!cosign_payload(payload, n)) continue;
        if (found && (found_n != n || memcmp(found, payload, n))) {
            status = SCRUPLE_SCAN_AMBIGUOUS;
            break;
        }
        found = payload;
        found_n = n;
        status = SCRUPLE_SCAN_FOUND;
    }
    if (status == SCRUPLE_SCAN_FOUND) {
        memcpy(out, found, found_n);
        out[found_n] = 0;
    }
    s->release(image);
    free(packed);
    return status;
}
