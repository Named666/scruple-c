#include "camera_jpeg.h"
#include "cosign_scan.h"
#include "qrcodegen.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <gdk-pixbuf/gdk-pixbuf.h>

enum { EDGE = 1104, MODULE = 6 };
static uint8_t luma[EDGE*EDGE];

static void run(ScrupleCosignScanner *scanner, const char *text, size_t n)
{
    uint8_t scratch[qrcodegen_BUFFER_LEN_MAX], qr[qrcodegen_BUFFER_LEN_MAX];
    assert(n <= sizeof scratch);
    memcpy(scratch,text,n);
    assert(qrcodegen_encodeBinary(scratch,n,qr,qrcodegen_Ecc_LOW,1,40,qrcodegen_Mask_AUTO,false));
    const int modules = qrcodegen_getSize(qr);
    GdkPixbuf *p = gdk_pixbuf_new(GDK_COLORSPACE_RGB,FALSE,8,EDGE,EDGE);
    assert(p);
    gdk_pixbuf_fill(p,0xffffffffu);
    guchar *pixels = gdk_pixbuf_get_pixels(p);
    const int pitch = gdk_pixbuf_get_rowstride(p);
    const int pad = (EDGE-modules*MODULE)/2;
    assert(pad >= 4*MODULE);
    for (int y=0; y<modules; ++y)
        for (int x=0; x<modules; ++x)
            if (qrcodegen_getModule(qr,x,y))
                for (int row=0; row<MODULE; ++row)
                    memset(pixels+(pad+y*MODULE+row)*pitch+(pad+x*MODULE)*3,0,MODULE*3);
    gchar *jpeg = NULL;
    gsize size = 0;
    assert(gdk_pixbuf_save_to_buffer(p,&jpeg,&size,"jpeg",NULL,"quality","83",NULL));
    g_object_unref(p);
    memset(luma, 47, sizeof luma);
    assert(!scruple_camera_jpeg_gray((const uint8_t *)jpeg,size-2,EDGE,EDGE,luma,sizeof luma));
    assert(!scruple_camera_jpeg_gray((const uint8_t *)jpeg,size,EDGE-1,EDGE,luma,sizeof luma));
    assert(!scruple_camera_jpeg_gray((const uint8_t *)jpeg,size,EDGE,EDGE,luma,sizeof luma-1));
    for (size_t i=0; i<sizeof luma; ++i) assert(luma[i] == 47);
    assert(scruple_camera_jpeg_gray((const uint8_t *)jpeg,size,EDGE,EDGE,luma,sizeof luma));
    char decoded[SCRUPLE_SCAN_QR_MAX+1];
    assert(scruple_cosign_scan_gray(scanner,luma,sizeof luma,EDGE,EDGE,EDGE,decoded)==SCRUPLE_SCAN_FOUND);
    assert(!strcmp(decoded,text));
    g_free(jpeg);
}

int main(void)
{
    ScrupleCosignScanner *scanner = scruple_cosign_scanner_new();
    assert(scanner);
    char line[524288];
    unsigned count = 0;
    while (fgets(line,sizeof line,stdin)) {
        size_t n = strlen(line);
        assert(n && line[n-1] == '\n');
        line[--n] = 0;
        if (n <= SCRUPLE_SCAN_QR_MAX && !strncmp(line,"xslms1:p:",9)) {
            run(scanner,line,n);
            ++count;
        }
    }
    assert(!ferror(stdin) && count == 24);
    scruple_cosign_scanner_free(scanner);
    puts("Decoded 24 Rust v0.0.7 QR requests through bounded real JPEG frames; malformed lengths and dimensions stayed inert.");
    return 0;
}
