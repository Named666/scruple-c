#include "cosign_scan.h"
#include "qrcodegen.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { WIDTH = 680, HEIGHT = 350, STRIDE = WIDTH + 7, CELL = 6, BORDER = 4 };
static uint8_t pixels[STRIDE * HEIGHT];

static void draw(uint8_t *image, size_t width, size_t height, size_t stride,
    const void *data, size_t size, int ox, int oy, int mirror, int cell)
{
    uint8_t work[qrcodegen_BUFFER_LEN_MAX] = {0}, code[qrcodegen_BUFFER_LEN_MAX];
    assert(size <= sizeof work);
    memcpy(work,data,size);
    assert(qrcodegen_encodeBinary(work,size,code,size > 260 ? qrcodegen_Ecc_LOW : qrcodegen_Ecc_MEDIUM,1,40,qrcodegen_Mask_AUTO,false));
    const int side = qrcodegen_getSize(code), extent = (side + 2*BORDER)*cell;
    if (ox < 0) ox = ((int)width - extent)/2;
    if (oy < 0) oy = ((int)height - extent)/2;
    assert(ox >= 0 && oy >= 0 && (size_t)(ox + extent) <= width && (size_t)(oy + extent) <= height);
    for (int y = 0; y < side; ++y)
        for (int x = 0; x < side; ++x)
            if (qrcodegen_getModule(code,x,y)) {
                int col = mirror ? side-1-x : x;
                for (int row = 0; row < cell; ++row)
                    memset(image + (size_t)(oy+(y+BORDER)*cell+row)*stride + ox+(col+BORDER)*cell,0,(size_t)cell);
            }
}

static void put(const void *data, size_t length, int x, int y, int mirror)
{
    draw(pixels,WIDTH,HEIGHT,STRIDE,data,length,x,y,mirror,CELL);
}

static int rust_vectors(ScrupleCosignScanner *scanner, unsigned expected)
{
    enum { SIDE = 1120 };
    static uint8_t image[SIDE * SIDE];
    char code[SCRUPLE_SCAN_QR_MAX+2], out[SCRUPLE_SCAN_QR_MAX+1];
    unsigned count = 0;
    while (fgets(code,sizeof code,stdin)) {
        size_t n = strlen(code);
        assert(n > 0 && code[n-1] == '\n');
        code[--n] = 0;
        for (int mirror = 0; mirror < 2; ++mirror) {
            memset(image,255,sizeof image);
            draw(image,SIDE,SIDE,SIDE,code,n,-1,-1,mirror,CELL);
            ScrupleCosignScanStatus status = scruple_cosign_scan_gray(scanner,image,sizeof image,SIDE,SIDE,SIDE,out);
            if (status != SCRUPLE_SCAN_FOUND)
                fprintf(stderr,"Rust vector %u, %zu chars, mirror=%d, scan status=%d\n",count,n,mirror,status);
            assert(status == SCRUPLE_SCAN_FOUND);
            assert(!strcmp(out,code));
        }
        ++count;
    }
    assert(!ferror(stdin) && count == expected);
    printf("Offline scanner decoded %u exact Rust v0.0.7 cosign QR payloads in both orientations.\n", count);
    return 0;
}

int main(int argc, char **argv)
{
    static const char partial[] = "xslms1:p:Ax0_testbytes";
    static const char frame[] = "XSLMS1:C:cafe:1/3:Partial_Bytes";
    static const char non_cosign[] = "xslms1:l:0123456789abcdef@192.168.0.1:1234";
    static const char broken[] = "xslms1:p:abc\0def";
    ScrupleCosignScanner *scanner = scruple_cosign_scanner_new();
    assert(scanner);
    if (argc == 3 && !strcmp(argv[1],"--rust-vectors")) {
        unsigned expected;
        assert(sscanf(argv[2], "%u", &expected) == 1 && expected > 0);
        int rc = rust_vectors(scanner, expected);
        scruple_cosign_scanner_free(scanner);
        return rc;
    }
    assert(argc == 1);
    char out[SCRUPLE_SCAN_QR_MAX+1] = "sentinel";
#define SCAN() scruple_cosign_scan_gray(scanner,pixels,sizeof pixels,WIDTH,HEIGHT,STRIDE,out)
#define CLEAR() memset(pixels,255,sizeof pixels)
    CLEAR();
    assert(SCAN() == SCRUPLE_SCAN_NONE && !strcmp(out,"sentinel"));
    assert(scruple_cosign_scan_gray(scanner,pixels,sizeof pixels,WIDTH,HEIGHT,WIDTH-1,out) == SCRUPLE_SCAN_INVALID);
    assert(scruple_cosign_scan_gray(scanner,pixels,sizeof pixels,WIDTH,HEIGHT,SIZE_MAX,out) == SCRUPLE_SCAN_INVALID);
    assert(scruple_cosign_scan_gray(scanner,pixels,sizeof pixels,1920,1920,1920,out) == SCRUPLE_SCAN_INVALID);
    assert(!strcmp(out,"sentinel"));
    put(partial,sizeof partial-1,0,0,0);
    assert(SCAN() == SCRUPLE_SCAN_FOUND && !strcmp(out,partial));
    put(frame,sizeof frame-1,350,0,1);
    assert(SCAN() == SCRUPLE_SCAN_AMBIGUOUS && !strcmp(out,partial));
    CLEAR();
    put(frame,sizeof frame-1,30,15,1);
    assert(SCAN() == SCRUPLE_SCAN_FOUND && !strcmp(out,frame));
    CLEAR();
    put(frame,sizeof frame-1,0,0,0);
    put(frame,sizeof frame-1,350,0,0);
    assert(SCAN() == SCRUPLE_SCAN_FOUND && !strcmp(out,frame));
    CLEAR();
    put(broken,sizeof broken-1,0,0,0);
    put(non_cosign,sizeof non_cosign-1,350,0,0);
    assert(SCAN() == SCRUPLE_SCAN_NONE && !strcmp(out,frame));
    scruple_cosign_scanner_free(scanner);
    puts("Native offline scanner recovered exact and mirrored cosign QR bytes and refused ambiguous and unrelated frames.");
    return 0;
}
