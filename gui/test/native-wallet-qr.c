/* Write the exact native QR matrix as a portable graymap for an independent decoder. */
#include "wallet_qr.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int write_pgm(int side, const uint8_t *modules)
{
    enum { BORDER = SCRUPLE_RECEIVE_QR_BORDER, SCALE = 6 };
    int width = (side + 2 * BORDER) * SCALE;
    assert(printf("P5\n%d %d\n255\n", width, width) > 0);
    for (int y = -BORDER; y < side + BORDER; ++y)
        for (int row = 0; row < SCALE; ++row)
            for (int x = -BORDER; x < side + BORDER; ++x) {
                int black = x >= 0 && y >= 0 && x < side && y < side &&
                            modules[y * side + x];
                for (int col = 0; col < SCALE; ++col) assert(putchar(black ? 0 : 255) != EOF);
            }
    return fflush(stdout) != 0;
}

static int cosign_bounds(void)
{
    ScrupleCosignQr qr = {.side=17,.modules={66}};
    char code[SCRUPLE_COSIGN_QR_MAX_CHARS+2];
    memset(code,'a',sizeof code);
    memcpy(code,"xslms1:p:",9);
    code[SCRUPLE_COSIGN_QR_MAX_CHARS+1] = 0;
    assert(scruple_cosign_qr(code,&qr) == SCRUPLE_COSIGN_QR_TOO_LARGE);
    assert(qr.side == 17 && qr.modules[0] == 66);
    assert(scruple_cosign_qr("xslms1:c:unreviewed-frame",&qr) == SCRUPLE_COSIGN_QR_INVALID);
    assert(qr.side == 17 && qr.modules[0] == 66);
    code[SCRUPLE_COSIGN_QR_MAX_CHARS] = 0;
    assert(scruple_cosign_qr(code,&qr) == SCRUPLE_COSIGN_QR_OK);
    assert(qr.side == SCRUPLE_COSIGN_QR_MAX_SIDE);
    code[261] = 0;
    assert(scruple_cosign_qr(code,&qr) == SCRUPLE_COSIGN_QR_OK);
    code[260] = 0;
    assert(scruple_cosign_qr(code,&qr) == SCRUPLE_COSIGN_QR_OK);
    return 0;
}

int main(int argc, char **argv)
{
    static const char *const names[] = {"mainnet", "testnet", "devnet"};
    if (argc == 2 && !strcmp(argv[1],"--cosign-rules")) return cosign_bounds();
    if (argc == 3 && !strcmp(argv[1],"--cosign")) {
        ScrupleCosignQr qr;
        assert(scruple_cosign_qr(argv[2],&qr) == SCRUPLE_COSIGN_QR_OK);
        return write_pgm((int)qr.side,qr.modules);
    }
    assert(argc == 5);
    size_t i;
    for (i = 0; i < sizeof names / sizeof names[0] && strcmp(argv[1], names[i]); ++i) {}
    assert(i < sizeof names / sizeof names[0]);
    int legacy = !strcmp(argv[2], "legacy");
    assert(legacy || !strcmp(argv[2], "bech32m"));
    ScrupleReceiveCode qr;
    assert(!scruple_receive_code((XslNetwork)i, "not-an-address", legacy, &qr));
    assert(scruple_receive_code((XslNetwork)i, argv[3], legacy, &qr));
    assert(!strcmp(qr.address, argv[4]));
    return write_pgm((int)qr.side,qr.modules);
}
