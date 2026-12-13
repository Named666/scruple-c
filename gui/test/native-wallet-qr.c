/* Write the exact native QR matrix as a portable graymap for an independent decoder. */
#include "wallet_qr.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    static const char *const names[] = {"mainnet", "testnet", "devnet"};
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
    enum { BORDER = SCRUPLE_RECEIVE_QR_BORDER, SCALE = 6 };
    int side = (int)qr.side;
    int width = (side + 2 * BORDER) * SCALE;
    assert(printf("P5\n%d %d\n255\n", width, width) > 0);
    for (int y = -BORDER; y < side + BORDER; ++y)
        for (int row = 0; row < SCALE; ++row)
            for (int x = -BORDER; x < side + BORDER; ++x) {
                int black = x >= 0 && y >= 0 && x < side && y < side &&
                            qr.modules[(unsigned)y * qr.side + (unsigned)x];
                for (int col = 0; col < SCALE; ++col) assert(putchar(black ? 0 : 255) != EOF);
            }
    return fflush(stdout) != 0;
}
