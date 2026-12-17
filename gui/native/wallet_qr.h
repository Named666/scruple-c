#ifndef SCRUPLE_GUI_WALLET_QR_H
#define SCRUPLE_GUI_WALLET_QR_H
#include "address.h"

enum { SCRUPLE_RECEIVE_QR_MAX_SIDE = 41, SCRUPLE_RECEIVE_QR_BORDER = 4 };
typedef struct {
    char address[XSL_ADDRESS_TEXT_MAX];
    unsigned side;
    uint8_t modules[SCRUPLE_RECEIVE_QR_MAX_SIDE * SCRUPLE_RECEIVE_QR_MAX_SIDE];
} ScrupleReceiveCode;

/* Wallet files keep a network-neutral legacy address. Construct the exact
 * address to display, copy and encode for the observed node network.
 * Legacy encodes the exact network-neutral address used by the Rust GUI. */
int scruple_receive_code(XslNetwork, const char *stored_address, int legacy, ScrupleReceiveCode *);
/* Rust v0.0.7 phone cosign view: a single compact code, or copy fallback.
 * Pass only a canonical reviewed code. Oversized/invalid data leaves out
 * untouched. The copied string is still the complete caller-owned code. */
enum { SCRUPLE_COSIGN_QR_MAX_CHARS = 2953, SCRUPLE_COSIGN_QR_MAX_SIDE = 177 };
typedef struct {
    unsigned side;
    uint8_t modules[SCRUPLE_COSIGN_QR_MAX_SIDE * SCRUPLE_COSIGN_QR_MAX_SIDE];
} ScrupleCosignQr;
typedef enum { SCRUPLE_COSIGN_QR_OK, SCRUPLE_COSIGN_QR_TOO_LARGE, SCRUPLE_COSIGN_QR_INVALID } ScrupleCosignQrStatus;
ScrupleCosignQrStatus scruple_cosign_qr(const char *reviewed_code, ScrupleCosignQr *);
#endif
