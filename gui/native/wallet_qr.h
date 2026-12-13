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
#endif
