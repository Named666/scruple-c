#ifndef SCRUPLE_GUI_WALLET_RESERVATIONS_H
#define SCRUPLE_GUI_WALLET_RESERVATIONS_H
#include "wallet_view.h"

enum { SCRUPLE_RESERVATION_ROWS = 20 };
typedef enum {
    SCRUPLE_RESERVATIONS_OK, SCRUPLE_RESERVATIONS_WALLET,
    SCRUPLE_RESERVATIONS_INVALID, SCRUPLE_RESERVATIONS_LIMIT
} ScrupleReservationStatus;
typedef struct {
    char txid[65];
    size_t held, inputs;
} ScrupleReservationRow;
typedef struct {
    ScrupleReservationRow rows[SCRUPLE_RESERVATION_ROWS];
    size_t count, total, linked, transactions;
} ScrupleReservations;

/* Inspect local, saved reservation evidence. Never identifies acceptance,
 * edits the wallet, releases its inputs, or talks to a node. */
ScrupleReservationStatus scruple_wallet_reservations(const char *, XslWalletPassphrase, void *,
                                                      ScrupleReservations *);
#endif
