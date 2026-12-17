#ifndef SCRUPLE_GUI_WALLET_BYOE_H
#define SCRUPLE_GUI_WALLET_BYOE_H
#include "wallet_entropy.h"

enum { SCRUPLE_BYOE_MAX_BYTES = 4096 };
typedef enum { SCRUPLE_BYOE_DICE, SCRUPLE_BYOE_COINS,
               SCRUPLE_BYOE_HEX, SCRUPLE_BYOE_TEXT } ScrupleByoeSource;

/* Match the official GUI's input normalization and pure-text readiness
 * gate. This estimates no guarantee of entropy in human-chosen input.
 * Output is unchanged on rejection. Caller must wipe it after use. */
XslWalletEntropyStatus scruple_wallet_byoe(ScrupleByoeSource, const char *, int mix_os_rng,
                                           uint8_t [static XSL_WALLET_ENTROPY_BYTES]);
#endif
