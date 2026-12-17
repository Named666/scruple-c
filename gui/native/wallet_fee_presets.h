#ifndef SCRUPLE_GUI_WALLET_FEE_PRESETS_H
#define SCRUPLE_GUI_WALLET_FEE_PRESETS_H

#include "json_view.h"

typedef struct {
    unsigned economy, normal, priority;
    uint64_t count, bytes;
} ScrupleFeePresets;

/* Accept a complete, internally consistent mempool RPC result. No floating
 * point, allocation, network calls, or writes to out on malformed input. */
int scruple_fee_presets(XslJsonView result, ScrupleFeePresets *out);

#endif
