#ifndef SCRUPLE_NETWORK_INTERNAL_H
#define SCRUPLE_NETWORK_INTERNAL_H

#include "commitment.h"

typedef struct {
    const char *label;
    uint64_t genesis_time;
    uint32_t initial_bits, max_bits;
    uint8_t coinbase_maturity;
} XslNetworkParams;

/* Fixed consensus parameters, not operator-configurable policy. */
const XslNetworkParams *xsl_network_params(XslNetwork);

#endif
