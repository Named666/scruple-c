#ifndef XSL_WALLET_HD_H
#define XSL_WALLET_HD_H

#include <stdint.h>

void xsl_wallet_child_seed(const uint8_t master_seed[static 64], uint32_t index,
                           uint8_t child_seed[static 32]);
void xsl_wallet_multisig_child_seed(const uint8_t master_seed[static 64],
                                    uint32_t account, uint32_t index,
                                    uint8_t child_seed[static 32]);

#endif
