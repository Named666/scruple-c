#ifndef SCRUPLE_WALLET_SQI_H
#define SCRUPLE_WALLET_SQI_H

#include "wire.h"

/* Native SQIsign Round-3 Level 1 wallet operations. */
enum { XSL_SQISIGN_SECRET_KEY_BYTES = 270 };

int xsl_sqi_keypair(uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                    uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES]);
int xsl_sqi_keypair_from_seed(const uint8_t seed[static 32],
                              uint8_t public_key[XSL_SQISIGN_KEY_BYTES],
                              uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES]);
int xsl_sqi_sign(const uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES],
                 const uint8_t *message, size_t message_len,
                 uint8_t signature[XSL_SQISIGN_SIG_BYTES]);
void xsl_sqi_secret_key_wipe(uint8_t secret_key[XSL_SQISIGN_SECRET_KEY_BYTES]);

#endif
