#ifndef XSL_ADDRESS_H
#define XSL_ADDRESS_H

#include "commitment.h"

#include <stddef.h>
#include <stdint.h>

#define XSL_ADDRESS_HASH_BYTES 32u
#define XSL_ADDRESS_TEXT_MAX 96u

/* BIP-350 network-scoped Bech32m and legacy xslN:<hex> codecs. */
int xsl_address_format_bech32m(XslNetwork network, uint8_t version,
                               const uint8_t hash[static 32],
                               char *output, size_t capacity);
int xsl_address_format_legacy(uint8_t version, const uint8_t hash[static 32],
                              char *output, size_t capacity);
/* network_out is -1 for a legacy address, otherwise an XslNetwork value. */
int xsl_address_parse(const char *address, int *network_out, uint8_t *version_out,
                      uint8_t hash_out[static 32]);

#endif
