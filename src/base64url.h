#ifndef XSL_BASE64URL_H
#define XSL_BASE64URL_H
#include <stddef.h>
#include <stdint.h>

/* Strict unpadded RFC 4648 URL alphabet, including canonical unused bits.
 * NULL output queries size; encoder size excludes the NUL terminator.
 * Input and output must not overlap. Outputs unchanged on failure. */
int xsl_base64url_decode(const char *, size_t, uint8_t *, size_t capacity, size_t *written);
int xsl_base64url_encode(const uint8_t *, size_t, char *, size_t capacity, size_t *written);
#endif
