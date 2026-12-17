#ifndef XSL_MULTISIG_QR_INTERNAL_H
#define XSL_MULTISIG_QR_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

enum { XSL_MSQR_PREFIX = 9, XSL_MSQR_TAG = 8, XSL_MSQR_LABEL = 32 };
typedef struct { const uint8_t *p; size_t left; } XslMsQrReader;

int xsl_msqr_take(XslMsQrReader *, void *, size_t);
int xsl_msqr_get_string(XslMsQrReader *, char *, size_t);
size_t xsl_msqr_length(const char *, size_t capacity);
int xsl_msqr_label(const char label[static XSL_MSQR_LABEL + 1]);
void xsl_msqr_tag(uint8_t [static XSL_MSQR_TAG], uint8_t type, const uint8_t *, size_t);
uint8_t *xsl_msqr_put_string(uint8_t *, const char *);
/* Caller checks the input has at least XSL_MSQR_PREFIX bytes first. */
int xsl_msqr_prefix(const char *, uint8_t type);

void xsl_msqr_trim(const char **, size_t *);

#endif
