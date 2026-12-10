#ifndef SCRUPLE_WIRE_INTERNAL_H
#define SCRUPLE_WIRE_INTERNAL_H

#include "wire.h"

enum { XSL_HEADER_TIMESTAMP_OFFSET = 65, XSL_MAX_BLOCK_TX = 10000 };

/* Visitor receives a transaction only after its syntax has been checked.
 * It can receive valid prefixes of an invalid block. Keep effects local. */
typedef void (*XslTxVisitor)(void *, const uint8_t *, size_t, size_t);
XslWireStatus xsl_scan_block(const uint8_t *, size_t, XslBlockWire *, XslTxVisitor, void *);

#endif
