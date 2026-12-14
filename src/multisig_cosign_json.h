#ifndef XSL_MULTISIG_COSIGN_JSON_H
#define XSL_MULTISIG_COSIGN_JSON_H

#include "multisig_cosign.h"

enum { XSL_COSIGN_JSON_MAX = 4 * 1024 * 1024 };

/* Rust v0.0.7 compact PartialTx JSON suitable for partial.json import.
 * As in Rust, JSON does not encode the network; keep sharing it separately
 * or use xslms1:p for network-tagged transport. Requires shape-valid data.
 * Does not verify, sign or submit. The caller frees the NUL-terminated
 * output on success. Output and length remain unchanged on error. */
int xsl_cosign_json_encode(const XslCosignRequest *, char **, size_t *);

#endif
