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

/* Same data and limits, formatted like Rust PartialTx::save (no final LF). */
int xsl_cosign_json_encode_pretty(const XslCosignRequest *, char **, size_t *);

/* Validate Rust v0.0.7 PartialTx JSON and transcode to canonical xslms1:p.
 * JSON has no network; caller selects it explicitly. Malformed signature
 * hex is omitted only after structural validation, as in Rust's QR encoder.
 * The caller frees the NUL-terminated result; outputs are unchanged on error.
 * No verification, wallet access, signing or submission. */
int xsl_cosign_json_to_code(const char *, size_t, XslNetwork, char **, size_t *);

#endif
