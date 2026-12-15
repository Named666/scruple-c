#ifndef XSL_MULTISIG_COSIGN_H
#define XSL_MULTISIG_COSIGN_H

#include "multisig_descriptor.h"

enum { XSL_COSIGN_OUTPUTS = 64, XSL_COSIGN_SIGNATURES = 512 };
typedef struct {
    XslOutPoint point;
    XslHash txid;
    XslOutput output;
    uint8_t coinbase;
} XslCosignInput;

typedef struct {
    XslHash address;
    uint8_t key[XSL_SQISIGN_KEY_BYTES], signature[XSL_SQISIGN_SIG_BYTES];
} XslCosignSignature;

typedef struct {
    XslNetwork network;
    size_t input_count, output_count, descriptor_count, signature_count;
    const XslCosignInput *inputs;
    const XslOutput *outputs;
    const XslMultisigDescriptor *descriptors;
    const XslCosignSignature *signatures;
} XslCosignRequest;

typedef struct { uint64_t input_total, output_total, fee; size_t final_bytes; } XslCosignMeasure;

/* Rust v0.0.7 PartialTx shape/size rules only. The recorded UTXOs, fee,
 * public keys and signatures are untrusted until independently verified. */
int xsl_cosign_measure(const XslCosignRequest *, XslCosignMeasure *);
/* Canonical Rust v0.0.7 xslms1:p encoding of a shape-valid request.
 * Caller owns the malloc string (NUL after *length); no result on error.
 * This copies existing signatures without validating them or signing. */
int xsl_cosign_encode(const XslCosignRequest *, char **, size_t *);
/* Strict v0.0.7 xslms1:p decode. Does not sign, verify a signature, claim
 * ownership, consult a node or submit anything. Output unchanged on error.
 * Only objects returned by this decoder may be freed with the free helper. */
int xsl_cosign_decode(const char *, size_t, XslCosignRequest **);
void xsl_cosign_free(XslCosignRequest *);

#endif
