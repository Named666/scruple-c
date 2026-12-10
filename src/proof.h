#ifndef SCRUPLE_PROOF_H
#define SCRUPLE_PROOF_H

#include "header_index.h"

typedef struct XslProof XslProof;
typedef enum {
    XSL_PROOF_VALID, XSL_PROOF_TOO_HIGH, XSL_PROOF_BAD_TARGET, XSL_PROOF_RESOURCE
} XslProofStatus;

/* A context owns up to two light-mode RandomX VMs (~256 MiB per seed).
 * Not concurrent: use external serialization when sharing a context. */
XslProof *xsl_proof_create(void);
void xsl_proof_destroy(XslProof *);

/* Returns zero on resource failure and leaves out unchanged.
 * Caller supplies the already resolved epoch seed. */
int xsl_proof_hash(XslProof *, const XslHash seed, const XslHeader *, XslHash out);

/* Only compares RandomX output with the declared target. Chain-level callers
 * must separately enforce the expected difficulty and seed for this height. */
XslProofStatus xsl_proof_verify(XslProof *, const XslHash seed, const XslHeader *);

/* Full header verification against an already validated header index. A
 * successful header is not a validated block body or active-chain decision. */
XslHeaderStatus xsl_verify_header(XslProof *, XslNetwork, const XslHeader *, uint64_t now,
                                  XslHeaderLookup, void *, XslIndexedHeader *);

#endif
