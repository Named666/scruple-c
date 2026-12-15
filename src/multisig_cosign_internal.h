#ifndef XSL_MULTISIG_COSIGN_INTERNAL_H
#define XSL_MULTISIG_COSIGN_INTERNAL_H
#include "multisig_cosign.h"

/* Also returns the bound on raw JSON signature entries, before a lossy
 * conversion can drop entries whose hex cannot be decoded. */
int xsl_cosign_measure_slots(const XslCosignRequest *, XslCosignMeasure *, size_t *);

#endif
