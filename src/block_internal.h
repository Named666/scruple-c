#ifndef SCRUPLE_BLOCK_INTERNAL_H
#define SCRUPLE_BLOCK_INTERNAL_H
#include "block.h"

typedef struct XslTxCheck XslTxCheck;

/* The check borrows wire bytes; keep them unmodified through verify.
 * No writes, and verification never accesses the UTXO source. */
XslBlockStatus xsl_tx_check_prepare(XslNetwork, const uint8_t *, size_t, uint64_t,
                                    XslUtxoLookup, void *, XslTxCheck **);
XslBlockStatus xsl_tx_check_prepare_consensus(XslNetwork, const uint8_t *, size_t, uint64_t,
                                              XslUtxoLookup, void *, XslTxCheck **);
XslBlockStatus xsl_tx_check_verify(XslTxCheck *, XslVerifySignature, void *, XslBlockDelta **);
void xsl_tx_check_free(XslTxCheck *);
#endif
