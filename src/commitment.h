#ifndef SCRUPLE_COMMITMENT_H
#define SCRUPLE_COMMITMENT_H

#include "wire.h"

enum { XSL_HASH_SIZE = 32 };
typedef uint8_t XslHash[XSL_HASH_SIZE];
typedef struct { XslHash txid, wtxid; } XslTxIds;
typedef enum { XSL_MAINNET, XSL_TESTNET, XSL_DEVNET } XslNetwork;
void xsl_address_hash_sqisign(const uint8_t *public_key, XslHash out);
/* key_count consecutive 83-byte keys, strictly ordered and without
 * duplicates. Checks shape/order only, not public key curves or ownership. */
int xsl_address_hash_multisig(uint8_t threshold, size_t key_count, const uint8_t *keys, XslHash out);
enum { XSL_GENESIS_SIZE = 126 };

/* Off-chain authorization message for a specific old/replacement txid pair. */
void xsl_rbf_shrink_sighash(const XslHash old_txid, const XslHash new_txid, XslHash out);
void xsl_header_id(const XslHeader *, XslHash out);

/* Compute commitments to canonical wire bytes, without checking consensus.
 * The block root returned is recomputed from the body, not read from the header.
 * On a wire error, the output remains unchanged. */
XslWireStatus xsl_tx_ids(const uint8_t *, size_t, XslTxIds *);
XslWireStatus xsl_block_root(const uint8_t *, size_t, XslHash out);

typedef struct {
    XslHash creating_txid;
    XslHash address_hash;
    uint64_t amount;
    uint8_t address_version;
} XslSpentOutput;

/* Bind a canonical transaction body to the creating txid and exact output
 * of each resolved UTXO, in transaction input order. Does not resolve
 * outpoints or verify signatures. Leaves out unchanged on failure. */
XslWireStatus xsl_spend_sighash(const uint8_t *, size_t, const XslSpentOutput *,
                                size_t, XslHash out);

/* Emit the exact genesis block and epoch-zero seed for one network.
 * Returns zero for an unknown network, leaving outputs unchanged. */
int xsl_genesis(XslNetwork, uint8_t block[static XSL_GENESIS_SIZE], XslHash seed);

#endif
