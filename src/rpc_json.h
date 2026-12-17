#ifndef SCRUPLE_RPC_JSON_H
#define SCRUPLE_RPC_JSON_H

#include <stddef.h>
#include <stdint.h>

typedef enum { XSL_RPC_JSON_INVALID, XSL_RPC_JSON_PARAMS, XSL_RPC_JSON_INFO,
               XSL_RPC_JSON_GET_BLOCK, XSL_RPC_JSON_GET_TX, XSL_RPC_JSON_SUBMIT_TX,
               XSL_RPC_JSON_GET_HEADERS, XSL_RPC_JSON_MEMPOOL, XSL_RPC_JSON_SUBMIT_BLOCK,
               XSL_RPC_JSON_GET_BLOCK_TEMPLATE, XSL_RPC_JSON_SEEN_ADDRESSES,
               XSL_RPC_JSON_UTXOS, XSL_RPC_JSON_ADDRESS_HISTORY, XSL_RPC_JSON_MINE, XSL_RPC_JSON_BUMP_TX, XSL_RPC_JSON_DSPROOFS, XSL_RPC_JSON_PEERS, XSL_RPC_JSON_ADD_PEER,
               XSL_RPC_JSON_BAN_LIST, XSL_RPC_JSON_UTXO_ANALYTICS, XSL_RPC_JSON_MINER_DOMINANCE, XSL_RPC_JSON_UNKNOWN } XslRpcJson;
typedef enum { XSL_RPC_ABSENT, XSL_RPC_VALID, XSL_RPC_WRONG_TYPE } XslRpcField;

typedef struct { const unsigned char *start, *end; } XslRpcText;

typedef struct {
    XslRpcField height_type, hash_type, verbose_type;
    uint64_t height, from_height, count;
    XslRpcField from_height_type, count_type;
    char hash[129];
    size_t hash_len;
    int verbose;
    XslRpcField txid_type;
    char txid[129];
    size_t txid_len;
    XslRpcField fast_fluff_type;
    int fast_fluff;
    /* Quoted span borrows the request bytes until the caller frees them. */
    XslRpcText tx_hex, block_hex, bump_hex, address, addr_hashes, peer;
    int peer_present;
    XslRpcField addr_hashes_type, include_mempool_type, limit_type, offset_type;
    int include_mempool;
    uint64_t limit, offset, blocks, threads;
    XslRpcField blocks_type, threads_type, full_mem_type;
    int full_mem;
} XslRpcParams;

/* For a validated array, count all elements and save string spans up to cap.
 * A non-string element gets an empty span. The total can exceed cap. */
int xsl_rpc_json_string_array(const XslRpcText *, XslRpcText *, size_t cap, size_t *total);
int xsl_rpc_json_text(const XslRpcText *, char *, size_t, size_t *);
XslRpcJson xsl_rpc_json_request(const unsigned char *, size_t, XslRpcParams *);

#endif
