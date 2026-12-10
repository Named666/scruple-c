#ifndef SCRUPLE_RPC_JSON_H
#define SCRUPLE_RPC_JSON_H

#include <stddef.h>
#include <stdint.h>

typedef enum { XSL_RPC_JSON_INVALID, XSL_RPC_JSON_PARAMS, XSL_RPC_JSON_INFO,
               XSL_RPC_JSON_GET_BLOCK, XSL_RPC_JSON_GET_TX, XSL_RPC_JSON_SUBMIT_TX,
               XSL_RPC_JSON_GET_HEADERS, XSL_RPC_JSON_MEMPOOL, XSL_RPC_JSON_UNKNOWN } XslRpcJson;
typedef enum { XSL_RPC_ABSENT, XSL_RPC_VALID, XSL_RPC_WRONG_TYPE } XslRpcField;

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
    const unsigned char *tx_hex_start, *tx_hex_end;
} XslRpcParams;

int xsl_rpc_json_tx_hex(const XslRpcParams *, char *, size_t, size_t *);
XslRpcJson xsl_rpc_json_request(const unsigned char *, size_t, XslRpcParams *);

#endif
