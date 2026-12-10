#ifndef SCRUPLE_RPC_JSON_H
#define SCRUPLE_RPC_JSON_H
#include <stddef.h>

typedef enum { XSL_RPC_JSON_INVALID, XSL_RPC_JSON_PARAMS, XSL_RPC_JSON_INFO,
               XSL_RPC_JSON_UNKNOWN } XslRpcJson;
XslRpcJson xsl_rpc_json_method(const unsigned char *, size_t);

#endif
