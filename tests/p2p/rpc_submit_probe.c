#include "rpc_client.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 4 && argc != 5) return 2;
    if (argc == 5 && strcmp(argv[4], "short")) return 2;
    char hex[200002];
    if (!fgets(hex, sizeof hex, stdin)) return 2;
    size_t n = strlen(hex);
    if (!n || hex[n - 1] != '\n') return 2;
    hex[n - 1] = '\0';
    const XslRpcClient rpc = {argv[1], argv[2], argc == 5 ? 800 : 8000};
    XslRpcCallResult result = xsl_rpc_client_submit_tx(&rpc, hex, argv[3], 10000, 1);
    puts(result == XSL_RPC_CALL_OK ? "verified" : xsl_rpc_call_error(result));
    return 0;
}
