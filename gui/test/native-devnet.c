#define _POSIX_C_SOURCE 200809L
#include "devnet.h"
#include "rpc_client.h"
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    assert(argc == 2);
    ScrupleDevnet node;
    assert(!scruple_devnet_start(&node, "/nonexistent/scruple-c-node"));
    assert(scruple_devnet_stop(&node));
    assert(setenv("SCRUPLE_RPC_TOKEN", "outer-config-is-not-the-child-cookie", 1) == 0);
    assert(scruple_devnet_start(&node, argv[1]));
    pid_t child = node.pid;
    XslRpcClient rpc = {.loopback = node.endpoint, .cookie_path = node.cookie, .timeout_ms = 2500};
    XslRpcAnswer answer = {0};
    assert(xsl_rpc_client_read(&rpc, XSL_RPC_READ_INFO, 0, NULL, 0, &answer) == XSL_RPC_CALL_OK);
    const char *const names[] = {"network", "height", "connected_peers"};
    XslJsonView values[3];
    char network[12];
    size_t length;
    uint64_t height, peers;
    assert(xsl_json_fields(answer.result, names, values, 3));
    assert(xsl_json_utf8(values[0], network, sizeof network, &length) && length == 6 &&
           !strcmp(network, "devnet"));
    assert(xsl_json_uint(values[1], &height) && height == 0);
    assert(xsl_json_uint(values[2], &peers) && peers == 0);
    xsl_rpc_answer_free(&answer);
    assert(scruple_devnet_stop(&node));
    assert(kill(child, 0) == -1 && errno == ESRCH);
    assert(scruple_devnet_stop(&node));
    puts("Native-managed devnet started, authenticated, and stopped only its own child.");
}
