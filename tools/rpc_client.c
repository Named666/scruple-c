#include "rpc_client.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static int number(const char *p, uint64_t *out)
{
    uint64_t n = 0;
    if (!*p) return 0;
    for (; *p; ++p) {
        unsigned d = (unsigned char)*p - '0';
        if (d > 9 || n > (UINT64_MAX - d) / 10) return 0;
        n = n * 10 + d;
    }
    *out = n;
    return 1;
}

static int text(XslJsonView field, char *buf, size_t cap)
{
    size_t n;
    return xsl_rpc_json_text(&field, buf, cap, &n) && n < cap;
}

static int failed(XslRpcCallResult result)
{
    fprintf(stderr, "RPC: %s\n", xsl_rpc_call_error(result));
    return 1;
}

static int verify(const XslRpcClient *client, const char *required_network,
                  uint64_t height, const char *expected)
{
    XslRpcAnswer answer;
    XslRpcCallResult status = xsl_rpc_client_read(client, XSL_RPC_READ_INFO, 0, NULL, 0, &answer);
    if (status != XSL_RPC_CALL_OK) return failed(status);
    static const char *const info_names[] = {"network"};
    XslJsonView f[2];
    char network[16];
    int correct_network = xsl_json_fields(answer.result, info_names, f, 1) &&
                          text(f[0], network, sizeof network) && !strcmp(network, required_network);
    xsl_rpc_answer_free(&answer);
    if (!correct_network) {
        fprintf(stderr, "Verification failed: observer is not on %s.\n", required_network);
        return 1;
    }
    status = xsl_rpc_client_read(client, XSL_RPC_READ_BLOCK_HEIGHT, height, NULL, 0, &answer);
    if (status != XSL_RPC_CALL_OK) return failed(status);
    static const char *const block_names[] = {"height", "hash"};
    char hash[65];
    uint64_t observed;
    int matches = xsl_json_fields(answer.result, block_names, f, 2) &&
                  xsl_json_uint(f[0], &observed) && observed == height &&
                  text(f[1], hash, sizeof hash) && xsl_rpc_client_hash(hash) &&
                  !strcasecmp(expected, hash);
    xsl_rpc_answer_free(&answer);
    if (!matches) {
        fputs("Verification failed: observer's active block at that height does not match.\n", stderr);
        return 1;
    }
    for (char *p = hash; *p; ++p) if (*p >= 'A' && *p <= 'F') *p += 'a' - 'A';
    printf("{\"network\":\"%s\",\"height\":%" PRIu64 ",\"active_hash\":\"%s\"}\n",
           required_network, height, hash);
    return fflush(stdout) ? 1 : 0;
}

int main(int argc, char **argv)
{
    XslRpcClient client = {.cookie_path = "./data/.cookie", .timeout_ms = 10000};
    int i = 1;
    unsigned seen = 0;
    while (i < argc && !strncmp(argv[i], "--", 2)) {
        const char *opt = argv[i++];
        if (i == argc) goto usage;
        const char *value = argv[i++];
        unsigned option;
        if (!strcmp(opt, "--rpc")) { option = 1; client.loopback = value; }
        else if (!strcmp(opt, "--cookie-file")) { option = 2; client.cookie_path = value; }
        else if (!strcmp(opt, "--timeout-ms")) {
            option = 4;
            uint64_t n;
            if (!number(value, &n) || !n || n > 60000) goto usage;
            client.timeout_ms = (int)n;
        } else goto usage;
        if (seen & option) goto usage;
        seen |= option;
    }
    if (i >= argc || !client.loopback) goto usage;
    const char *action = argv[i++];
    uint64_t height = 0;
    XslRpcReadMethod method;
    size_t count = 0;
    const char *hashes[1000];
    if (!strcmp(action, "info") && i == argc) method = XSL_RPC_READ_INFO;
    else if (!strcmp(action, "get-block") && argc - i == 1 && number(argv[i], &height))
        method = XSL_RPC_READ_BLOCK_HEIGHT;
    else if ((!strcmp(action, "verify-testnet-block") || !strcmp(action, "verify-mainnet-block")) &&
             argc - i == 2 && number(argv[i], &height) && height && xsl_rpc_client_hash(argv[i + 1]))
        return verify(&client, !strcmp(action, "verify-mainnet-block") ? "mainnet" : "testnet",
                      height, argv[i + 1]);
    else if (!strcmp(action, "seen-addresses") || !strcmp(action, "utxos")) {
        method = !strcmp(action, "utxos") ? XSL_RPC_READ_UTXOS : XSL_RPC_READ_SEEN;
        if (argc - i > 1000) goto usage;
        for (; i < argc; ++i) {
            if (!xsl_rpc_client_hash(argv[i])) goto usage;
            hashes[count++] = argv[i];
        }
    } else goto usage;
    XslRpcAnswer answer;
    XslRpcCallResult status = xsl_rpc_client_read(&client, method, height, hashes, count, &answer);
    if (status != XSL_RPC_CALL_OK) return failed(status);
    size_t bytes = (size_t)(answer.result.end - answer.result.start);
    int ok = fwrite(answer.result.start, 1, bytes, stdout) == bytes && fputc('\n', stdout) != EOF &&
             fflush(stdout) == 0;
    xsl_rpc_answer_free(&answer);
    return ok ? 0 : 1;
usage:
    fputs("usage: scruple-c-rpc --rpc LOOPBACK:PORT [--cookie-file FILE] [--timeout-ms MS]\n"
          "       info | get-block HEIGHT\n"
          "       verify-testnet-block HEIGHT HASH | verify-mainnet-block HEIGHT HASH\n"
          "       seen-addresses [HASH ...] | utxos [HASH ...]\n", stderr);
    return 2;
}
