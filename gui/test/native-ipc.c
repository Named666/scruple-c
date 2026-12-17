#include "ipc.h"
#include "json_view.h"
#include "../native/plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "native-ipc:%d: %s\n", __LINE__, #v); exit(1); } } while (0)

static char response[8192], observed_id[64];
static void responding_id(const char *id)
{
    REQUIRE(snprintf(observed_id, sizeof observed_id, "%s", id) < (int)sizeof observed_id);
}
static void received(const char *json)
{
    REQUIRE(snprintf(response, sizeof response, "%s", json) < (int)sizeof response);
}

static int route(const char *request)
{
    char validated[SCRUPLE_IPC_MESSAGE_CAP];
    if (!scruple_gui_ipc_message(request, validated, sizeof validated)) return 0;
    return ipc_route_external_message("test", validated, received);
}

static XslJsonView read(const char *method, const char *params, int ok)
{
    char request[512];
    static const char *const fields[] = {"ok", "result", "error"};
    XslJsonView root, f[3];
    response[0] = observed_id[0] = 0;
    REQUIRE(snprintf(request, sizeof request,
        "{\"payload\":{\"method\":\"%s\",\"params\":%s},\"cmd\":\"scruple.readNode\",\"id\":\"call01\"}",
        method, params) < (int)sizeof request);
    REQUIRE(route(request));
    ipc_process_queue();
    REQUIRE(!strcmp(observed_id, "call01"));
    REQUIRE(xsl_json_object((const unsigned char *)response, strlen(response), &root));
    int good;
    REQUIRE(xsl_json_fields(root, fields, f, 3) && xsl_json_bool(f[0], &good) && good == ok);
    REQUIRE(ok ? f[1].start && !f[2].start : f[2].start && !f[1].start);
    return ok ? f[1] : f[2];
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 4);
    ipc_init(NULL);
    plug_init(NULL);
    ipc_register_platform_response_fns(responding_id, NULL);
    scruple_gui_configure(argv[1], argv[2]);

    const char *bad[] = {
        "{\"id\":\"test.O\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"info\",\"params\":{}}}",
        "{\"id\":\"a\",\"id\":\"b\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"info\",\"params\":{}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"info\",\"params\":{}},\"endpoint\":\"127.0.0.1:1\"}",
        "{\"id\":\"a\",\"cmd\":\"wallet.inspect\",\"payload\":{\"method\":\"info\",\"params\":{}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"submit_tx\",\"params\":{}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"info\",\"params\":{\"cookie_file\":\"anything\"}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"utxo_analytics\",\"params\":{\"tip\":\"fake\"}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"get_headers\",\"params\":{\"count\":0}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"get_headers\",\"params\":{\"count\":62}}}",
        "{\"id\":\"a\",\"cmd\":\"scruple.readNode\",\"payload\":{\"method\":\"get_block\",\"params\":{\"height\":9007199254740992}}}"
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) REQUIRE(!route(bad[i]));
    REQUIRE(!route("{\"id\":\"vault1\",\"cmd\":\"scruple.deriveVault\",\"payload\":{\"network\":\"devnet\",\"threshold\":1,\"keys\":\"\",\"wallet\":\"secret\"}}"));
    REQUIRE(!route("{\"id\":\"vault1\",\"cmd\":\"scruple.deriveVault\",\"payload\":{\"network\":\"invalid\",\"threshold\":1,\"keys\":\"\"}}"));
    REQUIRE(!route("{\"id\":\"vault1\",\"cmd\":\"scruple.deriveVault\",\"payload\":{\"network\":\"devnet\",\"threshold\":1,\"keys\":\"\\u0000\"}}"));
    REQUIRE(!route("{\"id\":\"vault1\",\"cmd\":\"scruple.deriveVault\",\"payload\":{\"network\":\"devnet\",\"threshold\":1,\"keys\":\"# comment with { braces\"}}"));
    ipc_process_queue();
    REQUIRE(!response[0]);
    REQUIRE(route("{\"id\":\"vault1\",\"cmd\":\"scruple.deriveVault\",\"payload\":{\"network\":\"devnet\",\"threshold\":1,\"keys\":\"\"}}"));
    ipc_process_queue();
    REQUIRE(!strcmp(observed_id, "vault1"));
    REQUIRE(!strcmp(response, "{\"ok\":false,\"error\":\"Add at least one 83-byte public key.\"}"));

    char value[65], params[128], hash[65];
    size_t len;
    uint64_t height;
    XslJsonArray items;
    XslJsonView body = read("info", "{}", 1), v, tx;
    static const char *const network[] = {"network"};
    REQUIRE(xsl_json_fields(body, network, &v, 1));
    REQUIRE(xsl_json_utf8(v, value, sizeof value, &len) && !strcmp(value, "devnet"));

    const char *analytics = getenv("SCRUPLE_NATIVE_IPC_ANALYTICS");
    if (analytics) {
        int supported = !strcmp(analytics, "1");
        const char *analytics_methods[] = {"utxo_analytics", "miner_dominance"};
        for (size_t i = 0; i < sizeof analytics_methods / sizeof *analytics_methods; ++i) {
            body = read(analytics_methods[i], "{}", supported);
            if (supported) {
                static const char *const state[] = {"state"};
                REQUIRE(xsl_json_fields(body, state, &v, 1));
                REQUIRE(xsl_json_utf8(v, value, sizeof value, &len));
                REQUIRE(!strcmp(value, "pending") || !strcmp(value, "ready"));
            }
        }
    }

    body = read("peers", "{}", 1);
    REQUIRE(xsl_json_array(body, &items) && xsl_json_next(&items, &v) == 0);
    body = read("mempool", "{}", 1);
    static const char *const count[] = {"count"};
    REQUIRE(xsl_json_fields(body, count, &v, 1) && xsl_json_uint(v, &height) && height == 0);
    body = read("get_headers", "{\"count\":61}", 1);
    static const char *const headers[] = {"headers"};
    REQUIRE(xsl_json_fields(body, headers, &v, 1) && xsl_json_array(v, &items) && xsl_json_next(&items, &v) == 1);
    body = read("get_block", "{\"height\":0}", 1);
    static const char *const block_fields[] = {"hash", "txids"};
    XslJsonView block[2];
    REQUIRE(xsl_json_fields(body, block_fields, block, 2) && xsl_json_utf8(block[0], hash, sizeof hash, &len) && len == 64);

    REQUIRE(snprintf(params, sizeof params, "{\"hash\":\"%s\"}", hash) < (int)sizeof params);
    body = read("get_block", params, 1);
    REQUIRE(xsl_json_fields(body, block_fields, block, 2) && xsl_json_utf8(block[0], value, sizeof value, &len) && !strcmp(value, hash));
    REQUIRE(xsl_json_array(block[1], &items) && xsl_json_next(&items, &tx) == 1 &&
            xsl_json_utf8(tx, value, sizeof value, &len) && len == 64);
    REQUIRE(snprintf(params, sizeof params, "{\"txid\":\"%s\"}", value) < (int)sizeof params);
    body = read("get_tx", params, 1);
    static const char *const coinbase[] = {"is_coinbase"};
    int yes;
    REQUIRE(xsl_json_fields(body, coinbase, &v, 1) && xsl_json_bool(v, &yes) && yes);
    (void)read("get_tx", "{\"txid\":\"0000000000000000000000000000000000000000000000000000000000000000\"}", 0);

    scruple_gui_configure(argv[1], argv[3]);
    (void)read("info", "{}", 0);
    plug_cleanup(NULL);
    ipc_deinit();
    puts("Native CrossWeb IPC passed: boundary, data reads, indexed genesis coinbase, and bad cookie.");
    return 0;
}
