#include "plugin.h"
#include "plug.h"
#include "rpc_client.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static XslRpcClient rpc = {.timeout_ms = 2000};

void scruple_gui_configure(const char *loopback, const char *cookie_path)
{
    rpc.loopback = loopback;
    rpc.cookie_path = cookie_path;
}

typedef struct {
    XslRpcReadMethod method;
    uint64_t number;
    char hash[65];
} Read;

static int exact_fields(XslJsonView object, const char *const *names, XslJsonView *out, size_t count)
{
    XslJsonMembers it;
    XslJsonView key, member;
    if (!xsl_json_members(object, &it) || !xsl_json_fields(object, names, out, count)) return 0;
    size_t n = 0;
    int next;
    while ((next = xsl_json_member_next(&it, &key, &member)) > 0) {
        if (++n > count) return 0;
    }
    if (next < 0 || n != count) return 0;
    for (n = 0; n < count; ++n)
        if (!out[n].start) return 0;
    return 1;
}

static int empty_object(XslJsonView object)
{
    XslJsonMembers it;
    XslJsonView member, key;
    return xsl_json_members(object, &it) && xsl_json_member_next(&it, &key, &member) == 0;
}

static int text(XslJsonView view, char *out, size_t cap)
{
    size_t len;
    return xsl_json_utf8(view, out, cap, &len) && len < cap && strlen(out) == len;
}

static int read_request(XslJsonView payload, Read *read)
{
    static const char *const fields[] = {"method", "params"};
    static const char *const count[] = {"count"}, *const height[] = {"height"};
    static const char *const hash[] = {"hash"}, *const txid[] = {"txid"};
    XslJsonView values[2], param;
    char method[24];
    if (!exact_fields(payload, fields, values, 2) || !text(values[0], method, sizeof method)) return 0;
    if (!strcmp(method, "info")) read->method = XSL_RPC_READ_INFO;
    else if (!strcmp(method, "peers")) read->method = XSL_RPC_READ_PEERS;
    else if (!strcmp(method, "mempool")) read->method = XSL_RPC_READ_MEMPOOL;
    else if (!strcmp(method, "utxo_analytics")) read->method = XSL_RPC_READ_UTXO_ANALYTICS;
    else if (!strcmp(method, "miner_dominance")) read->method = XSL_RPC_READ_MINER_DOMINANCE;
    else if (!strcmp(method, "get_headers")) {
        read->method = XSL_RPC_READ_HEADERS;
        return exact_fields(values[1], count, &param, 1) && xsl_json_uint(param, &read->number) &&
               read->number >= 1 && read->number <= XSL_RPC_HEADER_READ_LIMIT;
    } else if (!strcmp(method, "get_block")) {
        if (exact_fields(values[1], height, &param, 1)) {
            read->method = XSL_RPC_READ_BLOCK_HEIGHT;
            return xsl_json_uint(param, &read->number) && read->number <= UINT64_C(9007199254740991);
        }
        read->method = XSL_RPC_READ_BLOCK_HASH;
        return exact_fields(values[1], hash, &param, 1) && text(param, read->hash, sizeof read->hash) &&
               xsl_rpc_client_hash(read->hash);
    } else if (!strcmp(method, "get_tx")) {
        read->method = XSL_RPC_READ_TX;
        return exact_fields(values[1], txid, &param, 1) && text(param, read->hash, sizeof read->hash) &&
               xsl_rpc_client_hash(read->hash);
    } else return 0;
    return empty_object(values[1]);
}

static int valid_id(const char *id)
{
    if (!*id) return 0;
    for (; *id; ++id)
        if (!((*id >= '0' && *id <= '9') || (*id >= 'a' && *id <= 'z'))) return 0;
    return 1;
}

int scruple_gui_ipc_message(const char *message, char *canonical, size_t cap)
{
    static const char *const fields[] = {"id", "cmd", "payload"};
    XslJsonView envelope, values[3];
    char id[64], command[24];
    Read request = {0};
    size_t len = strlen(message);
    if (len >= SCRUPLE_IPC_MESSAGE_CAP ||
        !xsl_json_object((const unsigned char *)message, len, &envelope) ||
        !exact_fields(envelope, fields, values, 3) || !text(values[0], id, sizeof id) ||
        !valid_id(id) || !text(values[1], command, sizeof command) || strcmp(command, "scruple.readNode") ||
        !read_request(values[2], &request)) return 0;
    int n = snprintf(canonical, cap, "{\"id\":\"%s\",\"cmd\":\"scruple.readNode\",\"payload\":%.*s}",
                     id, (int)(values[2].end - values[2].start), values[2].start);
    return n > 0 && (size_t)n < cap;
}

static bool invoke(const char *command, const char *payload, RespondCallback respond)
{
    static const char invalid[] = "{\"ok\":false,\"error\":\"Invalid or unsupported node read.\"}";
    static const char offline[] = "{\"ok\":false,\"error\":\"Could not read the local node. Check its port and cookie file.\"}";
    if (!respond) return false;
    Read read = {0};
    XslJsonView object;
    size_t len = payload ? strlen(payload) : 0;
    if (!command || strcmp(command, "readNode") || !len || len >= SCRUPLE_IPC_MESSAGE_CAP ||
        !xsl_json_object((const unsigned char *)payload, len, &object) || !read_request(object, &read)) {
        respond(invalid);
        return false;
    }
    const char *hashes[] = {read.hash};
    XslRpcAnswer answer = {0};
    XslRpcCallResult status = xsl_rpc_client_read(&rpc, read.method, read.number, hashes,
                                                 (size_t)(read.hash[0] != 0), &answer);
    if (status == XSL_RPC_CALL_REJECTED) {
        /* Do not pass arbitrary error text or a rejected response upstream. */
        if (read.method == XSL_RPC_READ_TX)
            respond("{\"ok\":false,\"error\":\"Transaction not found. A confirmed transaction requires the local transaction index.\"}");
        else
            respond("{\"ok\":false,\"error\":\"The local node rejected this read.\"}");
    } else if (status != XSL_RPC_CALL_OK) respond(offline);
    else {
        len = (size_t)(answer.result.end - answer.result.start);
        static const char prefix[] = "{\"ok\":true,\"result\":";
        char *out = len <= 2200000 ? malloc((sizeof prefix - 1) + len + 2) : NULL;
        if (!out) respond(offline);
        else {
            memcpy(out, prefix, sizeof prefix - 1);
            memcpy(out + sizeof prefix - 1, answer.result.start, len);
            out[sizeof prefix - 1 + len] = '}';
            out[sizeof prefix + len] = 0;
            respond(out);
            free(out);
        }
    }
    xsl_rpc_answer_free(&answer);
    return status == XSL_RPC_CALL_OK;
}

static Plugin scruple_plugin = {.name = "scruple", .version = 100, .invoke = invoke};
PLUG_REGISTER(scruple_plugin)
