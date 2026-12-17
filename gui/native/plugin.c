#include "plugin.h"
#include "plug.h"
#include "rpc_client.h"
#include "multisig_manual.h"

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

typedef struct {
    XslNetwork network;
    uint8_t threshold;
    char keys[SCRUPLE_IPC_MESSAGE_CAP];
} ManualVault;

static int vault_request(XslJsonView payload, ManualVault *request)
{
    static const char *const fields[] = {"network", "threshold", "keys"};
    XslJsonView values[3];
    uint64_t threshold;
    char network[8];
    if (!exact_fields(payload, fields, values, 3) ||
        !text(values[0], network, sizeof network) || !xsl_json_uint(values[1], &threshold) ||
        !threshold || threshold > XSL_MAX_MULTISIG_KEYS ||
        !text(values[2], request->keys, sizeof request->keys)) return 0;
    /* The broker's object scanner does not understand braces in JSON strings.
     * Accept only normalized public hex lines, never raw comments or notes. */
    for (const unsigned char *p = (const unsigned char *)request->keys; *p; ++p)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'F') ||
              (*p >= 'a' && *p <= 'f') || *p == '\n')) return 0;
    if (!strcmp(network, "mainnet")) request->network = XSL_MAINNET;
    else if (!strcmp(network, "testnet")) request->network = XSL_TESTNET;
    else if (!strcmp(network, "devnet")) request->network = XSL_DEVNET;
    else return 0;
    request->threshold = (uint8_t)threshold;
    return 1;
}

static bool derive_vault(XslJsonView payload, RespondCallback respond)
{
    ManualVault request;
    if (!vault_request(payload, &request)) {
        respond("{\"ok\":false,\"error\":\"Invalid vault derivation request.\"}");
        return false;
    }
    XslMultisigIdentity identity;
    XslMultisigManualStatus status = xsl_multisig_derive_manual(request.network, request.threshold,
        request.keys, strlen(request.keys), &identity);
    if (status != XSL_MULTISIG_MANUAL_OK) {
        const char *message;
        switch (status) {
        case XSL_MULTISIG_MANUAL_EMPTY: message = "Add at least one 83-byte public key."; break;
        case XSL_MULTISIG_MANUAL_TOO_MANY: message = "At most 15 public keys are supported."; break;
        case XSL_MULTISIG_MANUAL_HEX: message = "Use one 166-character hex public key per line."; break;
        case XSL_MULTISIG_MANUAL_POLICY: message = "Keys must be distinct and meet the threshold."; break;
        case XSL_MULTISIG_MANUAL_CURVE: message = "A public key is not a valid SQIsign Level 1 curve."; break;
        default: message = "Invalid vault derivation request."; break;
        }
        char reply[192];
        (void)snprintf(reply, sizeof reply, "{\"ok\":false,\"error\":\"%s\"}", message);
        respond(reply);
        return false;
    }
    /* Both strings are emitted by the native formatter (Bech32m and digits). */
    char reply[224];
    (void)snprintf(reply, sizeof reply,
        "{\"ok\":true,\"result\":{\"address\":\"%s\",\"code\":\"%s\"}}",
        identity.address, identity.security_code);
    respond(reply);
    return true;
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
    char id[64], command[32];
    Read request = {0};
    size_t len = strlen(message);
    if (len >= SCRUPLE_IPC_MESSAGE_CAP ||
        !xsl_json_object((const unsigned char *)message, len, &envelope) ||
        !exact_fields(envelope, fields, values, 3) || !text(values[0], id, sizeof id) ||
        !valid_id(id) || !text(values[1], command, sizeof command)) return 0;
    if (!strcmp(command, "scruple.readNode")) {
        if (!read_request(values[2], &request)) return 0;
    } else if (!strcmp(command, "scruple.deriveVault")) {
        ManualVault vault;
        if (!vault_request(values[2], &vault)) return 0;
    } else return 0;
    int n = snprintf(canonical, cap, "{\"id\":\"%s\",\"cmd\":\"%s\",\"payload\":%.*s}",
                     id, command, (int)(values[2].end - values[2].start), values[2].start);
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
    if (!command || !len || len >= SCRUPLE_IPC_MESSAGE_CAP ||
        !xsl_json_object((const unsigned char *)payload, len, &object)) {
        respond(invalid);
        return false;
    }
    if (!strcmp(command, "deriveVault")) return derive_vault(object, respond);
    if (strcmp(command, "readNode") || !read_request(object, &read)) {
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
