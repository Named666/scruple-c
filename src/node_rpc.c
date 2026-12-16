#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "node_rpc.h"
#include "peer_relay.h"
#include "mining.h"
#include "address.h"
#include "network_internal.h"
#include "rpc_json.h"
#include "rpc_pow.h"
#include "rpc_prevouts.h"
#include "store.h"
#include "wire_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { TOKEN_LEN = 64, HTTP_LINE_MAX = 8192, HTTP_HEADERS_MAX = 64,
       BODY_MAX = 2 * XSL_MAX_BLOCK_BYTES + 65536, REQUEST_MS = 15000,
       IO_MS = 10000, PEER_MAX = 256, RESPONSE_MAX = 6000 + PEER_MAX * 129 * 6,
       BLOCK_OUTPUT_MAX = 128 * XSL_MAX_BLOCK_BYTES };

typedef struct {
    int fd, full_mem;
    unsigned blocks, threads;
    uint8_t version;
    XslHash payout;
} RpcMineJob;

enum { ANALYTICS_BUDGET_MS = 10000, UTXO_INTERVAL_MS = 30000,
       DOMINANCE_IBD_INTERVAL_MS = 2000 };
typedef enum { ANALYTICS_UTXO, ANALYTICS_DOMINANCE, ANALYTICS_COUNT } AnalyticsKind;

typedef struct {
    XslHash tip;
    uint64_t height;
    union {
        XslUtxoAnalytics utxo;
        XslMinerDominance dominance;
    } data;
} RpcAnalyticsResult;

typedef struct {
    int requested, running, have_result, failed;
    int64_t next_scan;
    XslHash target;
    RpcAnalyticsResult cached;
} AnalyticsSlot;

typedef struct {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t ready;
    XslStore *reader;
    int wakefd, stopping;
    AnalyticsSlot slots[ANALYTICS_COUNT];
} RpcAnalytics;

struct XslRpc {
    XslStore *store;
    XslNetwork net;
    int listener, wake[2];
    pthread_t thread;
    XslRpcPeerCount peer_count;
    XslRpcAddPeer add_peer;
    void *peer_context;
    XslRpcReadPool read_pool;
    XslRpcReadTx read_tx;
    XslRpcReadProofs read_proofs;
    XslRpcSubmitTx submit_tx;
    XslRpcSubmitBump submit_bump;
    XslRpcSubmitBlock submit_block;
    XslRpcTemplate prepare_template;
    XslRpcSeenPool seen_pool;
    XslRpcPoolHistory pool_history;
    XslProof *block_proof;
    XslStore *mine_store;
    RpcAnalytics *analytics;
    pthread_t mine_thread;
    pthread_mutex_t mine_lock;
    pthread_cond_t mine_ready;
    RpcMineJob mine_job;
    int mine_stopping, mine_started, enable_mainnet_mining;
    char token[XSL_RPC_TOKEN_MAX + 1];
};

typedef struct {
    XslRpc *server;
    int fd;
    int64_t deadline;
    size_t pos, used;
    unsigned char buf[4096];
} Exchange;

typedef enum { OK, BAD_LINE, BAD_HEADER, BAD_LENGTH, DUP_LENGTH, TRANSFER, HEADER_LIMIT,
               BODY_LIMIT, BAD_METHOD, TIMEOUT, BAD_BODY, BAD_AUTH } Http;

typedef struct { size_t length; int cookie, basic; } Headers;

typedef struct { char *p; size_t left; int ok; char *allocation; } Output;

/* Render trusted chain data within a hard memory bound. Do not send a
 * partial result if a block or wallet response exceeds that bound. */
static int reserve(Output *out, size_t need)
{
    if (!out->ok) return 0;
    if (out->left >= need) return 1;
    if (!out->allocation) { out->ok = 0; return 0; }
    size_t used = (size_t)(out->p - out->allocation);
    if (need > BLOCK_OUTPUT_MAX - used) { out->ok = 0; return 0; }
    size_t capacity = used + out->left;
    while (capacity < used + need)
        capacity = capacity > BLOCK_OUTPUT_MAX / 2 ? BLOCK_OUTPUT_MAX : capacity * 2;
    char *p = realloc(out->allocation, capacity);
    if (!p) { out->ok = 0; return 0; }
    out->allocation = p;
    out->p = p + used;
    out->left = capacity - used;
    return 1;
}

static void print(Output *out, const char *fmt, ...)
{
    if (!out->ok) return;
    va_list v;
    va_start(v, fmt);
    int n = vsnprintf(out->p, out->left, fmt, v);
    va_end(v);
    if (n < 0) { out->ok = 0; return; }
    if ((size_t)n >= out->left) {
        if (!reserve(out, (size_t)n + 1)) return;
        va_start(v, fmt);
        int again = vsnprintf(out->p, out->left, fmt, v);
        va_end(v);
        if (again != n) { out->ok = 0; return; }
    }
    out->p += n;
    out->left -= (size_t)n;
}

static void quoted(Output *out, const char *s)
{
    print(out, "\"");
    for (; *s && out->ok; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') print(out, "\\%c", c);
        else if (c < 32 || c >= 127) print(out, "\\u%04x", (unsigned)c);
        else print(out, "%c", c);
    }
    print(out, "\"");
}

static void hexstr(const uint8_t *bytes, size_t n, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2*i] = hex[bytes[i] >> 4];
        out[2*i + 1] = hex[bytes[i] & 15];
    }
    out[2*n] = 0;
}

static int64_t millis(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int ready(Exchange *x, short event)
{
    for (;;) {
        int64_t now = millis(), left = x->deadline - now;
        if (now < 0 || left <= 0) return 0;
        int wait = left > IO_MS ? IO_MS : (int)left;
        struct pollfd p[2] = {{x->fd, event, 0}, {x->server->wake[0], POLLIN, 0}};
        int n = poll(p, 2, wait);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || p[1].revents) return 0;
        return (p[0].revents & (event | POLLHUP | POLLERR)) != 0;
    }
}

static int fill(Exchange *x)
{
    if (x->pos < x->used) return 1;
    for (;;) {
        if (!ready(x, POLLIN)) return -1;
        ssize_t n = recv(x->fd, x->buf, sizeof x->buf, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return 0;
        x->pos = 0;
        x->used = (size_t)n;
        return 1;
    }
}

static int line(Exchange *x, char text[static HTTP_LINE_MAX + 1], Http *err)
{
    size_t n = 0;
    while (n < HTTP_LINE_MAX) {
        int status = fill(x);
        if (status <= 0) {
            if (status < 0) *err = TIMEOUT;
            return 0;
        }
        unsigned char c = x->buf[x->pos++];
        if (c == '\n') {
            if (n && text[n - 1] == '\r') --n;
            text[n] = 0;
            return 1;
        }
        if (!c || (c < 32 && c != '\t' && c != '\r') || c >= 127) return 0;
        if (n && text[n - 1] == '\r') return 0;
        text[n++] = (char)c;
    }
    *err = HEADER_LIMIT;
    return 0;
}

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t') ++s;
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
    return s;
}

static int auth_equal(const char *s, size_t n, const char *token)
{
    if (n != strlen(token)) return 0;
    unsigned different = 0;
    for (size_t i = 0; i < n; ++i)
        different |= (unsigned char)s[i] ^ (unsigned char)token[i];
    return !different;
}

static int b64(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int basic(char *s, const char *token)
{
    if (strncasecmp(s, "Basic ", 6)) return 0;
    s = trim(s + 6);
    char decoded[HTTP_LINE_MAX], group[4];
    size_t written = 0, m = 0;
    int padded = 0;
    for (; *s; ++s) {
        if (*s == ' ' || *s == '\t') continue;
        if (padded) return 0;
        group[m++] = *s;
        if (m != 4) continue;
        m = 0;
        int a = b64((unsigned char)group[0]), b = b64((unsigned char)group[1]);
        if (a < 0 || b < 0) return 0;
        decoded[written++] = (char)((a << 2) | (b >> 4));
        if (group[2] == '=') {
            if (group[3] != '=' || (b & 15)) return 0;
            padded = 1;
        } else {
            int c = b64((unsigned char)group[2]);
            if (c < 0) return 0;
            decoded[written++] = (char)((b << 4) | (c >> 2));
            if (group[3] == '=') {
                if (c & 3) return 0;
                padded = 1;
            } else {
                int d = b64((unsigned char)group[3]);
                if (d < 0) return 0;
                decoded[written++] = (char)((c << 6) | d);
            }
        }
    }
    if (m) return 0;
    const char *colon = memchr(decoded, ':', written);
    size_t start = colon ? (size_t)(colon - decoded) + 1 : 0;
    return auth_equal(decoded + start, written - start, token);
}

static Http headers(Exchange *x, Headers *out)
{
    char text[HTTP_LINE_MAX + 1], *save;
    Http err = BAD_LINE;
    if (!line(x, text, &err)) return err;
    char *method = strtok_r(text, " \t", &save);
    char *path = strtok_r(NULL, " \t", &save);
    char *version = strtok_r(NULL, " \t", &save);
    if (!method || !path || !version || strncmp(version, "HTTP/1.", 7) ||
        strtok_r(NULL, " \t", &save)) return BAD_LINE;
    if (strcasecmp(method, "POST")) return BAD_METHOD;
    int length_seen = 0;
    for (unsigned i = 0; i <= HTTP_HEADERS_MAX; ++i) {
        err = BAD_HEADER;
        if (!line(x, text, &err)) return err;
        if (!*text) return OK;
        if (i == HTTP_HEADERS_MAX) return HEADER_LIMIT;
        char *colon = strchr(text, ':');
        if (!colon) return BAD_HEADER;
        *colon = 0;
        char *key = trim(text), *val = trim(colon + 1);
        if (!strcasecmp(key, "content-length")) {
            if (length_seen++) return DUP_LENGTH;
            if (!*val || strspn(val, "0123456789") != strlen(val)) return BAD_LENGTH;
            for (; *val; ++val) {
                size_t d = (size_t)(*val - '0');
                if (out->length > (BODY_MAX - d) / 10) return BODY_LIMIT;
                out->length = 10*out->length + d;
            }
        } else if (!strcasecmp(key, "transfer-encoding")) return TRANSFER;
        else if (!strcasecmp(key, "x-scruple-cookie")) out->cookie = auth_equal(val, strlen(val), x->server->token);
        else if (!strcasecmp(key, "authorization")) out->basic = basic(val, x->server->token);
    }
    return HEADER_LIMIT;
}

static Http body_read(Exchange *x, unsigned char *out, size_t length)
{
    while (length) {
        int state = fill(x);
        if (state < 0) return TIMEOUT;
        if (!state) return BAD_BODY;
        size_t use = x->used - x->pos;
        if (use > length) use = length;
        memcpy(out, x->buf + x->pos, use);
        x->pos += use;
        out += use;
        length -= use;
    }
    return OK;
}

static void send_bytes(Exchange *x, const char *data, size_t n)
{
    while (n && ready(x, POLLOUT)) {
        ssize_t sent = send(x->fd, data, n, 0);
        if (sent < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (sent <= 0) break;
        data += sent;
        n -= (size_t)sent;
    }
}

static void reply(Exchange *x, const char *status, const char *extra, const char *body)
{
    char header[256];
    size_t len = strlen(body);
    int n = snprintf(header, sizeof header, "HTTP/1.1 %s\r\nContent-Type: application/json\r\n"
                     "Content-Length: %zu\r\n%sConnection: close\r\n\r\n", status, len, extra);
    int64_t now = millis();
    if (now < 0 || n < 0 || (size_t)n >= sizeof header) return;
    x->deadline = now + IO_MS;
    send_bytes(x, header, (size_t)n);
    send_bytes(x, body, len);
}

static void error_reply(Exchange *x, const char *status, const char *extra, const char *error)
{
    char buf[512];
    Output out = {.p = buf, .left = sizeof buf, .ok = 1};
    print(&out, "{\"ok\":false,\"error\":");
    quoted(&out, error);
    print(&out, "}");
    if (out.ok) reply(x, status, extra, buf);
}

static void http_error(Exchange *x, Http err)
{
    switch (err) {
    case BAD_LINE: error_reply(x, "400 Bad Request", "", "malformed HTTP request line"); break;
    case BAD_HEADER: error_reply(x, "400 Bad Request", "", "malformed HTTP header"); break;
    case BAD_LENGTH: error_reply(x, "400 Bad Request", "", "invalid Content-Length"); break;
    case DUP_LENGTH: error_reply(x, "400 Bad Request", "", "duplicate Content-Length header"); break;
    case TRANSFER: error_reply(x, "400 Bad Request", "", "Transfer-Encoding not supported; send Content-Length"); break;
    case HEADER_LIMIT:
        error_reply(x, "431 Request Header Fields Too Large", "", "HTTP headers exceed size limit"); break;
    case BODY_LIMIT:
        error_reply(x, "413 Payload Too Large", "", "RPC request body exceeds limit (2065536 bytes)"); break;
    case BAD_METHOD: error_reply(x, "405 Method Not Allowed", "Allow: POST\r\n", "only POST is allowed"); break;
    case TIMEOUT: error_reply(x, "408 Request Timeout", "", "request timed out"); break;
    case BAD_BODY: error_reply(x, "400 Bad Request", "", "unexpected EOF in RPC body"); break;
    case BAD_AUTH:
        error_reply(x, "401 Unauthorized", "WWW-Authenticate: Basic realm=\"scruple-rpc\"\r\n",
                    "unauthorized: missing or invalid RPC cookie"); break;
    case OK: break;
    }
}

static int peer_order(const void *a, const void *b)
{
    return strcmp(a, b);
}

static uint64_t add_saturating(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static int info(XslRpc *rpc, Output *out)
{
    XslIndexedHeader tip, best, genesis, at;
    XslHeader history[61];
    char peers[PEER_MAX][129];
    size_t count = 0;
    uint64_t utxos, pruned;
    const XslNetworkParams *params = xsl_network_params(rpc->net);
    if (!params || !xsl_store_read_begin(rpc->store)) return 0;
    int ok = xsl_store_tip(rpc->store, &tip) && xsl_store_best_header(rpc->store, &best, NULL) &&
             xsl_genesis_entry(rpc->net, &genesis) && xsl_store_utxo_count(rpc->store, &utxos) &&
             xsl_store_pruned_below(rpc->store, &pruned) &&
             xsl_store_peers(rpc->store, peers, PEER_MAX, &count);
    size_t n = 0;
    if (ok) {
        n = tip.height < 61 ? (size_t)tip.height + 1 : 61;
        at = tip;
        for (size_t i = n; i; --i) {
            history[i - 1] = at.header;
            if (i > 1) {
                XslIndexedHeader prev;
                if (!xsl_store_header(rpc->store, at.header.prev_hash, &prev)) { ok = 0; break; }
                at = prev;
            }
        }
    }
    size_t pool_len = 0, pool_bytes = 0;
    if (ok && rpc->read_pool)
        ok = rpc->read_pool(rpc->store, add_saturating(tip.height, 1), NULL, &pool_len, &pool_bytes);
    int indexed = xsl_store_has_txindex(rpc->store);
    size_t proof_count = rpc->read_proofs ? rpc->read_proofs(NULL, 0) : 0;
    if (!xsl_store_read_end(rpc->store) || !ok) return 0;
    uint32_t bits = xsl_next_target(rpc->net, history, n);
    char tip_hex[65], genesis_hex[65];
    hexstr(tip.id, XSL_HASH_SIZE, tip_hex);
    hexstr(genesis.id, XSL_HASH_SIZE, genesis_hex);
    size_t peers_connected = rpc->peer_count ? rpc->peer_count() : 0;
    const char *network = rpc->net == XSL_DEVNET ? "devnet" :
                          rpc->net == XSL_TESTNET ? "testnet" : "mainnet";
    size_t ban_count = xsl_relay_ban_list(NULL, 0);
    print(out, "{\"ok\":true,\"result\":{\"height\":%" PRIu64 ",\"header_height\":%" PRIu64
               ",\"tip_hash\":\"%s\",\"genesis_hash\":\"%s\",\"mempool_len\":%zu,\"mempool_bytes\":%zu"
               ",\"utxo_count\":%" PRIu64 ",\"pruned_below_height\":%" PRIu64 ",\"next_target_bits\":\"0x%08" PRIx32
               "\",\"connected_peers\":%zu,\"ban_count\":%zu,\"network\":\"%s\",\"coinbase_maturity\":%u"
               ",\"block_reward\":%" PRIu64 ",\"dust_floor\":5000,\"txindex\":%s"
               ",\"clock_skew_warnings\":0,\"dsproof_count\":%zu,\"peers\":[",
               tip.height, best.height, tip_hex, genesis_hex, pool_len, pool_bytes,
               utxos, pruned, bits, peers_connected, ban_count, network, (unsigned)params->coinbase_maturity,
               XSL_BLOCK_SUBSIDY, indexed ? "true" : "false", proof_count);
    qsort(peers, count, sizeof peers[0], peer_order);
    for (size_t i = 0; i < count; ++i) {
        if (i) print(out, ",");
        quoted(out, peers[i]);
    }
    print(out, "]}}");
    return out->ok;
}

static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int block_selector(const XslRpcParams *params, XslHash id, char error[192])
{
    const char *message = NULL;
    if (params->height_type == XSL_RPC_WRONG_TYPE) message = "'height' must be a non-negative integer";
    else if (params->hash_type == XSL_RPC_WRONG_TYPE) message = "'hash' must be a 64-char hex string";
    else if (params->verbose_type == XSL_RPC_WRONG_TYPE) message = "'verbose' must be a boolean";
    else if (params->height_type == XSL_RPC_VALID) return 1;
    else if (params->hash_type == XSL_RPC_ABSENT) message = "provide either 'height' or 'hash'";
    else if (params->hash_len % 2) message = "bad block hash hex: Odd number of digits";
    else {
        size_t n = params->hash_len;
        if (n >= sizeof params->hash) n = sizeof params->hash - 1;
        for (size_t i = 0; i < n; ++i) {
            if (hex_value((unsigned char)params->hash[i]) < 0) {
                (void)snprintf(error, 192, "bad block hash hex: Invalid character '%c' at position %zu",
                               params->hash[i], i);
                return 0;
            }
        }
        if (params->hash_len != 2 * XSL_HASH_SIZE) message = "block hash must be 32 bytes (64 hex chars)";
        else {
            for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
                int hi = hex_value((unsigned char)params->hash[2*i]);
                int lo = hex_value((unsigned char)params->hash[2*i + 1]);
                id[i] = (uint8_t)(hi*16 + lo);
            }
            return 1;
        }
    }
    (void)snprintf(error, 192, "%s", message);
    return 0;
}

typedef struct {
    Output *out;
    size_t count;
} TxHashes;

static void block_txid(void *arg, const uint8_t *bytes, size_t body_len, size_t total_len)
{
    (void)total_len;
    TxHashes *state = arg;
    XslHash id;
    xsl_wire_txid(bytes, body_len, id);
    char hex[65];
    hexstr(id, sizeof id, hex);
    print(state->out, "%s\"%s\"", state->count++ ? "," : "", hex);
}

typedef struct {
    Output *out;
    XslRpcPrevouts *view;
    size_t index;
} DecodedTx;

static int output_fields(Output *out, const XslOutput *coin)
{
    char address[XSL_ADDRESS_TEXT_MAX], hash[65];
    if (!xsl_address_format_legacy(coin->version, coin->address, address, sizeof address)) return 0;
    hexstr(coin->address, XSL_HASH_SIZE, hash);
    print(out, "\"amount\":%" PRIu64 ",\"address\":\"%s\",\"addr_version\":%u,\"addr_hash\":\"%s\"}",
               coin->amount, address, (unsigned)coin->version, hash);
    return out->ok;
}

typedef struct {
    uint64_t height, timestamp, confirmations;
    XslHash block_hash;
} TxConfirmation;

/* Share the decoding and prevout presentation with verbose get_block. An
 * absent confirmation alone means a block row; pending has its own snapshot. */
static int append_tx(Output *out, const uint8_t *bytes, size_t len, size_t index,
                     XslRpcPrevouts *view, const XslMempoolSnapshot *pending,
                     const TxConfirmation *confirmed)
{
    XslOutPoint inputs[XSL_MAX_TX_IO];
    XslOutput outputs[XSL_MAX_TX_IO];
    XslTxFields fields = {.inputs = inputs, .outputs = outputs};
    XslTxWire tx;
    XslTxIds ids;
    if (xsl_read_tx_fields(bytes, len, &fields, &tx) != XSL_WIRE_OK ||
        xsl_tx_ids(bytes, len, &ids) != XSL_WIRE_OK) return 0;

    char txid[65], wtxid[65];
    hexstr(ids.txid, XSL_HASH_SIZE, txid);
    hexstr(ids.wtxid, XSL_HASH_SIZE, wtxid);
    print(out, "{\"txid\":\"%s\",\"wtxid\":\"%s\",\"is_coinbase\":%s,\"bytes\":%zu,",
               txid, wtxid, tx.is_coinbase ? "true" : "false", len);
    if (pending) {
        print(out, "\"status\":\"mempool\",\"block_height\":null,\"block_hash\":null,"
                   "\"timestamp\":null,\"confirmations\":0,\"tx_index\":null,");
    } else {
        print(out, "\"tx_index\":%zu,", index);
        if (confirmed) {
            char hash[65];
            hexstr(confirmed->block_hash, XSL_HASH_SIZE, hash);
            print(out, "\"status\":\"confirmed\",\"block_height\":%" PRIu64 ",\"block_hash\":\"%s\","
                       "\"timestamp\":%" PRIu64 ",\"confirmations\":%" PRIu64 ",",
                       confirmed->height, hash, confirmed->timestamp, confirmed->confirmations);
        }
    }
    print(out, "\"inputs\":[");
    uint64_t total_in = 0, total_out = 0;
    int all_resolved = 1;
    size_t inputs_count = tx.is_coinbase ? 0 : tx.input_count;
    for (size_t i = 0; i < inputs_count && out->ok; ++i) {
        XslOutput previous;
        int found = 0;
        if (!pending) found = xsl_rpc_prevout(view, &inputs[i], &previous);
        else if (i < pending->spent_count) {
            const XslSpentOutput *coin = &pending->spent[i].output;
            previous.amount = coin->amount;
            previous.version = coin->address_version;
            memcpy(previous.address, coin->address_hash, XSL_HASH_SIZE);
            found = 1;
        }
        if (found < 0) return 0;
        print(out, "%s{\"height\":%" PRIu64 ",\"tx_index\":%" PRIu32 ",\"out_index\":%" PRIu32 ",",
                   i ? "," : "", inputs[i].height, inputs[i].tx_index, inputs[i].out_index);
        if (found) {
            if (!output_fields(out, &previous)) return 0;
            total_in = add_saturating(total_in, previous.amount);
        } else {
            print(out, "\"amount\":null,\"address\":null,\"addr_version\":null,\"addr_hash\":null}");
            all_resolved = 0;
        }
    }
    print(out, "],\"outputs\":[");
    for (size_t i = 0; i < tx.output_count && out->ok; ++i) {
        print(out, "%s{\"index\":%zu,", i ? "," : "", i);
        if (!output_fields(out, &outputs[i])) return 0;
        total_out = add_saturating(total_out, outputs[i].amount);
    }
    if (!pending && !all_resolved) print(out, "],\"fee\":null,\"fee_per_byte\":null");
    else {
        uint64_t fee = pending ? pending->fee :
                       tx.is_coinbase || total_out > total_in ? 0 : total_in - total_out;
        print(out, "],\"fee\":%" PRIu64 ",\"fee_per_byte\":%.17g", fee, (double)fee / (double)len);
    }
    if (pending || confirmed) {
        print(out, ",\"double_spend_detected\":%s,\"raw_hex\":\"",
              pending && pending->double_spend_detected ? "true" : "false");
        if (!reserve(out, 2*len + sizeof "\"}")) return 0;
        hexstr(bytes, len, out->p);
        out->p += 2*len;
        out->left -= 2*len;
        print(out, "\"");
    }
    print(out, "}");
    return out->ok;
}

static void block_tx_verbose(void *arg, const uint8_t *bytes, size_t body_len, size_t total_len)
{
    (void)body_len;
    DecodedTx *state = arg;
    if (!state->out->ok) return;
    if (state->index) print(state->out, ",");
    if (!append_tx(state->out, bytes, total_len, state->index++, state->view, NULL, NULL))
        state->out->ok = 0;
}

static int append_block(Output *out, const XslBlockWire *block, const uint8_t *raw, size_t len,
                         const XslHash hash, uint64_t height, XslRpcPrevouts *view)
{
    char id[65], parent[65], merkle[65];
    hexstr(hash, XSL_HASH_SIZE, id);
    hexstr(block->header.prev_hash, XSL_HASH_SIZE, parent);
    hexstr(block->header.merkle_root, XSL_HASH_SIZE, merkle);
    print(out, "{\"ok\":true,\"result\":{\"height\":%" PRIu64
               ",\"hash\":\"%s\",\"prev_hash\":\"%s\",\"merkle_root\":\"%s\",\"timestamp\":%" PRIu64
               ",\"target_bits\":\"0x%08" PRIx32 "\",\"nonce\":%" PRIu64
               ",\"tx_count\":%zu,\"bytes\":%zu,\"txids\":[",
               height, id, parent, merkle, block->header.timestamp, block->header.target_bits,
               block->header.nonce, block->tx_count, len);
    XslBlockWire verified;
    TxHashes ctx = {out, 0};
    if (xsl_scan_block(raw, len, &verified, block_txid, &ctx) != XSL_WIRE_OK) return 0;
    print(out, "],\"raw_hex\":\"");
    if (!reserve(out, 2*len + sizeof "\"}}")) return 0;
    hexstr(raw, len, out->p);
    out->p += 2*len;
    out->left -= 2*len;
    print(out, "\"");
    if (view) {
        print(out, ",\"txs\":[");
        DecodedTx details = {out, view, 0};
        if (xsl_scan_block(raw, len, &verified, block_tx_verbose, &details) != XSL_WIRE_OK) return 0;
        print(out, "]");
    }
    print(out, "}}");
    return out->ok;
}

static void get_block(Exchange *x, const XslRpcParams *params)
{
    XslHash id;
    char error[192];
    if (!block_selector(params, id, error)) { error_reply(x, "200 OK", "", error); return; }

    XslStore *store = x->server->store;
    uint8_t *raw = malloc(XSL_MAX_BLOCK_BYTES);
    Output out = {0};
    XslRpcPrevouts *view = NULL;
    int snapshot = 0;
    const char *failed = "Could not read block";
    if (!raw || !xsl_store_read_begin(store)) goto fail;
    snapshot = 1;
    int by_height = params->height_type == XSL_RPC_VALID;
    int found = by_height ? xsl_store_active_hash_at(store, params->height, id) : 1;
    int have_header = found == 1;
    size_t length = 0;
    if (found == 1) found = xsl_store_block(store, id, raw, XSL_MAX_BLOCK_BYTES, &length);
    XslIndexedHeader indexed;
    int indexed_ok = found == 1 && xsl_store_header(store, id, &indexed);
    if (found == 0) {
        if (by_height) {
            uint64_t below;
            if (!xsl_store_pruned_below(store, &below)) goto fail;
            if (have_header && params->height < below)
                (void)snprintf(error, sizeof error, "block at height %" PRIu64
                               " has been pruned (pruned_below_height=%" PRIu64 ")", params->height, below);
            else (void)snprintf(error, sizeof error, "block not found at height %" PRIu64, params->height);
        } else (void)snprintf(error, sizeof error, "block not found for hash %s", params->hash);
        failed = error;
        goto fail;
    }
    if (found != 1 || !indexed_ok) goto fail;
    if (params->verbose) {
        view = xsl_rpc_prevouts_open(store, &indexed);
        if (!view) goto fail;
    }
    XslBlockWire block;
    if (xsl_block_inspect(raw, length, &block) != XSL_WIRE_OK) goto fail;
    /* Buffer only what the trusted block can contribute, with an explicit
     * bound for core fields and each 32-byte transaction ID. */
    size_t cap = 512 + 2*length + block.tx_count * 68;
    out.allocation = malloc(cap);
    if (!out.allocation) goto fail;
    out.p = out.allocation;
    out.left = cap;
    out.ok = 1;
    if (!append_block(&out, &block, raw, length, id, indexed.height, view)) goto fail;
    snapshot = 0;
    if (!xsl_store_read_end(store)) goto fail;
    reply(x, "200 OK", "", out.allocation);
    free(out.allocation);
    xsl_rpc_prevouts_close(view);
    free(raw);
    return;
fail:
    if (snapshot) (void)xsl_store_read_end(store);
    free(out.allocation);
    xsl_rpc_prevouts_close(view);
    free(raw);
    error_reply(x, "200 OK", "", failed);
}

static int tx_selector(const XslRpcParams *params, XslHash id, char error[192])
{
    const char *message = NULL;
    if (params->txid_type == XSL_RPC_ABSENT) message = "missing 'txid'";
    else if (params->txid_type != XSL_RPC_VALID) message = "'txid' must be a 64-char hex string";
    else if (params->txid_len % 2) message = "bad txid hex: Odd number of digits";
    else {
        size_t n = params->txid_len < sizeof params->txid ?
                   params->txid_len : sizeof params->txid - 1;
        for (size_t i = 0; i < n; ++i) {
            if (hex_value((unsigned char)params->txid[i]) < 0) {
                (void)snprintf(error, 192, "bad txid hex: Invalid character '%c' at position %zu",
                               params->txid[i], i);
                return 0;
            }
        }
        if (params->txid_len == 2 * XSL_HASH_SIZE) {
            for (size_t i = 0; i < XSL_HASH_SIZE; ++i)
                id[i] = (uint8_t)(hex_value((unsigned char)params->txid[2*i])*16 +
                                  hex_value((unsigned char)params->txid[2*i + 1]));
            return 1;
        }
        message = "txid must be 32 bytes (64 hex chars)";
    }
    (void)snprintf(error, 192, "%s", message);
    return 0;
}

typedef struct {
    size_t skip, body_len, size;
    const uint8_t *bytes;
} TxSlice;

static void select_tx(void *ctx, const uint8_t *raw, size_t body_len, size_t size)
{
    TxSlice *slice = ctx;
    if (slice->bytes) return;
    if (slice->skip) { --slice->skip; return; }
    slice->bytes = raw;
    slice->body_len = body_len;
    slice->size = size;
}

static void get_tx(Exchange *x, const XslRpcParams *params)
{
    char error[192];
    XslHash id;
    if (!tx_selector(params, id, error)) { error_reply(x, "200 OK", "", error); return; }
    (void)snprintf(error, sizeof error, "transaction not found: %s", params->txid);
    const char *failure = "Could not read transaction";
    XslRpc *rpc = x->server;
    XslStore *store = rpc->store;
    XslMempoolSnapshot pending = {0};
    XslRpcPrevouts *view = NULL;
    TxConfirmation confirmed;
    uint8_t *block_bytes = NULL;
    Output out = {0};
    uint32_t index = 0;
    int snapshot = 0;
    TxSlice slice = {0};
    int found = rpc->read_tx ? rpc->read_tx(id, &pending) : 0;
    if (found < 0 || !xsl_store_read_begin(store)) goto done;
    snapshot = 1;
    if (found) {
        XslIndexedHeader tip;
        const XslNetworkParams *params_net = xsl_network_params(rpc->net);
        if (!params_net || !xsl_store_tip(store, &tip)) goto done;
        found = xsl_spent_inputs_current(pending.spent, pending.spent_count,
                                         add_saturating(tip.height, 1),
                                         params_net->coinbase_maturity, xsl_store_utxo, store);
    }
    if (found < 0) goto done;
    if (found) {
        slice.bytes = pending.raw;
        slice.size = pending.size;
    } else {
        int located = xsl_store_tx_location(store, id, &confirmed.height, &index);
        if (located == -2) {
            failure = "transaction not found in mempool; start the node with --txindex to look up confirmed transactions";
            goto done;
        }
        if (located == 0) { failure = error; goto done; }
        if (located != 1) goto done;
        int active = xsl_store_active_hash_at(store, confirmed.height, confirmed.block_hash);
        if (active == 0) { failure = error; goto done; }
        size_t length;
        XslIndexedHeader tip, indexed;
        block_bytes = malloc(XSL_MAX_BLOCK_BYTES);
        if (active != 1 || !block_bytes || !xsl_store_tip(store, &tip) ||
            !xsl_store_header(store, confirmed.block_hash, &indexed)) goto done;
        int have_body = xsl_store_block(store, confirmed.block_hash, block_bytes,
                                        XSL_MAX_BLOCK_BYTES, &length);
        if (have_body == 0) { failure = error; goto done; }
        if (have_body != 1) goto done;
        XslBlockWire block;
        slice.skip = index;
        if (xsl_scan_block(block_bytes, length, &block, select_tx, &slice) != XSL_WIRE_OK)
            goto done;
        if (!slice.bytes) { failure = error; goto done; }
        XslHash actual;
        xsl_wire_txid(slice.bytes, slice.body_len, actual);
        if (memcmp(actual, id, XSL_HASH_SIZE)) { failure = error; goto done; }
        confirmed.timestamp = block.header.timestamp;
        confirmed.confirmations = add_saturating(tip.height < confirmed.height ? 0 :
                                                 tip.height - confirmed.height, 1);
        view = xsl_rpc_prevouts_open(store, &indexed);
        if (!view) goto done;
    }

    size_t cap = 512 + 2*slice.size;
    out.allocation = malloc(cap);
    if (!out.allocation) goto done;
    out.p = out.allocation;
    out.left = cap;
    out.ok = 1;
    print(&out, "{\"ok\":true,\"result\":");
    if (!append_tx(&out, slice.bytes, slice.size, index, view,
                   found ? &pending : NULL, found ? NULL : &confirmed)) goto done;
    print(&out, "}");
    if (out.ok) failure = NULL;
done:
    xsl_rpc_prevouts_close(view);
    xsl_mempool_snapshot_clear(&pending);
    free(block_bytes);
    if (snapshot && !xsl_store_read_end(store)) failure = "Could not read transaction";
    if (failure) error_reply(x, "200 OK", "", failure);
    else reply(x, "200 OK", "", out.allocation);
    free(out.allocation);
}

static const char *wire_error(XslWireStatus status)
{
    switch (status) {
    case XSL_WIRE_EOF: return "unexpected end of input";
    case XSL_WIRE_NONCANONICAL: return "non-canonical varint encoding";
    case XSL_WIRE_OVERFLOW: return "varint overflow";
    case XSL_WIRE_TRAILING: return "trailing bytes after decode";
    case XSL_WIRE_BOUNDS: return "value out of bounds";
    case XSL_WIRE_OK: return NULL;
    }
    return "unknown wire error";
}

typedef enum { SUBMISSION_TX, SUBMISSION_BLOCK, SUBMISSION_BUMP } SubmissionKind;

static const char *decode_submission(const XslRpcText *text, SubmissionKind kind,
                                      uint8_t **data, size_t *size, char error[192])
{
    const char *label = kind == SUBMISSION_BLOCK ? "block" : kind == SUBMISSION_BUMP ? "bump" : "tx";
    if (!text->start) {
        (void)snprintf(error, 192, "missing %s_hex", label);
        return error;
    }
    size_t len;
    if (!xsl_rpc_json_text(text, NULL, 0, &len)) return "RPC resource unavailable";
    unsigned limit = kind == SUBMISSION_BLOCK ? XSL_MAX_BLOCK_BYTES :
                     kind == SUBMISSION_BUMP ? XSL_MAX_TX_BUMP_BYTES : XSL_MAX_TRANSACTION_BYTES;
    if (len > 2U * limit) {
        if (kind == SUBMISSION_BLOCK)
            (void)snprintf(error, 192, "block_hex exceeds 1 MB hard limit (%zu > %u)",
                           len, 2U * XSL_MAX_BLOCK_BYTES);
        else (void)snprintf(error, 192, "%s_hex exceeds %s (%u bytes)", label,
                            kind == SUBMISSION_BUMP ? "MAX_TX_BUMP_LEN" : "MAX_TX_SIZE", limit);
        return error;
    }
    if (len % 2) {
        (void)snprintf(error, 192, "bad %s hex: Odd number of digits", label);
        return error;
    }
    char *encoded = malloc(len + 1);
    uint8_t *raw = malloc(len / 2 + 1);
    const char *failed = NULL;
    if (!encoded || !raw || !xsl_rpc_json_text(text, encoded, len + 1, &len))
        failed = "RPC resource unavailable";
    int value = 0;
    for (size_t i = 0; !failed && i < len; ++i) {
        int nibble = hex_value((unsigned char)encoded[i]);
        if (nibble < 0) {
            (void)snprintf(error, 192, "bad %s hex: Invalid character '%c' at position %zu",
                           label, encoded[i], i);
            failed = error;
        } else if (i % 2) raw[i / 2] = (uint8_t)(16 * value + nibble);
        else value = nibble;
    }
    free(encoded);
    if (failed) free(raw);
    else { *data = raw; *size = len / 2; }
    return failed;
}

static void submit_tx(Exchange *x, const XslRpcParams *params)
{
    char error[192];
    uint8_t *raw = NULL;
    size_t size;
    const char *failure;
    if (!params->tx_hex.start) failure = "missing tx_hex";
    else if (params->fast_fluff_type == XSL_RPC_WRONG_TYPE) failure = "'fast_fluff' must be a boolean";
    else failure = decode_submission(&params->tx_hex, SUBMISSION_TX, &raw, &size, error);
    if (!failure) {
        XslTxWire tx;
        const char *wire = wire_error(xsl_tx_inspect(raw, size, &tx));
        if (wire) {
            (void)snprintf(error, sizeof error, "decode tx failed: %s", wire);
            failure = error;
        } else {
            XslHash id;
            uint64_t fee;
            XslRpc *rpc = x->server;
            failure = rpc->submit_tx ?
                rpc->submit_tx(rpc->net, rpc->store, raw, size, params->fast_fluff, id, &fee)
                : "transaction submission unavailable";
            if (!failure) {
                char id_hex[65], result[192];
                hexstr(id, XSL_HASH_SIZE, id_hex);
                (void)snprintf(result, sizeof result,
                               "{\"ok\":true,\"result\":{\"txid\":\"%s\",\"fee\":%" PRIu64
                               ",\"bytes\":%zu,\"fast_fluff\":%s}}",
                               id_hex, fee, size, params->fast_fluff ? "true" : "false");
                reply(x, "200 OK", "", result);
            }
        }
    }
    free(raw);
    if (failure) error_reply(x, "200 OK", "", failure);
}

static void submit_block(Exchange *x, const XslRpcParams *params)
{
    uint8_t *raw = NULL;
    size_t size;
    char error[192];
    const char *failure = decode_submission(&params->block_hex, SUBMISSION_BLOCK, &raw, &size, error);
    if (!failure) {
        XslBlockWire block;
        const char *wire = wire_error(xsl_block_inspect(raw, size, &block));
        if (wire) {
            (void)snprintf(error, sizeof error, "decode block failed: %s", wire);
            failure = error;
        } else {
            XslRpc *rpc = x->server;
            XslIndexedHeader accepted;
            int became_tip;
            failure = rpc->submit_block ?
                rpc->submit_block(rpc->net, rpc->store, &rpc->block_proof, raw, size, &block,
                                  &accepted, &became_tip, 0, error) : "block submission unavailable";
            if (!failure) {
                char hash[65], result[192];
                hexstr(accepted.id, XSL_HASH_SIZE, hash);
                (void)snprintf(result, sizeof result,
                               "{\"ok\":true,\"result\":{\"height\":%" PRIu64
                               ",\"hash\":\"%s\",\"became_tip\":%s}}",
                               accepted.height, hash, became_tip ? "true" : "false");
                reply(x, "200 OK", "", result);
            }
        }
    }
    free(raw);
    if (failure) error_reply(x, "200 OK", "", failure);
}

static void bump_tx(Exchange *x, const XslRpcParams *params)
{
    uint8_t *raw = NULL;
    size_t len;
    char error[192];
    const char *failure = decode_submission(&params->bump_hex, SUBMISSION_BUMP, &raw, &len, error);
    XslRpc *rpc = x->server;
    if (!failure) {
        XslTxBumpWire wire;
        XslWireStatus status = xsl_tx_bump_inspect(raw, len, &wire);
        if (status != XSL_WIRE_OK) {
            (void)snprintf(error, sizeof error, "decode TxBump failed: %s", wire_error(status));
            failure = error;
        }
    }
    if (!failure) {
        XslRbfOutcome result;
        failure = rpc->submit_bump ? rpc->submit_bump(rpc->net, rpc->store, raw, len, &result, error)
                                   : "fee bump unavailable";
        if (!failure) {
            size_t cap = 256 + 67 * result.replaced_count;
            char *buffer = malloc(cap);
            if (!buffer) failure = "RPC resource unavailable";
            else {
                char hash[65];
                hexstr(result.txid, XSL_HASH_SIZE, hash);
                Output out = {.p = buffer, .left = cap, .ok = 1};
                print(&out, "{\"ok\":true,\"result\":{\"txid\":\"%s\",\"fee\":%" PRIu64
                            ",\"bytes\":%zu,\"replaced_txids\":[", hash, result.fee, result.bytes);
                for (size_t i = 0; i < result.replaced_count; ++i) {
                    hexstr(result.replaced[i], XSL_HASH_SIZE, hash);
                    print(&out, "%s\"%s\"", i ? "," : "", hash);
                }
                print(&out, "]}}");
                if (out.ok) reply(x, "200 OK", "", buffer);
                else failure = "RPC resource unavailable";
                free(buffer);
            }
        }
    }
    free(raw);
    if (failure) error_reply(x, "200 OK", "", failure);
}

static const char *payout_address(const XslRpcText *field, XslNetwork net, uint8_t *version,
                                  XslHash payout, char *error, size_t capacity)
{
    if (!field->start) return "missing address";
    char text[XSL_ADDRESS_TEXT_MAX];
    size_t length;
    int encoded_network;
    if (!xsl_rpc_json_text(field, text, sizeof text, &length) || length >= sizeof text ||
        !xsl_address_parse(text, &encoded_network, version, payout))
        return "invalid address format (expected Bech32m xsl1.../txsl1.../dxsl1... or xsl1:<64-hex>)";
    if (encoded_network == -1 || encoded_network == (int)net) return NULL;
    static const char *const labels[] = {
        [XSL_MAINNET] = "Mainnet", [XSL_TESTNET] = "Testnet", [XSL_DEVNET] = "Devnet"
    };
    static const char *const prefixes[] = {
        [XSL_MAINNET] = "xsl", [XSL_TESTNET] = "txsl", [XSL_DEVNET] = "dxsl"
    };
    (void)snprintf(error, capacity, "address network mismatch: address is for %s (%s1...), "
                   "but active network is %s (%s1...)", labels[encoded_network],
                   prefixes[encoded_network], labels[net], prefixes[net]);
    return error;
}

/* Called within a read snapshot; known headers alone are not a usable tip. */
static int mainnet_tip_ready(XslRpc *rpc, XslStore *store, const XslIndexedHeader *tip)
{
    XslIndexedHeader best;
    return tip->height > 0 && rpc->peer_count && rpc->peer_count() &&
           xsl_store_best_header(store, &best, NULL) &&
           !memcmp(tip->id, best.id, XSL_HASH_SIZE);
}

static const char mainnet_sync_error[] =
    "mainnet mining requires a peer and a non-genesis validated tip matching the best header";

static const char *prepare_rpc_template(XslRpc *rpc, XslStore *store, uint8_t version,
                                         const XslHash payout, uint8_t *raw,
                                         XslHeaderContext *context, size_t *len, char error[192])
{
    *len = 0;
    uint64_t future_min = 0;
    time_t now = time(NULL);
    if (raw && rpc->prepare_template && now >= 0 && xsl_store_read_begin(store)) {
        XslIndexedHeader parent;
        if (xsl_store_tip(store, &parent)) {
            if (rpc->net == XSL_MAINNET && !mainnet_tip_ready(rpc, store, &parent)) {
                if (!xsl_store_read_end(store)) return "Could not read mining tip";
                return mainnet_sync_error;
            }
            *len = rpc->prepare_template(rpc->net, store, &parent, (uint64_t)now,
                                          version, payout, raw, context, &future_min);
        }
        if (!xsl_store_read_end(store)) { *len = 0; future_min = 0; }
    }
    if (*len) return NULL;
    if (!future_min) return "Could not build block template";
    uint64_t max_time = add_saturating((uint64_t)now, XSL_MAX_FUTURE_BLOCK_TIME);
    (void)snprintf(error, 192,
                   "invalid timestamp: minimum valid block timestamp %" PRIu64
                   " (MTP+1) exceeds local max future timestamp %" PRIu64 " (wait %" PRIu64 "s)",
                   future_min, max_time, future_min - max_time);
    return error;
}

static void get_block_template(Exchange *x, const XslRpcParams *params)
{
    XslRpc *rpc = x->server;
    if (rpc->net == XSL_MAINNET && !rpc->enable_mainnet_mining) {
        error_reply(x, "200 OK", "", "mainnet mining is not enabled in the C node");
        return;
    }
    uint8_t version;
    XslHash payout;
    char error[192];
    const char *failure = payout_address(&params->address, rpc->net, &version, payout,
                                          error, sizeof error);
    if (failure) { error_reply(x, "200 OK", "", failure); return; }

    uint8_t *raw = malloc(XSL_MAX_BLOCK_BYTES);
    XslHeaderContext context;
    size_t len;
    failure = prepare_rpc_template(rpc, rpc->store, version, payout, raw, &context, &len, error);
    if (!failure) {
        failure = "Could not build block template";
        XslHeader *h = &context.entry.header;
        size_t tx_count;
        uint64_t nonce;
        if (!xsl_mining_random_nonce(&nonce)) failure = "OS nonce entropy unavailable";
        else if (len > XSL_HEADER_SIZE &&
                 xsl_block_count_prefix(raw + XSL_HEADER_SIZE, len - XSL_HEADER_SIZE,
                                        &tx_count) == XSL_WIRE_OK) {
            h->nonce = nonce;
            xsl_header_encode(h, raw);
            char parent[65], merkle[65], seed[65], header[2 * XSL_HEADER_SIZE + 1];
            hexstr(h->prev_hash, XSL_HASH_SIZE, parent);
            hexstr(h->merkle_root, XSL_HASH_SIZE, merkle);
            hexstr(context.seed, XSL_HASH_SIZE, seed);
            hexstr(raw, XSL_HEADER_SIZE, header);
            size_t cap = 1024 + 2 * len;
            char *result = malloc(cap);
            if (result) {
                Output out = {.p = result, .left = cap, .ok = 1};
                print(&out, "{\"ok\":true,\"result\":{\"height\":%" PRIu64
                     ",\"prev_hash\":\"%s\",\"merkle_root\":\"%s\",\"timestamp\":%" PRIu64
                     ",\"target_bits\":\"0x%08" PRIx32 "\",\"target_bits_u32\":%" PRIu32
                     ",\"seed_hash\":\"%s\",\"tx_count\":%zu,\"header_hex\":\"%s\",\"block_hex\":\"",
                     context.entry.height, parent, merkle, h->timestamp,
                     h->target_bits, h->target_bits, seed, tx_count, header);
                if (out.ok && out.left >= 2 * len + sizeof "\"}}") {
                    hexstr(raw, len, out.p);
                    memcpy(out.p + 2 * len, "\"}}", sizeof "\"}}");
                    reply(x, "200 OK", "", result);
                    failure = NULL;
                }
                free(result);
            }
        }
    }
    free(raw);
    if (failure) error_reply(x, "200 OK", "", failure);
}

static int mining_stopped(void *opaque)
{
    XslRpc *rpc = opaque;
    struct pollfd wake = {rpc->wake[0], POLLIN, 0};
    int status;
    do { status = poll(&wake, 1, 0); } while (status < 0 && errno == EINTR);
    return status != 0;
}

static int mainnet_parent_current(XslRpc *rpc, const XslHash expected)
{
    XslIndexedHeader tip;
    XslStore *store = rpc->mine_store;
    if (!xsl_store_read_begin(store)) return 0;
    int current = xsl_store_tip(store, &tip) && mainnet_tip_ready(rpc, store, &tip) &&
                  !memcmp(tip.id, expected, XSL_HASH_SIZE);
    return xsl_store_read_end(store) && current;
}

static XslMineStatus search_mainnet(XslRpc *rpc, XslRpcPow *miner, XslHeaderContext *context,
                                    uint64_t *hashes)
{
    enum { BATCH = 2048 };
    XslHeader *header = &context->entry.header;
    *hashes = 0;
    while (!mining_stopped(rpc) && mainnet_parent_current(rpc, header->prev_hash)) {
        uint64_t count = 0;
        XslMineStatus result = xsl_rpc_pow_search_bounded(miner, context->seed, header,
                                                           BATCH, &count, mining_stopped, rpc);
        *hashes = add_saturating(*hashes, count);
        if (result != XSL_MINE_EXHAUSTED) return result;
        header->nonce += BATCH;
    }
    return XSL_MINE_CANCELLED;
}

static void mine_request(XslRpc *rpc, const RpcMineJob *job)
{
    Exchange x = {.server = rpc, .fd = job->fd};
    const char *failure = NULL;
    XslRpcPow *miner = xsl_rpc_pow_create(job->threads, job->full_mem);
    uint8_t *raw = malloc(XSL_MAX_BLOCK_BYTES);
    XslProof *verification = NULL;
    enum { MAX_ROW = 224 };
    size_t cap = 128 + job->blocks * MAX_ROW;
    char *result = malloc(cap), err[192];
    Output out = {.p = result, .left = cap, .ok = result != NULL};
    if (!miner || !raw || !result) failure = "RandomX mining resource unavailable";
    print(&out, "{\"ok\":true,\"result\":{\"mined\":[");
    for (unsigned i = 0; !failure && i < job->blocks; ++i) {
        if (mining_stopped(rpc)) { failure = "node is shutting down"; break; }
        XslHeaderContext context;
        size_t len;
        failure = prepare_rpc_template(rpc, rpc->mine_store, job->version, job->payout,
                                       raw, &context, &len, err);
        if (failure) break;
        uint64_t hashes;
        int mainnet = rpc->net == XSL_MAINNET;
        XslMineStatus mined = mainnet ? search_mainnet(rpc, miner, &context, &hashes) :
            xsl_rpc_pow_search(miner, context.seed, &context.entry.header, &hashes, mining_stopped, rpc);
        if (mined != XSL_MINE_FOUND || mining_stopped(rpc)) {
            failure = mined == XSL_MINE_CANCELLED || mining_stopped(rpc) ?
                      "mining cancelled" : "RandomX mining resource unavailable";
            break;
        }
        if (mainnet && !mainnet_parent_current(rpc, context.entry.header.prev_hash)) {
            failure = "active mining tip changed; retry";
            break;
        }
        xsl_header_encode(&context.entry.header, raw);
        XslBlockWire block;
        XslIndexedHeader accepted;
        int became_tip;
        if (xsl_block_inspect(raw, len, &block) != XSL_WIRE_OK || !rpc->submit_block) {
            failure = "Could not submit mined block";
            break;
        }
        failure = rpc->submit_block(rpc->net, rpc->mine_store, &verification, raw,
                                    len, &block, &accepted, &became_tip, mainnet, err);
        if (!failure) {
            char hash[65];
            hexstr(accepted.id, XSL_HASH_SIZE, hash);
            print(&out, "%s{\"height\":%" PRIu64 ",\"hash\":\"%s\",\"txs\":%zu,\"bytes\":%zu,"
                        "\"hashes\":%" PRIu64 ",\"threads\":%u,\"full_mem\":%s}",
                        i ? "," : "", accepted.height, hash, block.tx_count, len, hashes,
                        job->threads, job->full_mem ? "true" : "false");
        }
    }
    xsl_rpc_pow_destroy(miner);
    xsl_proof_destroy(verification);
    free(raw);
    if (!mining_stopped(rpc)) {
        print(&out, "]}}");
        if (failure || !out.ok) error_reply(&x, "200 OK", "", failure ? failure : "RPC resource unavailable");
        else reply(&x, "200 OK", "", result);
    }
    free(result);
}

static void *serve_mining(void *opaque)
{
    XslRpc *rpc = opaque;
    pthread_mutex_lock(&rpc->mine_lock);
    while (!rpc->mine_stopping) {
        while (rpc->mine_job.fd < 0 && !rpc->mine_stopping)
            pthread_cond_wait(&rpc->mine_ready, &rpc->mine_lock);
        if (rpc->mine_stopping) break;
        RpcMineJob job = rpc->mine_job;
        pthread_mutex_unlock(&rpc->mine_lock);
        mine_request(rpc, &job);
        /* Finish this job before accepting another; both fd copies refer
         * to the same connection, but the accept thread owns its original. */
        pthread_mutex_lock(&rpc->mine_lock);
        close(job.fd);
        rpc->mine_job.fd = -1;
    }
    if (rpc->mine_job.fd >= 0) close(rpc->mine_job.fd);
    rpc->mine_job.fd = -1;
    pthread_mutex_unlock(&rpc->mine_lock);
    return NULL;
}

static void start_mine_request(Exchange *x, const XslRpcParams *params)
{
    XslRpc *rpc = x->server;
    if (rpc->net == XSL_MAINNET && !rpc->enable_mainnet_mining) {
        error_reply(x, "200 OK", "", "mainnet mining is not enabled in the C node");
        return;
    }
    RpcMineJob job = {.fd = -1, .blocks = 1, .threads = 1, .full_mem = params->full_mem};
    char error[192];
    const char *failure = payout_address(&params->address, rpc->net, &job.version, job.payout,
                                          error, sizeof error);
    if (!failure) {
        if (params->blocks_type == XSL_RPC_WRONG_TYPE ||
            (params->blocks_type == XSL_RPC_VALID && (!params->blocks || params->blocks > 100)))
            failure = "'blocks' must be an integer between 1 and 100";
        else if (params->threads_type == XSL_RPC_WRONG_TYPE ||
            (params->threads_type == XSL_RPC_VALID &&
             (!params->threads || params->threads > XSL_RPC_POW_MAX_THREADS)))
            failure = "'threads' must be an integer between 1 and 64";
        else if (params->full_mem_type == XSL_RPC_WRONG_TYPE) failure = "'full_mem' must be a boolean";
    }
    if (!failure) {
        if (params->blocks_type == XSL_RPC_VALID) job.blocks = (unsigned)params->blocks;
        if (params->threads_type == XSL_RPC_VALID) job.threads = (unsigned)params->threads;
        pthread_mutex_lock(&rpc->mine_lock);
        if (rpc->mine_stopping) failure = "node is shutting down";
        else if (rpc->mine_job.fd >= 0) failure = "another RPC mine operation is already in progress";
        else {
            job.fd = fcntl(x->fd, F_DUPFD_CLOEXEC, 0);
            if (job.fd < 0) failure = "RPC resource unavailable";
            else {
                rpc->mine_job = job;
                pthread_cond_signal(&rpc->mine_ready);
            }
        }
        pthread_mutex_unlock(&rpc->mine_lock);
    }
    if (failure) error_reply(x, "200 OK", "", failure);
}

enum { ADDR_FILTER_MAX = 1000 };

static const char *wallet_filter(const XslRpcParams *params, XslRpcAddress *rows,
                                 size_t *count, char error[192])
{
    if (params->addr_hashes_type == XSL_RPC_ABSENT)
        return "missing required 'addr_hashes' array (pass an explicit list of 64-char hex address hashes)";
    if (params->addr_hashes_type != XSL_RPC_VALID)
        return "'addr_hashes' must be an array of 64-char hex strings";
    XslRpcText strings[ADDR_FILTER_MAX];
    size_t n;
    if (!xsl_rpc_json_string_array(&params->addr_hashes, strings, ADDR_FILTER_MAX, &n))
        return "'addr_hashes' must be an array of 64-char hex strings";
    if (n > ADDR_FILTER_MAX) {
        (void)snprintf(error, 192, "'addr_hashes' exceeds maximum length (%zu > %d)", n, ADDR_FILTER_MAX);
        return error;
    }
    *count = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!strings[i].start) return "'addr_hashes' entries must be hex strings";
        char small[2 * XSL_HASH_SIZE + 1];
        char *text = small;
        size_t len;
        if (!xsl_rpc_json_text(&strings[i], small, sizeof small, &len))
            return "'addr_hashes' entries must be hex strings";
        if (len % 2) return "invalid hex in 'addr_hashes': Odd number of digits";
        if (len >= sizeof small) {
            text = malloc(len + 1);
            if (!text) return "RPC resource unavailable";
            if (!xsl_rpc_json_text(&strings[i], text, len + 1, &len)) {
                free(text);
                return "'addr_hashes' entries must be hex strings";
            }
        }
        XslHash hash;
        size_t pos;
        for (pos = 0; pos < len; pos += 2) {
            int hi = hex_value((unsigned char)text[pos]);
            int lo = hex_value((unsigned char)text[pos + 1]);
            if (hi < 0 || lo < 0) {
                size_t bad = pos + (hi >= 0);
                (void)snprintf(error, 192, "invalid hex in 'addr_hashes': Invalid character '%c' at position %zu",
                               text[bad], bad);
                break;
            }
            if (len == 2 * XSL_HASH_SIZE) hash[pos / 2] = (uint8_t)(hi * 16 + lo);
        }
        if (text != small) free(text);
        if (pos < len) return error;
        if (len != 2 * XSL_HASH_SIZE) return "'addr_hashes' entries must be 32 bytes (64 hex chars)";
        size_t at = 0;
        for (; at < *count; ++at) if (!memcmp(rows[at].hash, hash, XSL_HASH_SIZE)) break;
        if (at == *count) {
            memcpy(rows[at].hash, hash, XSL_HASH_SIZE);
            rows[at].seen = 0;
            ++*count;
        }
    }
    return NULL;
}

typedef struct { Output *out; uint64_t next_height; uint8_t maturity; int comma; } WalletUtxos;

static void json_hash_bytes(Output *out, const XslHash hash)
{
    print(out, "[");
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i)
        print(out, "%s%u", i ? "," : "", (unsigned)hash[i]);
    print(out, "]");
}

static int wallet_coin(void *opaque, const XslUtxo *coin)
{
    WalletUtxos *wallet = opaque;
    Output *out = wallet->out;
    int mature = !coin->coinbase ||
                  wallet->next_height >= add_saturating(coin->point.height, wallet->maturity);
    print(out, "%s{\"outpoint\":{\"height\":%" PRIu64 ",\"tx_index\":%" PRIu32
               ",\"out_index\":%" PRIu32 "},\"utxo\":{\"txid\":", wallet->comma ? "," : "",
               coin->point.height, coin->point.tx_index, coin->point.out_index);
    json_hash_bytes(out, coin->output.creating_txid);
    print(out, ",\"output\":{\"addr_version\":%u,\"addr_hash\":", (unsigned)coin->output.address_version);
    json_hash_bytes(out, coin->output.address_hash);
    print(out, ",\"amount\":%" PRIu64 "},\"is_coinbase\":%s},\"mature\":%s}",
               coin->output.amount, coin->coinbase ? "true" : "false", mature ? "true" : "false");
    wallet->comma = 1;
    return out->ok;
}

static int read_seen_addresses(XslRpc *rpc, XslRpcAddress *rows, size_t count)
{
    if (!rpc->seen_pool) return 0;
    /* A writer may commit and prune the pool while this read snapshot is
     * open. Retry rather than return a false negative between the two views. */
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        if (!xsl_store_read_begin(rpc->store)) return 0;
        XslIndexedHeader tip, latest;
        int ok = xsl_store_tip(rpc->store, &tip);
        for (size_t i = 0; ok && i < count; ++i) {
            rows[i].seen = xsl_store_seen_address(rpc->store, rows[i].hash);
            if (rows[i].seen < 0) ok = 0;
        }
        if (ok) ok = rpc->seen_pool(rpc->store, add_saturating(tip.height, 1), rows, count);
        if (!xsl_store_read_end(rpc->store) || !ok || !xsl_store_tip(rpc->store, &latest)) return 0;
        if (!memcmp(tip.id, latest.id, XSL_HASH_SIZE)) return 1;
    }
    return 0;
}

static void wallet_addresses(Exchange *x, const XslRpcParams *params, int seen_only)
{
    XslRpcAddress rows[ADDR_FILTER_MAX];
    char error[192];
    size_t count;
    const char *failure = wallet_filter(params, rows, &count, error);
    if (failure) { error_reply(x, "200 OK", "", failure); return; }
    if (!count) { reply(x, "200 OK", "", "{\"ok\":true,\"result\":[]}"); return; }

    XslRpc *rpc = x->server;
    const XslNetworkParams *network = xsl_network_params(rpc->net);
    char *buffer = malloc(4096);
    Output out = {.p = buffer, .left = 4096, .ok = buffer != NULL, .allocation = buffer};
    print(&out, "{\"ok\":true,\"result\":[");
    int ok = out.ok && network;
    if (ok && seen_only) ok = read_seen_addresses(rpc, rows, count);
    else if (ok && (ok = xsl_store_read_begin(rpc->store))) {
        XslIndexedHeader tip;
        ok = xsl_store_tip(rpc->store, &tip);
        if (ok) {
            WalletUtxos wallet = {&out, add_saturating(tip.height, 1), network->coinbase_maturity, 0};
            for (size_t i = 0; ok && i < count; ++i)
                ok = xsl_store_visit_address_utxos(rpc->store, rows[i].hash, wallet_coin, &wallet);
        }
        if (!xsl_store_read_end(rpc->store)) ok = 0;
    }
    if (ok && seen_only) {
        int comma = 0;
        for (size_t i = 0; i < count; ++i) {
            if (!rows[i].seen) continue;
            char hash[65];
            hexstr(rows[i].hash, XSL_HASH_SIZE, hash);
            print(&out, "%s\"%s\"", comma ? "," : "", hash);
            comma = 1;
        }
    }
    print(&out, "]}");
    if (ok && out.ok) reply(x, "200 OK", "", out.allocation);
    else error_reply(x, "200 OK", "", seen_only ? "Could not read seen addresses" : "Could not read address UTXOs");
    free(out.allocation);
}

typedef struct {
    const XslRpcAddress *addresses;
    size_t address_count, remaining;
    uint64_t skip, tip;
    Exchange *exchange;
    Output *out;
    int comma;
} AddressHistory;

static int history_address_cmp(const void *a, const void *b)
{
    const XslRpcAddress *left = a, *right = b;
    return memcmp(left->hash, right->hash, XSL_HASH_SIZE);
}

static int history_matches(const AddressHistory *history, const XslHash hash)
{
    XslRpcAddress key;
    memcpy(key.hash, hash, XSL_HASH_SIZE);
    return bsearch(&key, history->addresses, history->address_count, sizeof key,
                   history_address_cmp) != NULL;
}

static int history_can_continue(const AddressHistory *history)
{
    int64_t now = millis();
    struct pollfd wake = {history->exchange->server->wake[0], POLLIN, 0};
    return now >= 0 && now < history->exchange->deadline && poll(&wake, 1, 0) == 0;
}

static int64_t net_amount(uint64_t in, uint64_t out)
{
    if (out >= in) {
        uint64_t value = out - in;
        return value > INT64_MAX ? INT64_MAX : (int64_t)value;
    }
    uint64_t value = in - out;
    return value > INT64_MAX ? INT64_MIN : -(int64_t)value;
}

static void history_outputs(Output *out, const XslOutput *outputs, const uint8_t *owned,
                            size_t count, int include_owned)
{
    int comma = 0;
    for (size_t i = 0; i < count; ++i) {
        if (owned[i] != include_owned) continue;
        char hash[65];
        hexstr(outputs[i].address, XSL_HASH_SIZE, hash);
        print(out, "%s{\"out_index\":%zu,\"addr_hash\":\"%s\",\"amount\":%" PRIu64 "}",
              comma ? "," : "", i, hash, outputs[i].amount);
        comma = 1;
    }
}

/* Pending inputs are the exact coins captured at admission. Confirmed inputs
 * are resolved from the historical block, never the wallet's current UTXOs. */
static int history_transaction(AddressHistory *history, const uint8_t *bytes, size_t len,
                               const XslUtxo *spent, size_t spent_count,
                               const XslIndexedHeader *block, XslRpcPrevouts *view)
{
    XslOutPoint inputs[XSL_MAX_TX_IO];
    XslOutput outputs[XSL_MAX_TX_IO], prevs[XSL_MAX_TX_IO];
    uint8_t owned_in[XSL_MAX_TX_IO], owned_out[XSL_MAX_TX_IO];
    XslTxFields fields = {.inputs = inputs, .outputs = outputs};
    XslTxWire summary;
    if (xsl_read_tx_fields(bytes, len, &fields, &summary) != XSL_WIRE_OK) return 0;

    uint64_t total_in = 0, total_out = 0, wallet_in = 0, wallet_out = 0;
    size_t wallet_inputs = 0, wallet_outputs = 0;
    int resolved = 1;
    for (size_t i = 0; !summary.is_coinbase && i < summary.input_count; ++i) {
        int found = 0;
        if (block) found = view ? xsl_rpc_prevout(view, &inputs[i], &prevs[i]) : -1;
        else if (i < spent_count) {
            const XslSpentOutput *coin = &spent[i].output;
            prevs[i].amount = coin->amount;
            memcpy(prevs[i].address, coin->address_hash, XSL_HASH_SIZE);
            found = 1;
        }
        if (found < 0) return 0;
        owned_in[i] = 0;
        if (!found) { resolved = 0; continue; }
        total_in = add_saturating(total_in, prevs[i].amount);
        if (history_matches(history, prevs[i].address)) {
            wallet_in = add_saturating(wallet_in, prevs[i].amount);
            owned_in[i] = 1;
            ++wallet_inputs;
        }
    }
    for (size_t i = 0; i < summary.output_count; ++i) {
        total_out = add_saturating(total_out, outputs[i].amount);
        owned_out[i] = (uint8_t)history_matches(history, outputs[i].address);
        if (owned_out[i]) {
            wallet_out = add_saturating(wallet_out, outputs[i].amount);
            ++wallet_outputs;
        }
    }
    if (!wallet_inputs && !wallet_outputs) return 1;
    if (history->skip) { --history->skip; return 1; }

    const char *direction = summary.is_coinbase ? "mined" :
                            wallet_inputs ? (wallet_outputs == summary.output_count ? "self" : "sent") :
                            "received";
    uint64_t fee = !summary.is_coinbase && resolved && total_in >= total_out ? total_in - total_out : 0;
    XslHash txid;
    char txid_hex[65];
    xsl_wire_txid(bytes, summary.body_len, txid);
    hexstr(txid, XSL_HASH_SIZE, txid_hex);
    Output *out = history->out;
    print(out, "%s{\"txid\":\"%s\",\"direction\":\"%s\",\"amount\":%" PRId64 ",\"fee\":%" PRIu64,
          history->comma ? "," : "", txid_hex, direction, net_amount(wallet_in, wallet_out), fee);
    if (block)
        print(out, ",\"block_height\":%" PRIu64 ",\"timestamp\":%" PRIu64 ",\"confirmations\":%" PRIu64,
              block->height, block->header.timestamp, add_saturating(history->tip - block->height, 1));
    else print(out, ",\"block_height\":null,\"timestamp\":null,\"confirmations\":0");
    print(out, ",\"coinbase\":%s,\"wallet_outputs\":[", summary.is_coinbase ? "true" : "false");
    history_outputs(out, outputs, owned_out, summary.output_count, 1);
    print(out, "],\"wallet_inputs\":[");
    int comma = 0;
    for (size_t i = 0; !summary.is_coinbase && i < summary.input_count; ++i) {
        if (!owned_in[i]) continue;
        char hash[65];
        hexstr(prevs[i].address, XSL_HASH_SIZE, hash);
        print(out, "%s{\"outpoint\":{\"height\":%" PRIu64 ",\"tx_index\":%" PRIu32
                   ",\"out_index\":%" PRIu32 "},\"addr_hash\":\"%s\",\"amount\":%" PRIu64 "}",
              comma ? "," : "", inputs[i].height, inputs[i].tx_index, inputs[i].out_index,
              hash, prevs[i].amount);
        comma = 1;
    }
    print(out, "],\"external_outputs\":[");
    history_outputs(out, outputs, owned_out, summary.output_count, 0);
    print(out, "],\"raw_hex\":\"");
    if (!reserve(out, 2 * len + sizeof "\"}")) return 0;
    hexstr(bytes, len, out->p);
    out->p += 2 * len;
    out->left -= 2 * len;
    print(out, "\"}");
    history->comma = 1;
    --history->remaining;
    return out->ok;
}

static int history_pending(void *opaque, const uint8_t *bytes, size_t len,
                            const XslUtxo *spent, size_t spent_count)
{
    AddressHistory *history = opaque;
    if (!history_can_continue(history) ||
        !history_transaction(history, bytes, len, spent, spent_count, NULL, NULL)) return -1;
    return history->remaining != 0;
}

typedef struct { const uint8_t *bytes; size_t len; } HistorySlice;
typedef struct { HistorySlice items[XSL_MAX_BLOCK_TX]; size_t count; } HistoryBlock;

static void history_slice(void *opaque, const uint8_t *bytes, size_t body_len, size_t len)
{
    (void)body_len;
    HistoryBlock *block = opaque;
    if (block->count < XSL_MAX_BLOCK_TX) block->items[block->count++] = (HistorySlice){bytes, len};
}

static int history_confirmed(XslStore *store, AddressHistory *history, XslIndexedHeader block)
{
    if (!history->remaining) return 1;
    uint64_t below;
    if (!xsl_store_pruned_below(store, &below)) return 0;
    if (block.height < below) return 1;
    uint8_t *raw = malloc(XSL_MAX_BLOCK_BYTES);
    HistoryBlock *slices = malloc(sizeof *slices);
    int ok = raw && slices;
    while (ok && history->remaining) {
        size_t length;
        XslBlockWire info;
        slices->count = 0;
        if (!history_can_continue(history) ||
            xsl_store_block(store, block.id, raw, XSL_MAX_BLOCK_BYTES, &length) != 1 ||
            xsl_scan_block(raw, length, &info, history_slice, slices) != XSL_WIRE_OK) {
            ok = 0;
            break;
        }
        XslRpcPrevouts *view = info.tx_count > 1 ? xsl_rpc_prevouts_open(store, &block) : NULL;
        if (info.tx_count > 1 && !view) { ok = 0; break; }
        for (size_t i = slices->count; i && ok && history->remaining; --i) {
            const HistorySlice *row = &slices->items[i - 1];
            ok = history_transaction(history, row->bytes, row->len, NULL, 0, &block, view);
        }
        xsl_rpc_prevouts_close(view);
        if (!ok || !history->remaining || block.height == below) break;
        XslIndexedHeader previous;
        ok = xsl_store_header(store, block.header.prev_hash, &previous) &&
             previous.height == block.height - 1;
        if (ok) block = previous;
    }
    free(slices);
    free(raw);
    return ok;
}

static void address_history(Exchange *x, const XslRpcParams *params)
{
    XslRpcAddress rows[ADDR_FILTER_MAX];
    size_t count = 0;
    char error[192];
    const char *failure = params->addr_hashes_type == XSL_RPC_ABSENT ? NULL :
                          wallet_filter(params, rows, &count, error);
    if (!failure) {
        if (params->include_mempool_type == XSL_RPC_WRONG_TYPE) failure = "'include_mempool' must be a boolean";
        else if (params->limit_type == XSL_RPC_WRONG_TYPE) failure = "'limit' must be a positive integer";
        else if (params->limit_type == XSL_RPC_VALID && !params->limit) failure = "'limit' must be at least 1";
        else if (params->offset_type == XSL_RPC_WRONG_TYPE) failure = "'offset' must be a non-negative integer";
    }
    if (failure) { error_reply(x, "200 OK", "", failure); return; }
    if (!count) { reply(x, "200 OK", "", "{\"ok\":true,\"result\":[]}"); return; }
    qsort(rows, count, sizeof *rows, history_address_cmp);

    size_t limit = params->limit_type == XSL_RPC_ABSENT ? 100 :
                   params->limit > 1000 ? 1000 : (size_t)params->limit;
    int include_pending = params->include_mempool_type == XSL_RPC_ABSENT || params->include_mempool;
    XslRpc *rpc = x->server;
    char *buffer = malloc(4096);
    Output out = {.p = buffer, .left = 4096, .ok = buffer != NULL, .allocation = buffer};
    print(&out, "{\"ok\":true,\"result\":[");
    int ok = out.ok && xsl_store_read_begin(rpc->store);
    if (ok) {
        XslIndexedHeader tip;
        ok = xsl_store_tip(rpc->store, &tip);
        if (ok) {
            AddressHistory history = {rows, count, limit, params->offset, tip.height, x, &out, 0};
            if (include_pending)
                ok = rpc->pool_history && rpc->pool_history(rpc->store, add_saturating(tip.height, 1),
                                                            history_pending, &history);
            if (ok) ok = history_confirmed(rpc->store, &history, tip);
        }
        if (!xsl_store_read_end(rpc->store)) ok = 0;
    }
    print(&out, "]}");
    if (ok && out.ok) reply(x, "200 OK", "", out.allocation);
    else error_reply(x, "200 OK", "", "Could not read address history");
    free(out.allocation);
}

static void header_result(Output *out, const XslActiveHeader *row, int comma)
{
    const XslIndexedHeader *h = &row->indexed;
    char id[65], parent[65], merkle[65], work[65];
    XslHash own_work = {[XSL_HASH_SIZE - 1] = 1};
    (void)xsl_work_from_bits(h->header.target_bits, own_work);
    hexstr(h->id, XSL_HASH_SIZE, id);
    hexstr(h->header.prev_hash, XSL_HASH_SIZE, parent);
    hexstr(h->header.merkle_root, XSL_HASH_SIZE, merkle);
    hexstr(own_work, XSL_HASH_SIZE, work);
    print(out, "%s{\"height\":%" PRIu64 ",\"hash\":\"%s\",\"prev_hash\":\"%s\",\"merkle_root\":\"%s\","
               "\"timestamp\":%" PRIu64 ",\"target_bits\":\"0x%08" PRIx32 "\",\"nonce\":%" PRIu64
               ",\"work\":\"%s\",\"tx_count\":", comma ? "," : "", h->height, id, parent, merkle,
               h->header.timestamp, h->header.target_bits, h->header.nonce, work);
    if (row->have_tx_count) print(out, "%zu", row->tx_count);
    else print(out, "null");
    if (row->block_bytes) print(out, ",\"bytes\":%" PRIu64 "}", row->block_bytes);
    else print(out, ",\"bytes\":null}");
}

static void get_headers(Exchange *x, const XslRpcParams *params)
{
    enum { DEFAULT_COUNT = 100, MAX_COUNT = 2000, JSON_BYTES_PER_ROW = 512 };
    const char *error = NULL;
    size_t count = DEFAULT_COUNT;
    if (params->from_height_type == XSL_RPC_WRONG_TYPE)
        error = "'from_height' must be a non-negative integer";
    else if (params->count_type == XSL_RPC_WRONG_TYPE) error = "'count' must be a positive integer";
    else if (params->count_type == XSL_RPC_VALID) {
        if (!params->count) error = "'count' must be at least 1";
        else count = params->count > MAX_COUNT ? MAX_COUNT : (size_t)params->count;
    }
    if (error) { error_reply(x, "200 OK", "", error); return; }

    XslStore *store = x->server->store;
    XslIndexedHeader tip;
    XslActiveHeader *rows = NULL;
    size_t n = 0;
    int ok = 0;
    if (xsl_store_read_begin(store)) {
        if (xsl_store_tip(store, &tip)) {
            uint64_t first = params->from_height_type == XSL_RPC_VALID ? params->from_height :
                             tip.height >= count - 1 ? tip.height - (count - 1) : 0;
            if (first > tip.height) ok = 1;
            else {
                if (tip.height - first < count) count = (size_t)(tip.height - first) + 1;
                rows = malloc(count * sizeof *rows);
                if (rows) ok = xsl_store_active_headers(store, first, count, rows, &n);
            }
        }
        if (!xsl_store_read_end(store)) ok = 0;
    }
    size_t cap = 128 + n * JSON_BYTES_PER_ROW;
    char *result = ok ? malloc(cap) : NULL;
    if (result) {
        Output out = {.p = result, .left = cap, .ok = 1};
        print(&out, "{\"ok\":true,\"result\":{\"tip_height\":%" PRIu64 ",\"headers\":[", tip.height);
        for (size_t i = 0; i < n; ++i) header_result(&out, &rows[i], i != 0);
        print(&out, "]}}");
        ok = out.ok;
    } else ok = 0;
    free(rows);
    if (ok) reply(x, "200 OK", "", result);
    else error_reply(x, "200 OK", "", "Could not read active headers");
    free(result);
}

static void get_mempool(Exchange *x)
{
    enum { JSON_BYTES_PER_ROW = 224 };
    XslRpc *rpc = x->server;
    XslIndexedHeader tip;
    XslMempoolSummary *rows = NULL;
    size_t n = 0, bytes = 0;
    int ok = rpc->read_pool && xsl_store_read_begin(rpc->store);
    if (ok) {
        ok = xsl_store_tip(rpc->store, &tip) &&
             rpc->read_pool(rpc->store, add_saturating(tip.height, 1), &rows, &n, &bytes);
        if (!xsl_store_read_end(rpc->store)) ok = 0;
    }
    if (n > (SIZE_MAX - 128) / JSON_BYTES_PER_ROW) ok = 0;
    size_t cap = ok ? 128 + n * JSON_BYTES_PER_ROW : 0;
    char *result = ok ? malloc(cap) : NULL;
    if (result) {
        Output out = {.p = result, .left = cap, .ok = 1};
        print(&out, "{\"ok\":true,\"result\":{\"count\":%zu,\"bytes\":%zu,\"txs\":[", n, bytes);
        for (size_t i = 0; i < n; ++i) {
            const XslMempoolSummary *row = &rows[i];
            char id[65];
            hexstr(row->txid, XSL_HASH_SIZE, id);
            print(&out, "%s{\"txid\":\"%s\",\"fee\":%" PRIu64 ",\"bytes\":%zu,"
                       "\"fee_per_byte\":%.17g,\"inputs\":%zu,\"outputs\":%zu}",
                       i ? "," : "", id, row->fee, row->bytes,
                       (double)row->fee / (double)(row->bytes ? row->bytes : 1), row->inputs, row->outputs);
        }
        print(&out, "]}}");
        ok = out.ok;
    } else ok = 0;
    free(rows);
    if (ok) reply(x, "200 OK", "", result);
    else error_reply(x, "200 OK", "", "Could not read mempool");
    free(result);
}

static int peer_space(unsigned char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static void add_peer(Exchange *x, const XslRpcParams *params)
{
    const XslRpcText *text = params->peer_present ? &params->peer : &params->address;
    if (!text->start) {
        error_reply(x, "200 OK", "", "missing 'peer' address");
        return;
    }
    size_t length, wire = (size_t)(text->end - text->start);
    char *value = malloc(wire + 1);
    if (!value) { error_reply(x, "200 OK", "", "Could not read peer address"); return; }
    const char *error = "invalid peer address";
    char detail[256];
    if (xsl_rpc_json_text(text, value, wire + 1, &length) && !memchr(value, 0, length)) {
        char *start = value;
        while (length && peer_space((unsigned char)*start)) { ++start; --length; }
        while (length && peer_space((unsigned char)start[length - 1])) --length;
        start[length] = 0;
        XslRpc *rpc = x->server;
        if (length && length <= XSL_P2P_MAX_ADVERTISED_ADDR && rpc->add_peer) {
            error = rpc->add_peer(rpc->peer_context, rpc->store, start, detail);
            if (!error) {
                char result[1024];
                Output out = {.p = result, .left = sizeof result, .ok = 1};
                print(&out, "{\"ok\":true,\"result\":{\"peer\":");
                quoted(&out, start);
                print(&out, ",\"added\":true}}");
                if (out.ok) reply(x, "200 OK", "", result);
                else error = "Could not render peer address";
            }
        }
    }
    if (error) error_reply(x, "200 OK", "", error);
    free(value);
}

static void get_peers(Exchange *x)
{
    XslPeerReport *rows = malloc(XSL_RELAY_SESSION_MAX * sizeof *rows);
    size_t count = rows ? xsl_relay_report(rows, XSL_RELAY_SESSION_MAX) : 0;
    const size_t initial = 4096;
    char *buffer = malloc(initial);
    int64_t now = millis();
    Output out = {.p = buffer, .left = initial, .allocation = buffer,
                  .ok = rows && buffer && count <= XSL_RELAY_SESSION_MAX && now >= 0};
    print(&out, "{\"ok\":true,\"result\":[");
    for (size_t i = 0; out.ok && i < count; ++i) {
        const XslPeerReport *p = &rows[i];
        print(&out, "%s{\"id\":%" PRIu64 ",\"addr\":", i ? "," : "", p->id);
        quoted(&out, *p->advertised ? p->advertised : p->address);
        print(&out, ",\"advertised_addr\":");
        if (*p->advertised) quoted(&out, p->advertised);
        else print(&out, "null");
        print(&out, ",\"direction\":\"%s\",\"best_height\":%" PRIu64
              ",\"misbehavior_score\":%" PRIu32 ",\"connected_secs\":%" PRId64
              ",\"last_seen_secs\":%" PRId64 ",\"rtt_ms\":",
              p->outbound ? "outbound" : "inbound", p->height, p->misbehavior_score,
              now > p->connected_ms ? (now - p->connected_ms) / 1000 : 0,
              now > p->last_seen_ms ? (now - p->last_seen_ms) / 1000 : 0);
        if (p->rtt_ms >= 0) print(&out, "%" PRId64, p->rtt_ms);
        else print(&out, "null");
        print(&out, "}");
    }
    print(&out, "]}");
    if (out.ok) reply(x, "200 OK", "", out.allocation);
    else error_reply(x, "200 OK", "", "Could not read connected peers");
    free(out.allocation);
    free(rows);
}

static void get_ban_list(Exchange *x)
{
    XslPeerBan *rows = malloc(XSL_PEER_BAN_MAX * sizeof *rows);
    size_t count = rows ? xsl_relay_ban_list(rows, XSL_PEER_BAN_MAX) : 0;
    size_t capacity = 1024;
    char *buffer = malloc(capacity);
    Output out = {.p = buffer, .left = capacity, .allocation = buffer,
                  .ok = rows && buffer && count <= XSL_PEER_BAN_MAX};
    print(&out, "{\"ok\":true,\"result\":[");
    for (size_t i = 0; out.ok && i < count; ++i) {
        const XslPeerBan *ban = &rows[i];
        print(&out, "%s{\"ip\":", i ? "," : "");
        quoted(&out, ban->ip);
        print(&out, ",\"score\":%" PRIu32 ",\"reason\":", ban->score);
        quoted(&out, ban->reason);
        print(&out, ",\"banned_at\":%" PRIu64 ",\"expires_at\":%" PRIu64
                    ",\"remaining_secs\":%" PRIu64 "}",
                    ban->banned_at, ban->expires_at, ban->remaining_secs);
    }
    print(&out, "]}");
    if (out.ok) reply(x, "200 OK", "", out.allocation);
    else error_reply(x, "200 OK", "", "Could not read peer ban list");
    free(out.allocation);
    free(rows);
}

static void get_dsproofs(Exchange *x)
{
    XslDsProofSummary *rows = malloc(XSL_MAX_DSPROOFS * sizeof *rows);
    XslRpc *rpc = x->server;
    size_t count = rows && rpc->read_proofs ? rpc->read_proofs(rows, XSL_MAX_DSPROOFS) : 0;
    size_t cap = 128 + 256 * count;
    char *buffer = rows ? malloc(cap) : NULL;
    Output out = {.p = buffer, .left = cap, .ok = buffer && count <= XSL_MAX_DSPROOFS};
    print(&out, "{\"ok\":true,\"result\":[");
    for (size_t i = 0; out.ok && i < count; ++i) {
        char original[65], conflict[65];
        hexstr(rows[i].original_id, XSL_HASH_SIZE, original);
        hexstr(rows[i].conflicting_id, XSL_HASH_SIZE, conflict);
        const XslOutPoint *p = &rows[i].point;
        print(&out, "%s{\"outpoint\":\"%" PRIu64 ":%" PRIu32 ":%" PRIu32
                    "\",\"original_txid\":\"%s\",\"conflicting_txid\":\"%s\"}",
                    i ? "," : "", p->height, p->tx_index, p->out_index, original, conflict);
    }
    print(&out, "]}");
    if (out.ok) reply(x, "200 OK", "", buffer);
    else error_reply(x, "200 OK", "", "Could not read double-spend proofs");
    free(buffer);
    free(rows);
}

typedef struct { int wakefd; int64_t deadline; } AnalyticsBudget;

static int analytics_cancel(void *ctx)
{
    const AnalyticsBudget *budget = ctx;
    int64_t now = millis();
    struct pollfd wake = {budget->wakefd, POLLIN, 0};
    return now < 0 || now >= budget->deadline || poll(&wake, 1, 0) != 0;
}

static int read_analytics(RpcAnalytics *a, AnalyticsKind kind, const XslHash target,
                          AnalyticsBudget *budget, RpcAnalyticsResult *result)
{
    if (kind == ANALYTICS_UTXO) {
        XslStoreUtxoAnalytics snapshot;
        if (!xsl_store_utxo_analytics_bounded(a->reader, target, analytics_cancel, budget, &snapshot))
            return 0;
        memcpy(result->tip, snapshot.tip, XSL_HASH_SIZE);
        result->height = snapshot.height;
        result->data.utxo = snapshot.summary;
    } else {
        XslStoreMinerDominance snapshot;
        if (!xsl_store_miner_dominance_bounded(a->reader, target, analytics_cancel, budget, &snapshot))
            return 0;
        memcpy(result->tip, snapshot.tip, XSL_HASH_SIZE);
        result->height = snapshot.height;
        result->data.dominance = snapshot.summary;
    }
    return 1;
}

static void *serve_analytics(void *ctx)
{
    RpcAnalytics *a = ctx;
    AnalyticsKind next = ANALYTICS_UTXO;
    pthread_mutex_lock(&a->lock);
    while (!a->stopping) {
        if (!a->slots[next].requested) next = (next + 1) % ANALYTICS_COUNT;
        if (!a->slots[next].requested) {
            pthread_cond_wait(&a->ready, &a->lock);
            continue;
        }
        AnalyticsKind kind = next;
        next = (next + 1) % ANALYTICS_COUNT;
        AnalyticsSlot *slot = &a->slots[kind];
        XslHash target;
        memcpy(target, slot->target, sizeof target);
        slot->requested = 0;
        slot->running = 1;
        pthread_mutex_unlock(&a->lock);
        int64_t now = millis();
        AnalyticsBudget budget = {a->wakefd, now + ANALYTICS_BUDGET_MS};
        RpcAnalyticsResult result = {0};
        int ok = now >= 0 && read_analytics(a, kind, target, &budget, &result);
        pthread_mutex_lock(&a->lock);
        if (ok) slot->cached = result;
        slot->have_result = ok;
        slot->failed = !ok;
        slot->running = 0;
    }
    pthread_mutex_unlock(&a->lock);
    return NULL;
}

static RpcAnalytics *start_analytics(const char *database, XslNetwork net, int wakefd)
{
    RpcAnalytics *a = calloc(1, sizeof *a);
    if (!a) return NULL;
    a->wakefd = wakefd;
    if (pthread_mutex_init(&a->lock, NULL) != 0) goto free_only;
    if (pthread_cond_init(&a->ready, NULL) != 0) goto destroy_lock;
    if (xsl_store_open_readonly(database, net, &a->reader) == XSL_STORE_OK &&
        pthread_create(&a->thread, NULL, serve_analytics, a) == 0) return a;
    xsl_store_close(a->reader);
    pthread_cond_destroy(&a->ready);
destroy_lock:
    pthread_mutex_destroy(&a->lock);
free_only:
    free(a);
    return NULL;
}

static void stop_analytics(RpcAnalytics *a)
{
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->stopping = 1;
    pthread_cond_signal(&a->ready);
    pthread_mutex_unlock(&a->lock);
    pthread_join(a->thread, NULL);
    xsl_store_close(a->reader);
    pthread_cond_destroy(&a->ready);
    pthread_mutex_destroy(&a->lock);
    free(a);
}

static const char *request_analytics(RpcAnalytics *a, AnalyticsKind kind, int ibd,
                                     const XslIndexedHeader *tip, RpcAnalyticsResult *result)
{
    if (kind == ANALYTICS_UTXO && ibd) return "deferred";
    int64_t now = millis();
    if (!a || now < 0) return "unavailable";
    pthread_mutex_lock(&a->lock);
    AnalyticsSlot *slot = &a->slots[kind];
    int new_tip = memcmp(slot->target, tip->id, XSL_HASH_SIZE) != 0;
    const char *state = "pending";
    if (slot->have_result && slot->cached.height == tip->height &&
        !memcmp(tip->id, slot->cached.tip, XSL_HASH_SIZE)) {
        *result = slot->cached;
        state = "ready";
    } else if (!slot->requested && !slot->running) {
        /* Rust allows fresh-tip block analytics immediately outside IBD.
         * Back off briefly if this exact tip failed, to avoid retry loops. */
        if (now >= slot->next_scan || (kind == ANALYTICS_DOMINANCE && !ibd && new_tip)) {
            memcpy(slot->target, tip->id, XSL_HASH_SIZE);
            slot->requested = 1;
            slot->next_scan = now + (kind == ANALYTICS_UTXO ? UTXO_INTERVAL_MS : DOMINANCE_IBD_INTERVAL_MS);
            pthread_cond_signal(&a->ready);
        } else if (slot->failed && !new_tip) {
            state = "unavailable";
        }
    }
    pthread_mutex_unlock(&a->lock);
    return state;
}

static void render_utxo_analytics(Output *out, const XslUtxoAnalytics *s)
{
    print(out, ",\"total_supply_grains\":\"%" PRIu64 "\",\"unique_funded_addresses\":\"%" PRIu64
               "\",\"single_coin_addresses\":\"%" PRIu64 "\",\"non_top5_solo_addresses\":\"%" PRIu64
               "\",\"non_top5_solo_grains\":\"%" PRIu64 "\",\"rich_list\":[",
          s->total_supply_grains, s->unique_funded_addresses, s->single_coin_addresses,
          s->non_top5_solo_addresses, s->non_top5_solo_grains);
    for (size_t i = 0; i < s->rich_count; ++i) {
        const XslFundedAddress *r = &s->rich[i];
        char address[XSL_ADDRESS_TEXT_MAX];
        if (!xsl_address_format_legacy(r->version, r->hash, address, sizeof address)) { out->ok = 0; return; }
        print(out, "%s{\"address\":\"%s\",\"balance\":\"%" PRIu64
                   "\",\"utxo_count\":\"%" PRIu64 "\",\"coinbase_utxo_count\":\"%" PRIu64 "\"}",
              i ? "," : "", address, r->grains, r->utxos, r->coinbase_utxos);
    }
    print(out, "]");
}

static void render_miner_dominance(Output *out, const XslMinerDominance *s)
{
    print(out, ",\"dominance_window\":%zu,\"unique_recent_miners\":%zu,\"recent_dominance\":[",
          s->window, s->unique_miners);
    for (size_t i = 0; i < s->count; ++i) {
        const XslMinerRank *r = &s->top[i];
        char address[XSL_ADDRESS_TEXT_MAX] = "unknown";
        if (r->version && !xsl_address_format_legacy(r->version, r->hash, address, sizeof address)) {
            out->ok = 0;
            return;
        }
        print(out, "%s{\"address\":\"%s\",\"blocks_won\":%zu}", i ? "," : "", address, r->blocks_won);
    }
    print(out, "]");
}

static void get_analytics(Exchange *x, AnalyticsKind kind)
{
    XslStore *store = x->server->store;
    XslIndexedHeader tip, best;
    if (!xsl_store_read_begin(store)) goto unavailable;
    int ok = xsl_store_tip(store, &tip) && xsl_store_best_header(store, &best, NULL);
    if (!xsl_store_read_end(store) || !ok) goto unavailable;
    RpcAnalyticsResult result;
    const char *state = request_analytics(x->server->analytics, kind, tip.height < best.height, &tip, &result);
    char buffer[8192], tip_hex[65];
    Output out = {.p = buffer, .left = sizeof buffer, .ok = 1};
    hexstr(tip.id, XSL_HASH_SIZE, tip_hex);
    print(&out, "{\"ok\":true,\"result\":{\"state\":\"%s\",\"height\":%" PRIu64
                ",\"tip_hash\":\"%s\"", state, tip.height, tip_hex);
    if (!strcmp(state, "ready")) {
        if (kind == ANALYTICS_UTXO) render_utxo_analytics(&out, &result.data.utxo);
        else render_miner_dominance(&out, &result.data.dominance);
    }
    print(&out, "}}");
    if (out.ok) { reply(x, "200 OK", "", buffer); return; }
unavailable:
    error_reply(x, "200 OK", "", "Could not read chain analytics");
}

static void handle(XslRpc *rpc, int fd)
{
    int64_t now = millis();
    if (now < 0) return;
    Exchange x = {.server = rpc, .fd = fd, .deadline = now + REQUEST_MS};
    Headers request = {0};
    Http err = headers(&x, &request);
    if (err != OK) { http_error(&x, err); return; }
    if (!request.cookie && !request.basic) {
        http_error(&x, BAD_AUTH);
        /* Send the rejection without waiting for an unauthenticated body.
         * Then drain a small declared body so closing a fragmented request
         * does not reset TCP before the client consumes the response. */
        (void)shutdown(x.fd, SHUT_WR);
        int64_t rejected = millis();
        if (rejected >= 0 && request.length && request.length <= sizeof x.buf) {
            unsigned char discard[sizeof x.buf];
            x.deadline = rejected + 150;
            (void)body_read(&x, discard, request.length);
        }
        return;
    }

    unsigned char *body = malloc(request.length ? request.length : 1);
    if (!body) { error_reply(&x, "500 Internal Server Error", "", "RPC resource unavailable"); return; }
    err = body_read(&x, body, request.length);
    XslRpcParams params;
    XslRpcJson method = err == OK ? xsl_rpc_json_request(body, request.length, &params) : XSL_RPC_JSON_INVALID;
    if (method == XSL_RPC_JSON_SUBMIT_TX || method == XSL_RPC_JSON_SUBMIT_BLOCK ||
        method == XSL_RPC_JSON_GET_BLOCK_TEMPLATE ||
        method == XSL_RPC_JSON_SEEN_ADDRESSES || method == XSL_RPC_JSON_UTXOS ||
        method == XSL_RPC_JSON_ADDRESS_HISTORY || method == XSL_RPC_JSON_MINE ||
        method == XSL_RPC_JSON_BUMP_TX || method == XSL_RPC_JSON_ADD_PEER) {
        if (method == XSL_RPC_JSON_SUBMIT_TX) submit_tx(&x, &params);
        else if (method == XSL_RPC_JSON_SUBMIT_BLOCK) submit_block(&x, &params);
        else if (method == XSL_RPC_JSON_GET_BLOCK_TEMPLATE) get_block_template(&x, &params);
        else if (method == XSL_RPC_JSON_ADDRESS_HISTORY) address_history(&x, &params);
        else if (method == XSL_RPC_JSON_MINE) start_mine_request(&x, &params);
        else if (method == XSL_RPC_JSON_BUMP_TX) bump_tx(&x, &params);
        else if (method == XSL_RPC_JSON_ADD_PEER) add_peer(&x, &params);
        else wallet_addresses(&x, &params, method == XSL_RPC_JSON_SEEN_ADDRESSES);
        free(body);
        return;
    }
    free(body);
    if (err != OK) { http_error(&x, err); return; }
    if (method == XSL_RPC_JSON_GET_BLOCK) {
        get_block(&x, &params);
    } else if (method == XSL_RPC_JSON_GET_TX) {
        get_tx(&x, &params);
    } else if (method == XSL_RPC_JSON_GET_HEADERS) {
        get_headers(&x, &params);
    } else if (method == XSL_RPC_JSON_MEMPOOL) {
        get_mempool(&x);
    } else if (method == XSL_RPC_JSON_PEERS) {
        get_peers(&x);
    } else if (method == XSL_RPC_JSON_BAN_LIST) {
        get_ban_list(&x);
    } else if (method == XSL_RPC_JSON_DSPROOFS) {
        get_dsproofs(&x);
    } else if (method == XSL_RPC_JSON_UTXO_ANALYTICS) {
        get_analytics(&x, ANALYTICS_UTXO);
    } else if (method == XSL_RPC_JSON_MINER_DOMINANCE) {
        get_analytics(&x, ANALYTICS_DOMINANCE);
    } else if (method == XSL_RPC_JSON_INFO) {
        char *result = malloc(RESPONSE_MAX);
        if (result) {
            Output out = {.p = result, .left = RESPONSE_MAX, .ok = 1};
            int filled = info(rpc, &out);
            if (filled) reply(&x, "200 OK", "", result);
            free(result);
            if (filled) return;
        }
        error_reply(&x, "200 OK", "", "Could not read node status");
    } else {
        const char *message = method == XSL_RPC_JSON_PARAMS ? "'params' must be a JSON object" :
                              method == XSL_RPC_JSON_UNKNOWN ? "unknown RPC method" : "invalid RPC JSON";
        error_reply(&x, "200 OK", "", message);
    }
}

static int nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 &&
           fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}

static void *serve(void *opaque)
{
    XslRpc *rpc = opaque;
    struct pollfd wait[2] = {{rpc->listener, POLLIN, 0}, {rpc->wake[0], POLLIN, 0}};
    for (;;) {
        int n = poll(wait, 2, -1);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || wait[1].revents || !(wait[0].revents & POLLIN)) break;
        int accepted = accept(rpc->listener, NULL, NULL);
        if (accepted >= 0) {
            if (nonblock(accepted)) handle(rpc, accepted);
            close(accepted);
        }
    }
    return NULL;
}

static int token_space(unsigned char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static int valid_token(const char *token, size_t n)
{
    if (n < 32 || n > XSL_RPC_TOKEN_MAX) return 0;
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)token[i] < 0x21 || (unsigned char)token[i] > 0x7e) return 0;
    return 1;
}

static void clear_bytes(void *data, size_t n)
{
    volatile unsigned char *p = data;
    while (n--) *p++ = 0;
}

void xsl_rpc_clear_token(char token[XSL_RPC_TOKEN_MAX + 1])
{
    clear_bytes(token, XSL_RPC_TOKEN_MAX + 1);
}

static int path_like(const char *text)
{
    size_t n = strlen(text);
    if (!strncmp(text, "./", 2) || !strncmp(text, "../", 3) ||
        !strncmp(text, "~/", 2) || !strcmp(text, "~") || strchr(text, '\\') ||
        (n && text[n - 1] == '/')) return 1;
    if (!strchr(text, '/')) return 0;
    static const char base64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    return n < 32 || strspn(text, base64) != n;
}

static int private_file(const char *path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                   st.st_uid != geteuid() || (st.st_mode & 0777) != 0600)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int read_bounded(int fd, char *data, size_t capacity, size_t *length)
{
    size_t n = 0;
    while (n < capacity) {
        ssize_t got = read(fd, data + n, capacity - n);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) return 0;
        if (!got) { *length = n; return 1; }
        n += (size_t)got;
    }
    return 0;
}

int xsl_rpc_resolve_token(const char *cli, const char *env,
                          char token[XSL_RPC_TOKEN_MAX + 1], int *inline_cli)
{
    token[0] = 0;
    *inline_cli = 0;
    const char *raw = cli ? cli : env;
    if (!raw) return 1;
    while (token_space((unsigned char)*raw)) ++raw;
    size_t len = strlen(raw);
    while (len && token_space((unsigned char)raw[len - 1])) --len;
    if (!len) return !cli;
    char candidate[4096];
    if (len >= sizeof candidate) return 0;
    memcpy(candidate, raw, len);
    candidate[len] = 0;
    struct stat st;
    int seen = lstat(candidate, &st) == 0;
    int ok = 0;
    if (seen) {
        int fd = private_file(candidate);
        if (fd >= 0) {
            char buffer[4096];
            size_t n = 0;
            ok = read_bounded(fd, buffer, sizeof buffer, &n);
            if (close(fd) != 0) ok = 0;
            size_t first = 0;
            while (first < n && token_space((unsigned char)buffer[first])) ++first;
            while (n > first && token_space((unsigned char)buffer[n - 1])) --n;
            ok = ok && valid_token(buffer + first, n - first);
            if (ok) {
                memcpy(token, buffer + first, n - first);
                token[n - first] = 0;
            }
            clear_bytes(buffer, sizeof buffer);
        }
    } else if ((errno == ENOENT || errno == ENAMETOOLONG) &&
               !path_like(candidate) && valid_token(candidate, len)) {
        /* Inline printable tokens may be longer than NAME_MAX. */
        memcpy(token, candidate, len + 1);
        *inline_cli = cli != NULL;
        ok = 1;
    }
    clear_bytes(candidate, sizeof candidate);
    return ok;
}

typedef struct {
    int dir;
    const char *leaf;
    struct stat parent;
} CookieMirror;

/* Open (or create) directory components relative to the current descriptor.
 * Do not follow a symlink in an explicit token publication path. */
static int open_cookie_dir(char *parent, int create)
{
    int dir = open(parent[0] == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    char *next = parent;
    while (dir >= 0 && *next) {
        while (*next == '/') ++next;
        if (!*next) break;
        char *end = strchr(next, '/');
        if (end) *end = 0;
        int child = openat(dir, next, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (child < 0 && errno == ENOENT && create && strcmp(next, "..") &&
            (mkdirat(dir, next, 0700) == 0 || errno == EEXIST))
            child = openat(dir, next, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dir);
        dir = child;
        if (!end) break;
        next = end + 1;
    }
    return dir;
}

static int open_mirror(const char *path, CookieMirror *out, int create)
{
    const char *slash = strrchr(path, '/');
    out->leaf = slash ? slash + 1 : path;
    if (!*out->leaf || !strcmp(out->leaf, ".") || !strcmp(out->leaf, "..")) return 0;
    char *parent = slash && slash != path ? strndup(path, (size_t)(slash - path)) :
                                           strdup(slash ? "/" : ".");
    if (!parent) return 0;
    out->dir = open_cookie_dir(parent, create);
    free(parent);
    if (out->dir < 0) return 0;
    if (fstat(out->dir, &out->parent) == 0 &&
        (!create || (out->parent.st_uid == geteuid() && !(out->parent.st_mode & 0022))))
        return 1;
    close(out->dir);
    out->dir = -1;
    return 0;
}

static int same_cookie_name(const CookieMirror *a, const CookieMirror *b)
{
    return a->parent.st_dev == b->parent.st_dev && a->parent.st_ino == b->parent.st_ino &&
           !strcmp(a->leaf, b->leaf);
}

/* Missing is distinct from unsafe; both input descriptors are read at
 * most once per check and must match the cookie's exact stored format. */
static int read_cookie_at(int dir, const char *leaf, char token[XSL_RPC_TOKEN_MAX + 1])
{
    token[0] = 0;
    int fd = openat(dir, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    char buf[XSL_RPC_TOKEN_MAX + 2];
    size_t n = 0;
    int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && (st.st_mode & 0777) == 0600 &&
        read_bounded(fd, buf, sizeof buf, &n);
    if (close(fd) != 0) ok = 0;
    ok = ok && n > 0 && buf[n - 1] == '\n' && valid_token(buf, n - 1);
    if (ok) {
        memcpy(token, buf, n - 1);
        token[n - 1] = 0;
    }
    clear_bytes(buf, sizeof buf);
    return ok ? 1 : -1;
}

static int random_cookie_bytes(uint8_t entropy[32])
{
    FILE *source = fopen("/dev/urandom", "rb");
    if (!source) return 0;
    int ok = fread(entropy, 1, 32, source) == 32;
    fclose(source);
    return ok;
}

/* A missing extra output is created without replacing a concurrent file.
 * Replacements must be from the previous publication (not just 0600). */
static int publish_mirror(const CookieMirror *target, const char *previous, const char *token)
{
    char old[XSL_RPC_TOKEN_MAX + 1];
    int state = read_cookie_at(target->dir, target->leaf, old);
    if (state == 1 && auth_equal(old, strlen(old), token)) {
        xsl_rpc_clear_token(old);
        return 1;
    }
    int permitted = state == 0 || (state == 1 && previous[0] && auth_equal(old, strlen(old), previous));
    xsl_rpc_clear_token(old);
    if (!permitted) return 0;

    uint8_t entropy[32];
    if (!random_cookie_bytes(entropy)) { clear_bytes(entropy, sizeof entropy); return 0; }
    char temp[sizeof ".cookie-mirror." + 64] = ".cookie-mirror.";
    hexstr(entropy, sizeof entropy, temp + sizeof ".cookie-mirror." - 1);
    clear_bytes(entropy, sizeof entropy);
    int fd = openat(target->dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return 0;
    char line[XSL_RPC_TOKEN_MAX + 1];
    size_t n = strlen(token);
    memcpy(line, token, n);
    line[n++] = '\n';
    size_t done = 0;
    while (done < n) {
        ssize_t result = write(fd, line + done, n - done);
        if (result < 0 && errno == EINTR) continue;
        if (result <= 0) break;
        done += (size_t)result;
    }
    clear_bytes(line, sizeof line);
    int ok = done == n && fchmod(fd, 0600) == 0 && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    if (ok && state == 0) ok = linkat(target->dir, temp, target->dir, target->leaf, 0) == 0;
    else if (ok) {
        int current = read_cookie_at(target->dir, target->leaf, old);
        ok = current == 1 && auth_equal(old, strlen(old), previous) &&
             renameat(target->dir, temp, target->dir, target->leaf) == 0;
        xsl_rpc_clear_token(old);
    }
    (void)unlinkat(target->dir, temp, 0);
    return ok;
}

static int make_cookie_token(XslRpc *rpc, const char *static_token)
{
    if (static_token && *static_token) {
        size_t len = strlen(static_token);
        if (!valid_token(static_token, len)) return 0;
        memcpy(rpc->token, static_token, len + 1);
    } else {
        uint8_t entropy[32];
        int ok = random_cookie_bytes(entropy);
        if (ok) hexstr(entropy, sizeof entropy, rpc->token);
        clear_bytes(entropy, sizeof entropy);
        if (!ok) return 0;
    }
    return 1;
}

static int write_default_cookie(XslRpc *rpc, const char *path)
{
    char wire[XSL_RPC_TOKEN_MAX + 1];
    size_t wire_len = strlen(rpc->token) + 1;
    memcpy(wire, rpc->token, wire_len - 1);
    wire[wire_len - 1] = '\n';
    const char suffix[] = ".tmp.XXXXXX";
    size_t n = strlen(path);
    if (n > SIZE_MAX - sizeof suffix) {
        clear_bytes(wire, sizeof wire);
        return 0;
    }
    char *temp = malloc(n + sizeof suffix);
    if (!temp) {
        clear_bytes(wire, sizeof wire);
        return 0;
    }
    memcpy(temp, path, n);
    memcpy(temp + n, suffix, sizeof suffix);
    int fd = mkstemp(temp);
    int ok = 0;
    if (fd >= 0) {
        size_t done = 0;
        while (done < wire_len) {
            ssize_t wrote = write(fd, wire + done, wire_len - done);
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) break;
            done += (size_t)wrote;
        }
        ok = done == wire_len && fchmod(fd, S_IRUSR | S_IWUSR) == 0 && fsync(fd) == 0;
        if (close(fd) != 0) ok = 0;
        if (ok) ok = rename(temp, path) == 0;
        if (!ok) (void)unlink(temp);
    }
    free(temp);
    clear_bytes(wire, sizeof wire);
    return ok;
}

static int cookie(XslRpc *rpc, const char *path, const char *static_token, const char *mirror)
{
    char previous[XSL_RPC_TOKEN_MAX + 1], old[XSL_RPC_TOKEN_MAX + 1];
    /* Use the existing relative/absolute default path semantics; only the
     * explicit output requires non-symlink directory components. */
    int status = read_cookie_at(AT_FDCWD, path, previous);
    CookieMirror destination = {.dir = -1};
    int ok = status >= 0 && make_cookie_token(rpc, static_token);
    if (ok && mirror && strcmp(mirror, path)) {
        ok = open_mirror(mirror, &destination, 1);
        if (ok) {
            CookieMirror standard = {.dir = -1};
            if (open_mirror(path, &standard, 0)) {
                if (same_cookie_name(&standard, &destination)) {
                    close(destination.dir);
                    destination.dir = -1;
                }
                close(standard.dir);
            }
        }
        if (ok && destination.dir >= 0) {
            int known = read_cookie_at(destination.dir, destination.leaf, old);
            ok = known == 0 || (known == 1 &&
                ((previous[0] && auth_equal(old, strlen(old), previous)) ||
                 auth_equal(old, strlen(old), rpc->token)));
            xsl_rpc_clear_token(old);
        }
    }
    if (ok) ok = write_default_cookie(rpc, path);
    if (ok && destination.dir >= 0) ok = publish_mirror(&destination, previous, rpc->token);
    if (destination.dir >= 0) close(destination.dir);
    xsl_rpc_clear_token(previous);
    return ok;
}

static int bind_rpc(const char *host, const char *port, char bound[6])
{
    if (strcmp(host, "127.0.0.1") && strcmp(host, "::1")) return -1;
    if (!*port || strlen(port) > 5 || strspn(port, "0123456789") != strlen(port) ||
        strtoul(port, NULL, 10) > 65535) return -1;
    struct addrinfo hints = {0}, *ai = NULL;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &ai) != 0) return -1;
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd >= 0) {
        int yes = 1;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    }
    struct sockaddr_storage addr;
    socklen_t size = sizeof addr;
    int good = fd >= 0 && nonblock(fd) && bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 &&
               listen(fd, 16) == 0 && getsockname(fd, (struct sockaddr *)&addr, &size) == 0 &&
               getnameinfo((struct sockaddr *)&addr, size, NULL, 0, bound, 6, NI_NUMERICSERV) == 0;
    freeaddrinfo(ai);
    if (!good && fd >= 0) close(fd);
    return good ? fd : -1;
}

static void stop_mining_worker(XslRpc *rpc)
{
    if (!rpc->mine_started) return;
    pthread_mutex_lock(&rpc->mine_lock);
    rpc->mine_stopping = 1;
    pthread_cond_signal(&rpc->mine_ready);
    pthread_mutex_unlock(&rpc->mine_lock);
    pthread_join(rpc->mine_thread, NULL);
}

static void dispose(XslRpc *rpc)
{
    stop_analytics(rpc->analytics);
    if (rpc->listener >= 0) close(rpc->listener);
    for (size_t i = 0; i < 2; ++i) if (rpc->wake[i] >= 0) close(rpc->wake[i]);
    xsl_store_close(rpc->store);
    xsl_store_close(rpc->mine_store);
    pthread_cond_destroy(&rpc->mine_ready);
    pthread_mutex_destroy(&rpc->mine_lock);
    xsl_proof_destroy(rpc->block_proof);
    xsl_rpc_clear_token(rpc->token);
    free(rpc);
}

static char *cookie_path(const char *database)
{
    const char *slash = strrchr(database, '/');
    if (!strcmp(slash ? slash + 1 : database, ".cookie")) return NULL;
    size_t n = slash ? (size_t)(slash - database) + 1 : 0;
    if (n > SIZE_MAX - sizeof ".cookie") return NULL;
    char *name = malloc(n + sizeof ".cookie");
    if (!name) return NULL;
    memcpy(name, database, n);
    memcpy(name + n, ".cookie", sizeof ".cookie");
    return name;
}

XslRpc *xsl_rpc_start(XslNetwork net, const char *database, const char *host, const char *port,
                      XslRpcPeerCount peer_count, XslRpcReadPool read_pool, XslRpcReadTx read_tx,
                      XslRpcReadProofs read_proofs,
                      XslRpcSubmitTx submit_tx, XslRpcSubmitBlock submit_block, XslRpcSubmitBump submit_bump,
                      XslRpcTemplate prepare_template, XslRpcSeenPool seen_pool,
                      XslRpcPoolHistory pool_history, XslRpcAddPeer add_peer_callback,
                      void *peer_context, const char *static_token,
                      const char *mirror_cookie, int enable_mainnet_mining, char bound[6])
{
    XslRpc *rpc = calloc(1, sizeof *rpc);
    if (!rpc) return NULL;
    if (pthread_mutex_init(&rpc->mine_lock, NULL) != 0) { free(rpc); return NULL; }
    if (pthread_cond_init(&rpc->mine_ready, NULL) != 0) {
        pthread_mutex_destroy(&rpc->mine_lock);
        free(rpc);
        return NULL;
    }
    rpc->mine_job.fd = -1;
    rpc->wake[0] = rpc->wake[1] = -1;
    rpc->listener = bind_rpc(host, port, bound);
    rpc->net = net;
    rpc->enable_mainnet_mining = enable_mainnet_mining;
    rpc->peer_count = peer_count;
    rpc->add_peer = add_peer_callback;
    rpc->peer_context = peer_context;
    rpc->read_pool = read_pool;
    rpc->read_tx = read_tx;
    rpc->read_proofs = read_proofs;
    rpc->submit_tx = submit_tx;
    rpc->submit_bump = submit_bump;
    rpc->submit_block = submit_block;
    rpc->prepare_template = prepare_template;
    rpc->seen_pool = seen_pool;
    rpc->pool_history = pool_history;
    char *path = cookie_path(database);
    int started = path && rpc->listener >= 0 && pipe(rpc->wake) == 0 &&
        nonblock(rpc->wake[0]) && nonblock(rpc->wake[1]) &&
        xsl_store_open(database, net, &rpc->store) == XSL_STORE_OK &&
        xsl_store_open(database, net, &rpc->mine_store) == XSL_STORE_OK &&
        cookie(rpc, path, static_token, mirror_cookie) && pthread_create(&rpc->mine_thread, NULL, serve_mining, rpc) == 0;
    free(path);
    if (started) {
        rpc->mine_started = 1;
        rpc->analytics = start_analytics(database, net, rpc->wake[0]);
        if (pthread_create(&rpc->thread, NULL, serve, rpc) == 0) return rpc;
        close(rpc->wake[1]);
        rpc->wake[1] = -1;
        stop_mining_worker(rpc);
    }
    dispose(rpc);
    return NULL;
}

void xsl_rpc_stop(XslRpc *rpc)
{
    if (!rpc) return;
    /* Closing the sole write end wakes both the accept loop and any request
     * blocked on socket I/O. The worker owns its accepted sockets. */
    close(rpc->wake[1]);
    rpc->wake[1] = -1;
    pthread_join(rpc->thread, NULL);
    stop_mining_worker(rpc);
    dispose(rpc);
}
