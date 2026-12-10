#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "node_rpc.h"
#include "network_internal.h"
#include "rpc_json.h"
#include "store.h"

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
       IO_MS = 10000, PEER_MAX = 256, RESPONSE_MAX = 6000 + PEER_MAX * 129 * 6 };

struct XslRpc {
    XslStore *store;
    XslNetwork net;
    int listener, wake[2];
    pthread_t thread;
    XslRpcReadLive read_live;
    char token[TOKEN_LEN + 1];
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

typedef struct { char *p; size_t left; int ok; } Output;

static void print(Output *out, const char *fmt, ...)
{
    if (!out->ok) return;
    va_list v;
    va_start(v, fmt);
    int n = vsnprintf(out->p, out->left, fmt, v);
    va_end(v);
    if (n < 0 || (size_t)n >= out->left) { out->ok = 0; return; }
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
    if (n != TOKEN_LEN) return 0;
    unsigned different = 0;
    for (size_t i = 0; i < TOKEN_LEN; ++i)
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
    Output out = {buf, sizeof buf, 1};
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

static int info(XslRpc *rpc, Output *out)
{
    XslIndexedHeader tip, best, genesis, at;
    XslHeader history[61];
    char peers[PEER_MAX][129];
    size_t count = 0;
    uint64_t utxos;
    const XslNetworkParams *params = xsl_network_params(rpc->net);
    if (!params || !xsl_store_read_begin(rpc->store)) return 0;
    int ok = xsl_store_tip(rpc->store, &tip) && xsl_store_best_header(rpc->store, &best, NULL) &&
             xsl_genesis_entry(rpc->net, &genesis) && xsl_store_utxo_count(rpc->store, &utxos) &&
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
    int indexed = xsl_store_has_txindex(rpc->store);
    if (!xsl_store_read_end(rpc->store) || !ok) return 0;
    uint32_t bits = xsl_next_target(rpc->net, history, n);
    char tip_hex[65], genesis_hex[65];
    hexstr(tip.id, XSL_HASH_SIZE, tip_hex);
    hexstr(genesis.id, XSL_HASH_SIZE, genesis_hex);
    XslRpcLive live = {0};
    rpc->read_live(&live);
    const char *network = rpc->net == XSL_DEVNET ? "devnet" :
                          rpc->net == XSL_TESTNET ? "testnet" : "mainnet";
    print(out, "{\"ok\":true,\"result\":{\"height\":%" PRIu64 ",\"header_height\":%" PRIu64
               ",\"tip_hash\":\"%s\",\"genesis_hash\":\"%s\",\"mempool_len\":%zu,\"mempool_bytes\":%zu"
               ",\"utxo_count\":%" PRIu64 ",\"pruned_below_height\":0,\"next_target_bits\":\"0x%08" PRIx32
               "\",\"connected_peers\":%zu,\"ban_count\":0,\"network\":\"%s\",\"coinbase_maturity\":%u"
               ",\"block_reward\":%" PRIu64 ",\"dust_floor\":5000,\"txindex\":%s"
               ",\"clock_skew_warnings\":0,\"dsproof_count\":0,\"peers\":[",
               tip.height, best.height, tip_hex, genesis_hex, live.mempool_len, live.mempool_bytes,
               utxos, bits, live.connected_peers, network, (unsigned)params->coinbase_maturity,
               XSL_BLOCK_SUBSIDY, indexed ? "true" : "false");
    qsort(peers, count, sizeof peers[0], peer_order);
    for (size_t i = 0; i < count; ++i) {
        if (i) print(out, ",");
        quoted(out, peers[i]);
    }
    print(out, "]}}");
    return out->ok;
}

static void handle(XslRpc *rpc, int fd)
{
    int64_t now = millis();
    if (now < 0) return;
    Exchange x = {.server = rpc, .fd = fd, .deadline = now + REQUEST_MS};
    Headers request = {0};
    Http err = headers(&x, &request);
    if (err != OK) { http_error(&x, err); return; }
    if (!request.cookie && !request.basic) { http_error(&x, BAD_AUTH); return; }

    unsigned char *body = malloc(request.length ? request.length : 1);
    if (!body) { error_reply(&x, "500 Internal Server Error", "", "RPC resource unavailable"); return; }
    err = body_read(&x, body, request.length);
    XslRpcJson method = err == OK ? xsl_rpc_json_method(body, request.length) : XSL_RPC_JSON_INVALID;
    free(body);
    if (err != OK) { http_error(&x, err); return; }
    if (method == XSL_RPC_JSON_INFO) {
        char *result = malloc(RESPONSE_MAX);
        if (result) {
            Output out = {result, RESPONSE_MAX, 1};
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

static int existing_cookie(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT;
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_size != TOKEN_LEN + 1 ||
        (st.st_mode & 0777) != 0600) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    char buf[TOKEN_LEN + 1];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n == (ssize_t)sizeof buf && buf[TOKEN_LEN] == '\n' &&
           strspn(buf, "0123456789abcdef") == TOKEN_LEN;
}

static int cookie(XslRpc *rpc, const char *path)
{
    if (!existing_cookie(path)) return 0;
    uint8_t entropy[32];
    FILE *source = fopen("/dev/urandom", "rb");
    if (!source) return 0;
    int ok = fread(entropy, 1, sizeof entropy, source) == sizeof entropy;
    fclose(source);
    if (!ok) return 0;
    hexstr(entropy, sizeof entropy, rpc->token);
    char wire[TOKEN_LEN + 1];
    memcpy(wire, rpc->token, TOKEN_LEN);
    wire[TOKEN_LEN] = '\n';
    const char suffix[] = ".tmp.XXXXXX";
    size_t n = strlen(path);
    if (n > SIZE_MAX - sizeof suffix) return 0;
    char *temp = malloc(n + sizeof suffix);
    if (!temp) return 0;
    memcpy(temp, path, n);
    memcpy(temp + n, suffix, sizeof suffix);
    int fd = mkstemp(temp);
    ok = 0;
    if (fd >= 0) {
        size_t done = 0;
        while (done < sizeof wire) {
            ssize_t wrote = write(fd, wire + done, sizeof wire - done);
            if (wrote < 0 && errno == EINTR) continue;
            if (wrote <= 0) break;
            done += (size_t)wrote;
        }
        ok = done == sizeof wire && fchmod(fd, S_IRUSR | S_IWUSR) == 0 && fsync(fd) == 0;
        if (close(fd) != 0) ok = 0;
        if (ok) ok = rename(temp, path) == 0;
        if (!ok) (void)unlink(temp);
    }
    free(temp);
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

static void dispose(XslRpc *rpc)
{
    if (rpc->listener >= 0) close(rpc->listener);
    for (size_t i = 0; i < 2; ++i) if (rpc->wake[i] >= 0) close(rpc->wake[i]);
    xsl_store_close(rpc->store);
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
                      XslRpcReadLive read_live, char bound[6])
{
    XslRpc *rpc = calloc(1, sizeof *rpc);
    if (!rpc) return NULL;
    rpc->wake[0] = rpc->wake[1] = -1;
    rpc->listener = bind_rpc(host, port, bound);
    rpc->net = net;
    rpc->read_live = read_live;
    char *path = cookie_path(database);
    int started = path && rpc->listener >= 0 && pipe(rpc->wake) == 0 &&
        nonblock(rpc->wake[0]) && nonblock(rpc->wake[1]) &&
        xsl_store_open(database, net, &rpc->store) == XSL_STORE_OK &&
        cookie(rpc, path) && pthread_create(&rpc->thread, NULL, serve, rpc) == 0;
    free(path);
    if (started) return rpc;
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
    dispose(rpc);
}
