#define _POSIX_C_SOURCE 200809L
#include "rpc_client.h"
#include "address.h"
#include "block.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { HEADER_MAX = 8192, BODY_MAX = 8 * 1024 * 1024, COOKIE_MAX = 512, HASH_MAX = 1000 };

static void wipe(void *buf, size_t n)
{
    volatile unsigned char *p = buf;
    while (n--) *p++ = 0;
}

static int decimal(const char *p, size_t n, size_t limit, size_t *out)
{
    size_t v = 0;
    if (!n) return 0;
    while (n--) {
        unsigned digit = (unsigned char)*p++ - '0';
        if (digit > 9 || digit > limit || v > (limit - digit) / 10) return 0;
        v = 10 * v + digit;
    }
    *out = v;
    return 1;
}

static int endpoint(const char *text, struct sockaddr_storage *sock, socklen_t *len)
{
    if (!text) return 0;
    const char *colon = strrchr(text, ':');
    size_t port;
    if (!colon || !decimal(colon + 1, strlen(colon + 1), 65535, &port) || !port ||
        strlen(colon + 1) > 5) return 0;
    size_t n = (size_t)(colon - text);
    char host[INET6_ADDRSTRLEN];
    memset(sock, 0, sizeof *sock);
    if (*text == '[') {
        if (n < 3 || n - 2 >= sizeof host || colon[-1] != ']') return 0;
        memcpy(host, text + 1, n - 2);
        host[n - 2] = 0;
        struct sockaddr_in6 address = {0};
        if (inet_pton(AF_INET6, host, &address.sin6_addr) != 1 ||
            !IN6_IS_ADDR_LOOPBACK(&address.sin6_addr)) return 0;
        address.sin6_family = AF_INET6;
        address.sin6_port = htons((uint16_t)port);
        memcpy(sock, &address, sizeof address);
        *len = sizeof address;
    } else {
        if (!n || n >= sizeof host) return 0;
        memcpy(host, text, n);
        host[n] = 0;
        struct sockaddr_in address = {0};
        if (inet_pton(AF_INET, host, &address.sin_addr) != 1 ||
            ntohl(address.sin_addr.s_addr) >> 24 != 127) return 0;
        address.sin_family = AF_INET;
        address.sin_port = htons((uint16_t)port);
        memcpy(sock, &address, sizeof address);
        *len = sizeof address;
    }
    return 1;
}

static int cookie(const char *path, char value[static COOKIE_MAX + 1])
{
    if (!path) return 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    char buf[COOKIE_MAX + 3];
    size_t n = 0;
    int ok = 0;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 || st.st_size < 32 ||
        (uintmax_t)st.st_size >= sizeof buf) goto done;
    while (n < sizeof buf) {
        ssize_t got = read(fd, buf + n, sizeof buf - n);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) goto done;
        if (!got) break;
        n += (size_t)got;
    }
    if (n == sizeof buf) goto done;
    while (n && (buf[n-1] == '\n' || buf[n-1] == '\r')) --n;
    if (n < 32 || n > COOKIE_MAX) goto done;
    for (size_t i = 0; i < n; ++i) if (buf[i] < '!' || buf[i] > '~') goto done;
    memcpy(value, buf, n);
    value[n] = 0;
    ok = 1;
done:
    close(fd);
    wipe(buf, sizeof buf);
    return ok;
}

static int64_t now_ms(void)
{
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) ? -1 :
           (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int wait_socket(int fd, short events, int64_t deadline)
{
    for (;;) {
        int64_t now = now_ms();
        if (now < 0) { errno = EIO; return 0; }
        if (now >= deadline) { errno = ETIMEDOUT; return 0; }
        struct pollfd p = {fd, events, 0};
        int ready = poll(&p, 1, (int)(deadline - now));
        if (ready > 0) return 1;
        if (!ready) { errno = ETIMEDOUT; return 0; }
        if (errno != EINTR) return 0;
    }
}

static int connect_local(const struct sockaddr_storage *peer, socklen_t len, int64_t until)
{
    int fd = socket(peer->ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
#ifdef SO_NOSIGPIPE
    int suppress = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &suppress, sizeof suppress)) goto failed;
#endif
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto failed;
    if (!connect(fd, (const struct sockaddr *)peer, len)) return fd;
    if (errno != EINPROGRESS && errno != EINTR) goto failed;
    if (!wait_socket(fd, POLLOUT, until)) goto failed;
    int error;
    socklen_t size = sizeof error;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size)) goto failed;
    if (!error) return fd;
    errno = error;
failed:
    error = errno;
    close(fd);
    errno = error;
    return -1;
}

static int send_bytes(int fd, const char *bytes, size_t size, int64_t until)
{
    while (size) {
        if (!wait_socket(fd, POLLOUT, until)) return 0;
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, bytes, size, flags);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return 0;
        bytes += n;
        size -= (size_t)n;
    }
    return 1;
}

static ssize_t receive(int fd, void *buf, size_t size, int64_t until)
{
    for (;;) {
        if (!wait_socket(fd, POLLIN, until)) return -1;
        ssize_t n = recv(fd, buf, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return n;
    }
}

static const char *crlf(const char *p, const char *end)
{
    for (; end - p > 1; ++p)
        if (p[0] == '\r' && p[1] == '\n') return p;
    return NULL;
}

static int parse_headers(const char *p, const char *end, size_t *status, size_t *length)
{
    const char *line = crlf(p, end);
    if (!line || line - p < 12 || memcmp(p, "HTTP/1.", 7) ||
        (p[7] != '0' && p[7] != '1') || p[8] != ' ' ||
        !decimal(p + 9, 3, 599, status) || *status < 100 ||
        (line - p != 12 && p[12] != ' ')) return 0;
    int found = 0;
    for (p = line + 2; (line = crlf(p, end)) && line != p; p = line + 2) {
        const char *colon = memchr(p, ':', (size_t)(line - p));
        if (!colon || colon == p) return 0;
        for (const char *c = p; c < colon; ++c)
            if ((unsigned char)*c <= ' ' || (unsigned char)*c >= 127) return 0;
        size_t field = (size_t)(colon - p);
        if (field == 17 && !strncasecmp(p, "Transfer-Encoding", field)) return 0;
        if (field == 14 && !strncasecmp(p, "Content-Length", field)) {
            const char *start = colon + 1, *stop = line;
            while (start < stop && (*start == ' ' || *start == '\t')) ++start;
            while (stop > start && (stop[-1] == ' ' || stop[-1] == '\t')) --stop;
            if (found++ || !decimal(start, (size_t)(stop - start), BODY_MAX, length)) return 0;
        }
    }
    return found && line && line + 2 == end;
}

static XslRpcCallResult response(int fd, int64_t until, unsigned char expected,
                                 int submitting, XslRpcAnswer *out)
{
    char header[HEADER_MAX];
    size_t used = 0, boundary = 0, status = 0, length = 0;
    while (used < sizeof header && !boundary) {
        ssize_t got = receive(fd, header + used, sizeof header - used, until);
        if (got < 0 && errno == ETIMEDOUT) return XSL_RPC_CALL_TIMEOUT;
        if (got <= 0) return XSL_RPC_CALL_RESPONSE;
        size_t previous = used;
        used += (size_t)got;
        for (size_t i = previous > 3 ? previous - 3 : 0; i + 4 <= used; ++i)
            if (!memcmp(header + i, "\r\n\r\n", 4)) { boundary = i + 4; break; }
    }
    if (!boundary || !parse_headers(header, header + boundary, &status, &length) ||
        used - boundary > length) return XSL_RPC_CALL_RESPONSE;
    if (status == 401) return XSL_RPC_CALL_AUTH;
    if (status != 200) return submitting ? XSL_RPC_CALL_RESPONSE : XSL_RPC_CALL_REJECTED;
    if (!length) return XSL_RPC_CALL_RESPONSE;
    out->body = malloc(length);
    if (!out->body) return XSL_RPC_CALL_RESPONSE;
    size_t already = used - boundary;
    memcpy(out->body, header + boundary, already);
    while (already < length) {
        ssize_t got = receive(fd, out->body + already, length - already, until);
        if (got < 0 && errno == ETIMEDOUT) return XSL_RPC_CALL_TIMEOUT;
        if (got <= 0) return XSL_RPC_CALL_RESPONSE;
        already += (size_t)got;
    }
    static const char *const names[] = {"ok", "result", "error"};
    XslJsonView root, f[3];
    int ok;
    if (!xsl_json_object(out->body, length, &root) || !xsl_json_fields(root, names, f, 3) ||
        !xsl_json_bool(f[0], &ok)) return XSL_RPC_CALL_RESPONSE;
    if (!ok) return !submitting || xsl_rpc_json_text(&f[2], NULL, 0, NULL)
                   ? XSL_RPC_CALL_REJECTED : XSL_RPC_CALL_RESPONSE;
    if (!f[1].start || *f[1].start != expected) return XSL_RPC_CALL_RESPONSE;
    out->result = f[1];
    return XSL_RPC_CALL_OK;
}

int xsl_rpc_client_hash(const char *s)
{
    return s && strlen(s) == 64 &&
           strspn(s, "0123456789abcdefABCDEF") == 64;
}

static char *request(XslRpcReadMethod method, uint64_t height, const char *const hashes[],
                     size_t count, uint64_t offset, int confirmed_only, size_t *size)
{
    if (count > HASH_MAX || (count && !hashes)) return NULL;
    size_t capacity = 192 + 68 * count;
    char *body = malloc(capacity);
    if (!body) return NULL;
    int n;
    if ((method == XSL_RPC_READ_INFO || method == XSL_RPC_READ_PEERS ||
         method == XSL_RPC_READ_MEMPOOL || method == XSL_RPC_READ_UTXO_ANALYTICS ||
         method == XSL_RPC_READ_MINER_DOMINANCE) && !count) {
        if ((method == XSL_RPC_READ_UTXO_ANALYTICS || method == XSL_RPC_READ_MINER_DOMINANCE) && height) {
            free(body);
            return NULL;
        }
        const char *name = method == XSL_RPC_READ_INFO ? "info" :
                           method == XSL_RPC_READ_PEERS ? "peers" :
                           method == XSL_RPC_READ_MEMPOOL ? "mempool" :
                           method == XSL_RPC_READ_UTXO_ANALYTICS ? "utxo_analytics" : "miner_dominance";
        n = snprintf(body, capacity, "{\"method\":\"%s\",\"params\":{}}", name);
    } else if (method == XSL_RPC_READ_HEADERS && !count && height >= 1 && height <= XSL_RPC_HEADER_READ_LIMIT)
        n = snprintf(body, capacity, "{\"method\":\"get_headers\",\"params\":{\"count\":%" PRIu64 "}}", height);
    else if (method == XSL_RPC_READ_BLOCK_HEIGHT && !count)
        n = snprintf(body, capacity, "{\"method\":\"get_block\",\"params\":{\"height\":%" PRIu64 "}}", height);
    else if ((method == XSL_RPC_READ_TX || method == XSL_RPC_READ_BLOCK_HASH) &&
             count == 1 && xsl_rpc_client_hash(hashes[0]))
        n = snprintf(body, capacity, "{\"method\":\"%s\",\"params\":{\"%s\":\"%s\"}}",
                     method == XSL_RPC_READ_TX ? "get_tx" : "get_block",
                     method == XSL_RPC_READ_TX ? "txid" : "hash", hashes[0]);
    else if (method == XSL_RPC_READ_SEEN || method == XSL_RPC_READ_UTXOS ||
             (method == XSL_RPC_READ_HISTORY && count && height >= 1 && height <= 21)) {
        const char *name = method == XSL_RPC_READ_SEEN ? "seen_addresses" :
                           method == XSL_RPC_READ_UTXOS ? "utxos" : "address_history";
        if (method == XSL_RPC_READ_HISTORY)
            n = snprintf(body, capacity,
                         "{\"method\":\"%s\",\"params\":{\"include_mempool\":%s,\"limit\":%" PRIu64
                         ",\"offset\":%" PRIu64 ",\"addr_hashes\":[", name,
                         confirmed_only ? "false" : "true", height, offset);
        else n = snprintf(body, capacity, "{\"method\":\"%s\",\"params\":{\"addr_hashes\":[", name);
        if (n < 0 || (size_t)n >= capacity) goto invalid;
        for (size_t i = 0; i < count; ++i) {
            if (!xsl_rpc_client_hash(hashes[i])) goto invalid;
            if (i) body[n++] = ',';
            body[n++] = '"';
            memcpy(body + n, hashes[i], 64);
            n += 64;
            body[n++] = '"';
        }
        memcpy(body + n, "]}}", 3);
        n += 3;
    } else goto invalid;
    if (n < 0 || (size_t)n >= capacity) goto invalid;
    *size = (size_t)n;
    return body;
invalid:
    free(body);
    return NULL;
}

struct XslRpcPin {
    const XslRpcClient *client;
    char token[COOKIE_MAX + 1];
};

XslRpcCallResult xsl_rpc_pin(const XslRpcClient *client, XslRpcPin **out)
{
    if (!out) return XSL_RPC_CALL_INVALID;
    *out = NULL;
    struct sockaddr_storage peer;
    socklen_t len;
    if (!client || client->timeout_ms < 1 || client->timeout_ms > 60000 ||
        !endpoint(client->loopback, &peer, &len)) return XSL_RPC_CALL_INVALID;
    XslRpcPin *pin = calloc(1, sizeof *pin);
    if (!pin) return XSL_RPC_CALL_RESPONSE;
    if (!cookie(client->cookie_path, pin->token)) {
        xsl_rpc_unpin(pin);
        return XSL_RPC_CALL_COOKIE;
    }
    pin->client = client;
    *out = pin;
    return XSL_RPC_CALL_OK;
}

void xsl_rpc_unpin(XslRpcPin *pin)
{
    if (!pin) return;
    wipe(pin->token, sizeof pin->token);
    free(pin);
}

static XslRpcCallResult exchange(const XslRpcClient *client, const XslRpcPin *pin,
                                 const char *body, size_t body_len, unsigned char shape,
                                 int submitting, XslRpcAnswer *answer)
{
    *answer = (XslRpcAnswer){0};
    struct sockaddr_storage peer;
    socklen_t len;
    if (!client || client->timeout_ms < 1 || client->timeout_ms > 60000 ||
        !endpoint(client->loopback, &peer, &len)) return XSL_RPC_CALL_INVALID;
    int attempted = 0;
    char token[COOKIE_MAX + 1] = {0}, header[1024] = {0};
    XslRpcCallResult result = XSL_RPC_CALL_COOKIE;
    if (!pin && !cookie(client->cookie_path, token)) goto done;
    int n = snprintf(header, sizeof header,
                     "POST / HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
                     "X-Scruple-Cookie: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                     client->loopback, pin ? pin->token : token, body_len);
    result = XSL_RPC_CALL_INVALID;
    if (n <= 0 || (size_t)n >= sizeof header) goto done;
    int64_t now = now_ms();
    result = XSL_RPC_CALL_UNREACHABLE;
    if (now < 0) goto done;
    int64_t until = now + client->timeout_ms;
    int fd = connect_local(&peer, len, until);
    if (fd < 0) {
        if (errno == ETIMEDOUT) result = XSL_RPC_CALL_TIMEOUT;
        goto done;
    }
    if (send_bytes(fd, header, (size_t)n, until)) {
        attempted = 1;
        if (send_bytes(fd, body, body_len, until))
            result = response(fd, until, shape, submitting, answer);
        else if (errno == ETIMEDOUT) result = XSL_RPC_CALL_TIMEOUT;
    } else if (errno == ETIMEDOUT) result = XSL_RPC_CALL_TIMEOUT;
    close(fd);
done:
    if (result != XSL_RPC_CALL_OK) xsl_rpc_answer_free(answer);
    wipe(token, sizeof token);
    wipe(header, sizeof header);
    if (submitting && attempted && result != XSL_RPC_CALL_OK &&
        result != XSL_RPC_CALL_AUTH && result != XSL_RPC_CALL_REJECTED)
        return XSL_RPC_CALL_UNCERTAIN;
    return result;
}

static XslRpcCallResult rpc_read(const XslRpcClient *client, const XslRpcPin *pin, XslRpcReadMethod method,
                             uint64_t height, const char *const hashes[], size_t count,
                             XslRpcAnswer *answer)
{
    *answer = (XslRpcAnswer){0};
    size_t size;
    char *body = request(method, height, hashes, count, 0, 0, &size);
    if (!body) return XSL_RPC_CALL_INVALID;
    unsigned char shape = (method == XSL_RPC_READ_SEEN || method == XSL_RPC_READ_UTXOS ||
                           method == XSL_RPC_READ_PEERS || method == XSL_RPC_READ_HISTORY) ? '[' : '{';
    XslRpcCallResult result = exchange(client, pin, body, size, shape, 0, answer);
    free(body);
    return result;
}

static XslRpcCallResult rpc_submit(const XslRpcClient *client, const XslRpcPin *pin,
                                   const char *hex, const char *expected_txid,
                                   uint64_t fee, int fast_fluff)
{
    enum { TX_HEX_MAX = 200000 };
    if (!hex || !xsl_rpc_client_hash(expected_txid) || (fast_fluff != 0 && fast_fluff != 1))
        return XSL_RPC_CALL_INVALID;
    size_t len = strnlen(hex, TX_HEX_MAX + 1);
    if (!len || len > TX_HEX_MAX || len % 2 || strspn(hex, "0123456789abcdefABCDEF") != len)
        return XSL_RPC_CALL_INVALID;
    size_t cap = len + 96;
    char *body = malloc(cap);
    if (!body) return XSL_RPC_CALL_RESPONSE;
    int written = snprintf(body, cap, "{\"method\":\"submit_tx\",\"params\":{\"tx_hex\":\"%s\",\"fast_fluff\":%s}}",
                           hex, fast_fluff ? "true" : "false");
    if (written <= 0 || (size_t)written >= cap) { free(body); return XSL_RPC_CALL_INVALID; }
    XslRpcAnswer answer;
    XslRpcCallResult result = exchange(client, pin, body, (size_t)written, '{', 1, &answer);
    free(body);
    if (result != XSL_RPC_CALL_OK) return result;

    static const char *const names[] = {"txid", "fee", "bytes", "fast_fluff"};
    XslJsonView f[4];
    char id[65];
    size_t chars;
    uint64_t submitted_fee, bytes;
    int observed_fluff;
    int exact = xsl_json_fields(answer.result, names, f, 4) &&
                xsl_rpc_json_text(&f[0], id, sizeof id, &chars) && chars == 64 &&
                xsl_rpc_client_hash(id) && !strcasecmp(id, expected_txid) &&
                xsl_json_uint(f[1], &submitted_fee) && submitted_fee == fee &&
                xsl_json_uint(f[2], &bytes) && bytes == len / 2 &&
                xsl_json_bool(f[3], &observed_fluff) && observed_fluff == fast_fluff;
    xsl_rpc_answer_free(&answer);
    return exact ? XSL_RPC_CALL_OK : XSL_RPC_CALL_UNCERTAIN;
}

XslRpcCallResult xsl_rpc_client_read(const XslRpcClient *client, XslRpcReadMethod method,
                                     uint64_t height, const char *const hashes[], size_t count,
                                     XslRpcAnswer *answer)
{
    return rpc_read(client, NULL, method, height, hashes, count, answer);
}

XslRpcCallResult xsl_rpc_pinned_read(const XslRpcPin *pin, XslRpcReadMethod method,
                                     uint64_t height, const char *const hashes[], size_t count,
                                     XslRpcAnswer *answer)
{
    return rpc_read(pin ? pin->client : NULL, pin, method, height, hashes, count, answer);
}

XslRpcCallResult xsl_rpc_client_submit_tx(const XslRpcClient *client, const char *hex,
                                         const char *id, uint64_t fee, int fluff)
{
    return rpc_submit(client, NULL, hex, id, fee, fluff);
}

XslRpcCallResult xsl_rpc_pinned_history_page(const XslRpcPin *pin, uint64_t offset, uint64_t limit,
    const char *const hashes[], size_t count, XslRpcAnswer *answer)
{
    if (!answer) return XSL_RPC_CALL_INVALID;
    *answer = (XslRpcAnswer){0};
    if (!pin || offset > 10000) return XSL_RPC_CALL_INVALID;
    size_t size;
    char *body = request(XSL_RPC_READ_HISTORY, limit, hashes, count, offset, 1, &size);
    if (!body) return XSL_RPC_CALL_INVALID;
    XslRpcCallResult result = exchange(pin->client, pin, body, size, '[', 0, answer);
    free(body);
    return result;
}

XslRpcCallResult xsl_rpc_pinned_devnet_template(const XslRpcPin *pin, const char *payout,
                                                      XslRpcAnswer *out)
{
    if (!out) return XSL_RPC_CALL_INVALID;
    *out = (XslRpcAnswer){0};
    if (!pin || !payout || strncmp(payout, "dxsl1", 5) ||
        strnlen(payout, XSL_ADDRESS_TEXT_MAX) == XSL_ADDRESS_TEXT_MAX || payout[strspn(payout, "abcdefghijklmnopqrstuvwxyz0123456789")])
        return XSL_RPC_CALL_INVALID;
    char request_body[192];
    int n = snprintf(request_body, sizeof request_body,
                     "{\"method\":\"get_block_template\",\"params\":{\"address\":\"%s\"}}", payout);
    if (n <= 0 || (size_t)n >= sizeof request_body) return XSL_RPC_CALL_INVALID;
    return exchange(pin->client, pin, request_body, (size_t)n, '{', 0, out);
}

XslRpcCallResult xsl_rpc_pinned_devnet_submit_block(const XslRpcPin *pin, const uint8_t *block,
                                                       size_t size, XslRpcAnswer *out)
{
    if (!out) return XSL_RPC_CALL_INVALID;
    *out = (XslRpcAnswer){0};
    if (!pin || !block || size <= XSL_HEADER_SIZE || size > XSL_MAX_BLOCK_BYTES) return XSL_RPC_CALL_INVALID;
    static const char head[] = "{\"method\":\"submit_block\",\"params\":{\"block_hex\":\"";
    static const char tail[] = "\"}}";
    static const char hex[] = "0123456789abcdef";
    size_t cap = sizeof head - 1 + size * 2 + sizeof tail;
    char *body = malloc(cap);
    if (!body) return XSL_RPC_CALL_RESPONSE;
    memcpy(body, head, sizeof head - 1);
    char *p = body + sizeof head - 1;
    for (size_t i = 0; i < size; ++i) {
        *p++ = hex[block[i] >> 4];
        *p++ = hex[block[i] & 15];
    }
    memcpy(p, tail, sizeof tail);
    XslRpcCallResult result = exchange(pin->client, pin, body, cap - 1, '{', 1, out);
    free(body);
    return result;
}

XslRpcCallResult xsl_rpc_pinned_submit(const XslRpcPin *pin, const char *hex,
                                     const char *id, uint64_t fee, int fluff)
{
    return rpc_submit(pin ? pin->client : NULL, pin, hex, id, fee, fluff);
}

void xsl_rpc_answer_free(XslRpcAnswer *answer)
{
    free(answer->body);
    *answer = (XslRpcAnswer){0};
}

const char *xsl_rpc_call_error(XslRpcCallResult result)
{
    switch (result) {
    case XSL_RPC_CALL_OK: return "";
    case XSL_RPC_CALL_INVALID: return "invalid request (use a numeric loopback endpoint)";
    case XSL_RPC_CALL_COOKIE: return "unreadable or unsafe RPC cookie file";
    case XSL_RPC_CALL_UNREACHABLE: return "could not reach the local RPC server";
    case XSL_RPC_CALL_TIMEOUT: return "local RPC request timed out";
    case XSL_RPC_CALL_AUTH: return "RPC authentication failed";
    case XSL_RPC_CALL_RESPONSE: return "invalid or oversized RPC response";
    case XSL_RPC_CALL_REJECTED: return "local RPC server rejected the request";
    case XSL_RPC_CALL_UNCERTAIN: return "submission not confirmed; check the exact transaction ID before retrying";
    }
    return "local RPC failed";
}
