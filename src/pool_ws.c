#define _POSIX_C_SOURCE 200809L
#include "pool_ws.h"
#include "pool_json.h"

#include <curl/curl.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#if LIBCURL_VERSION_NUM < 0x080e01
#error "Pool transport requires libcurl 8.14.1 or newer with WebSocket support"
#endif

struct XslPoolWs {
    CURL *curl;
    curl_socket_t socket;
    size_t used, control_used;
    unsigned char control[125];
    int ended;
    unsigned char text[XSL_POOL_JSON_LIMIT];
};

static int ws_supported(const char *scheme)
{
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if (!v || v->version_num < 0x080e01 || !v->protocols) return 0;
    for (const char *const *p = v->protocols; *p; ++p)
        if (!strcasecmp(*p, scheme)) return 1;
    return 0;
}

void xsl_pool_ws_close(XslPoolWs *ws)
{
    if (!ws) return;
    if (ws->curl) curl_easy_cleanup(ws->curl);
    free(ws);
}

XslPoolWs *xsl_pool_ws_open(const char *url, const char *ca_file, long timeout_ms,
                            char *error, size_t error_size)
{
    const char *reason = "expected a ws:// or wss:// URL and a positive timeout";
    XslPoolWs *ws = NULL;
    if (!url || timeout_ms <= 0) goto fail;
    const char *scheme = !strncasecmp(url, "wss://", 6) ? "wss" :
                         !strncasecmp(url, "ws://", 5) ? "ws" : NULL;
    if (!scheme) goto fail;
    for (const unsigned char *p = (const unsigned char *)url; *p; ++p)
        if (*p <= ' ' || *p >= 127 || *p == '#') goto fail;
    reason = "this libcurl build does not support the requested WebSocket scheme";
    if (!ws_supported(scheme)) goto fail;
    reason = "could not allocate a pool connection";
    ws = calloc(1, sizeof *ws);
    if (!ws || !(ws->curl = curl_easy_init())) goto fail;
    CURLcode rc;
#define OPT(k, v) do { rc = curl_easy_setopt(ws->curl, k, v); \
    if (rc != CURLE_OK) { reason = curl_easy_strerror(rc); goto fail; } } while (0)
    OPT(CURLOPT_URL, url);
    OPT(CURLOPT_PROTOCOLS_STR, scheme);
    OPT(CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    OPT(CURLOPT_CONNECT_ONLY, 2L);
    OPT(CURLOPT_WS_OPTIONS, (long)CURLWS_NOAUTOPONG);
    OPT(CURLOPT_FOLLOWLOCATION, 0L);
    OPT(CURLOPT_PROXY, "");
    OPT(CURLOPT_NOSIGNAL, 1L);
    OPT(CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);
    OPT(CURLOPT_TIMEOUT_MS, timeout_ms);
    OPT(CURLOPT_SSL_VERIFYPEER, 1L);
    OPT(CURLOPT_SSL_VERIFYHOST, 2L);
    if (ca_file) OPT(CURLOPT_CAINFO, ca_file);
#undef OPT
    rc = curl_easy_perform(ws->curl);
    if (rc != CURLE_OK) { reason = curl_easy_strerror(rc); goto fail; }
    long response = 0;
    if (curl_easy_getinfo(ws->curl, CURLINFO_RESPONSE_CODE, &response) != CURLE_OK ||
        response != 101) { reason = "server did not upgrade to WebSocket"; goto fail; }
    if (curl_easy_getinfo(ws->curl, CURLINFO_ACTIVESOCKET, &ws->socket) != CURLE_OK ||
        ws->socket == CURL_SOCKET_BAD) { reason = "WebSocket disconnected during upgrade"; goto fail; }
    if (error && error_size) *error = 0;
    return ws;
fail:
    if (error && error_size) snprintf(error, error_size, "%s", reason);
    xsl_pool_ws_close(ws);
    return NULL;
}

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int send_frame(XslPoolWs *ws, const char *text, size_t len,
                      long timeout_ms, unsigned int flags)
{
    if (!ws || ws->ended || !text || len > XSL_POOL_JSON_LIMIT ||
        timeout_ms <= 0 || timeout_ms > INT_MAX) return 0;
    int64_t start = monotonic_ms();
    if (start < 0) return 0;
    size_t off = 0;
    for (;;) {
        size_t sent = 0;
        CURLcode rc = curl_ws_send(ws->curl, text + off, len - off, &sent, 0, flags);
        if ((rc != CURLE_OK && rc != CURLE_AGAIN) || sent > len - off) break;
        off += sent;
        if (off == len && rc == CURLE_OK) return 1;
        struct pollfd fd = { .fd = ws->socket, .events = POLLOUT };
        int ready;
        do {
            int64_t now = monotonic_ms();
            if (now < start || now - start >= timeout_ms) goto fail;
            ready = poll(&fd, 1, (int)(timeout_ms - (now - start)));
        } while (ready < 0 && errno == EINTR);
        if (ready <= 0 || !(fd.revents & POLLOUT)) break;
    }
fail:
    ws->ended = 1;
    return 0;
}

int xsl_pool_ws_send(XslPoolWs *ws, const char *text, size_t len, long timeout_ms)
{
    return len && send_frame(ws, text, len, timeout_ms, CURLWS_TEXT);
}

XslPoolWsResult xsl_pool_ws_recv(XslPoolWs *ws, const unsigned char **text, size_t *len)
{
    if (!ws || ws->ended) return XSL_WS_CLOSED;
    unsigned char chunk[8192];
    const struct curl_ws_frame *frame = NULL;
    size_t n = 0;
    CURLcode rc = curl_ws_recv(ws->curl, chunk, sizeof chunk, &n, &frame);
    if (rc == CURLE_AGAIN) return XSL_WS_AGAIN;
    if (rc == CURLE_GOT_NOTHING || (rc == CURLE_OK && frame && (frame->flags & CURLWS_CLOSE))) {
        ws->ended = 1;
        return XSL_WS_CLOSED;
    }
    if (rc != CURLE_OK || !frame || frame->bytesleft < 0) {
        ws->ended = 1;
        return XSL_WS_ERROR;
    }
    if (frame->flags & CURLWS_PING) {
        size_t left = sizeof ws->control - ws->control_used;
        if (n > left || (uint64_t)frame->bytesleft > left - n) {
            ws->ended = 1;
            return XSL_WS_ERROR;
        }
        memcpy(ws->control + ws->control_used, chunk, n);
        ws->control_used += n;
        if (frame->bytesleft) return XSL_WS_PROGRESS;
        if (!send_frame(ws, (const char *)ws->control, ws->control_used, 500, CURLWS_PONG))
            return XSL_WS_ERROR;
        ws->control_used = 0;
        return XSL_WS_CONTROL;
    }
    if (frame->flags & CURLWS_PONG) return frame->bytesleft ? XSL_WS_PROGRESS : XSL_WS_CONTROL;
    if (!(frame->flags & CURLWS_TEXT))
        return (frame->bytesleft || (frame->flags & CURLWS_CONT)) ? XSL_WS_PROGRESS : XSL_WS_CONTROL;
    size_t left = sizeof ws->text - ws->used;
    if (n > left || (uint64_t)frame->bytesleft > left - n) {
        ws->ended = 1;
        return XSL_WS_LIMIT;
    }
    memcpy(ws->text + ws->used, chunk, n);
    ws->used += n;
    if (frame->bytesleft || (frame->flags & CURLWS_CONT)) return XSL_WS_PROGRESS;
    if (text) *text = ws->text;
    if (len) *len = ws->used;
    ws->used = 0;
    return XSL_WS_TEXT;
}
