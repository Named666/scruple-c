#define _POSIX_C_SOURCE 200809L
#include "pool_ws.h"
#include "pool_session.h"

#include <curl/curl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "probe line %d\n", __LINE__); goto done; } } while (0)

int main(int argc, char **argv)
{
    if (argc != 4 || curl_global_init(CURL_GLOBAL_DEFAULT)) return 2;
    int status = 1, reject = !strcmp(argv[1], "reject"), limit = !strcmp(argv[1], "limit");
    char error[256], out[512];
    XslPoolSession *s = xsl_pool_session_create(XSL_DEVNET, 100);
    XslPoolWs *ws = xsl_pool_ws_open(argv[2], strcmp(argv[3], "-") ? argv[3] : NULL,
                                    1200, error, sizeof error);
    if (!ws) {
        fprintf(stderr, "%s\n", error);
        status = reject ? 0 : 1;
        goto done;
    }
    CHECK(!reject && s && xsl_pool_session_connected(s, 0));
    size_t n = xsl_pool_hello(out, sizeof out, "fixture-address", "c-fixture", "scruple-c", 0);
    CHECK(n && xsl_pool_ws_send(ws, out, n, 1000));
    int stage = 0;
    struct timespec sleep_for = {0, 2000000L};
    for (uint64_t t = 0; t < 1500; ++t) {
        const unsigned char *text;
        XslPoolWsResult r = xsl_pool_ws_recv(ws, &text, &n);
        if (r == XSL_WS_PROGRESS) continue;
        if (r == XSL_WS_AGAIN || r == XSL_WS_CONTROL) {
            if (r == XSL_WS_CONTROL) xsl_pool_session_received(s, t);
            nanosleep(&sleep_for, NULL);
            continue;
        }
        if (r == XSL_WS_LIMIT || r == XSL_WS_CLOSED) {
            status = (limit ? r == XSL_WS_LIMIT : r == XSL_WS_CLOSED && stage == 3) ? 0 : 1;
            goto done;
        }
        CHECK(r == XSL_WS_TEXT && !limit);
        XslPoolEvent e = xsl_pool_session_text(s, text, n, t);
        if (stage == 0) {
            CHECK(e == XSL_POOL_EVENT_WELCOME);
        } else if (stage == 1) {
            XslHash digest = {0};
            CHECK(e == XSL_POOL_EVENT_WORK);
            uint64_t ticket = xsl_pool_session_current(s, NULL);
            n = xsl_pool_session_submit(s, out, sizeof out, ticket, 5, digest, 0, 250);
            CHECK(n && xsl_pool_ws_send(ws, out, n, 1000));
        } else if (stage == 2) {
            const XslPoolAccounting *a = xsl_pool_session_accounting(s);
            CHECK(e == XSL_POOL_EVENT_ACK && a->accepted == 1 && a->pending_grains == 23);
        } else {
            CHECK(0);
        }
        ++stage;
    }
done:
    xsl_pool_ws_close(ws);
    xsl_pool_session_destroy(s);
    curl_global_cleanup();
    return status;
}
