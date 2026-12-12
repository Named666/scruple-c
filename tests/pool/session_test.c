#include "pool_session.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const char *const welcome =
    "{\"type\":\"welcome\",\"protocol\":\"scruple-pool-v1\","
    "\"network\":\"\\u3000DeVNeT \",\"share_difficulty\":1}";

static XslPoolEvent frame(XslPoolSession *s, const char *text, uint64_t ms)
{
    return xsl_pool_session_text(s, (const unsigned char *)text, strlen(text), ms);
}

static void hex(const unsigned char *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2*i] = digits[data[i] >> 4];
        out[2*i+1] = digits[data[i] & 15];
    }
    out[2*len] = 0;
}

static XslPoolEvent job(XslPoolSession *s, const char *json_id, int clean, unsigned timestamp,
                        uint64_t diff, uint64_t ms)
{
    XslHeader h = {.version = 1, .timestamp = timestamp, .target_bits = 0x01010000};
    unsigned char raw[XSL_HEADER_SIZE];
    xsl_header_encode(&h, raw);
    char header[2 * XSL_HEADER_SIZE + 1], seed[65], msg[768];
    XslHash salt = {1};
    hex(raw, sizeof raw, header);
    hex(salt, sizeof salt, seed);
    int n = snprintf(msg, sizeof msg,
                     "{\"type\":\"job\",\"job_id\":%s,\"height\":10,\"header_hex\":\"%s\","
                     "\"seed_hash\":\"%s\",\"share_difficulty\":%" PRIu64
                     ",\"nonce_start\":1,\"nonce_end\":1000,\"clean_jobs\":%s}",
                     json_id, header, seed, diff, clean ? "true" : "false");
    assert(n > 0 && (size_t)n < sizeof msg);
    return frame(s, msg, ms);
}

int main(void)
{
    XslPoolSession *s = xsl_pool_session_create(XSL_DEVNET, 100);
    assert(s);
    assert(xsl_pool_session_tick(s, 0) == XSL_POOL_EVENT_CONNECT);
    assert(xsl_pool_session_connected(s, 0));
    assert(job(s, "\"j1\"", 1, 42, 2, 10) == XSL_POOL_EVENT_IGNORE);
    assert(frame(s, "{\"type\":\"share_ack\",\"req_id\":0,\"accepted\":true}", 13)
           == XSL_POOL_EVENT_IGNORE);
    assert(!xsl_pool_session_current(s, NULL));
    assert(xsl_pool_session_tick(s, 9999) == XSL_POOL_EVENT_IGNORE);
    assert(xsl_pool_session_tick(s, 10000) == XSL_POOL_EVENT_WELCOME_TIMEOUT);
    xsl_pool_session_disconnected(s, 10000, 80);
    assert(!xsl_pool_session_connected(s, 10079));
    assert(xsl_pool_session_connected(s, 10080));
    xsl_pool_session_disconnected(s, 10080, 120);
    assert(!xsl_pool_session_connected(s, 10319));
    assert(xsl_pool_session_connected(s, 10320));
    assert(frame(s, welcome, 10321) == XSL_POOL_EVENT_WELCOME);
    assert(xsl_pool_session_tick(s, 13319) == XSL_POOL_EVENT_IGNORE);
    assert(xsl_pool_session_tick(s, 13320) == XSL_POOL_EVENT_PING);
    assert(xsl_pool_session_tick(s, 28319) == XSL_POOL_EVENT_IGNORE);
    assert(xsl_pool_session_tick(s, 28320) == XSL_POOL_EVENT_PING);
    assert(xsl_pool_session_tick(s, 55321) == XSL_POOL_EVENT_IDLE);
    xsl_pool_session_received(s, 55321);
    assert(xsl_pool_session_tick(s, 55321) != XSL_POOL_EVENT_IDLE);

    XslPoolJob work;
    assert(job(s, "\"j1\"", 1, 42, 8, 56000) == XSL_POOL_EVENT_WORK);
    uint64_t j1 = xsl_pool_session_current(s, &work);
    assert(j1 && work.difficulty == 8);
    assert(job(s, "\"j\\u0031\"", 0, 42, 9, 56001) == XSL_POOL_EVENT_DIFFICULTY);
    assert(xsl_pool_session_current(s, &work) == j1 && work.difficulty == 9);
    assert(job(s, "\"replacement\"", 0, 42, 10, 56002) == XSL_POOL_EVENT_DIFFICULTY);
    assert(xsl_pool_session_current(s, &work) == j1 && work.difficulty == 10);
    assert(job(s, "\"j2\"", 0, 43, 8, 56003) == XSL_POOL_EVENT_WORK);
    uint64_t j2 = xsl_pool_session_current(s, &work);
    assert(j1 != j2 && xsl_pool_session_active(s, j1) && xsl_pool_session_active(s, j2));
    assert(job(s, "\"j2\"", 1, 43, 0, 56004) == XSL_POOL_EVENT_BAD_JOB);
    assert(xsl_pool_session_current(s, NULL) == j2 && xsl_pool_session_active(s, j1));

    const char *ack = "{\"type\":\"share_ack\",\"req_id\":1,\"accepted\":true,"
        "\"share_difficulty\":16,\"pending_grains\":23,\"paid_grains\":42,\"block_found\":true}";
    assert(frame(s, ack, 56005) == XSL_POOL_EVENT_ACK);
    assert(xsl_pool_session_current(s, &work) == j2 && work.difficulty == 16);
    const XslPoolAccounting *a = xsl_pool_session_accounting(s);
    assert(a->accepted == 1 && a->rejected == 0 && a->blocks == 1 && a->pending_grains == 23 && a->paid_grains == 42);
    assert(frame(s, "{\"type\":\"share_ack\",\"req_id\":2,\"accepted\":false,\"rejected_shares\":8}", 56006)
           == XSL_POOL_EVENT_ACK && a->rejected == 8);
    assert(frame(s, "{\"type\":\"pong\",\"ts\":0,\"workers\":7,\"pool_hps\":999}", 56007)
           == XSL_POOL_EVENT_PONG && a->pool_hps == 999 && a->pool_workers == 7);
    char out[512];
    XslHash mostly_high; memset(mostly_high, 0xff, sizeof mostly_high);
    XslHash low = {0};
    assert(!xsl_pool_session_submit(s, out, sizeof out, j2, 5, mostly_high, 0, 199));
    assert(xsl_pool_session_submit(s, out, sizeof out, j1, 5, low, 0, 199));
    assert(strstr(out, "\"req_id\":1,\"job_id\":\"j1\""));
    assert(job(s, "\"j1\"", 1, 43, 16, 56008) == XSL_POOL_EVENT_WORK);
    uint64_t clean_j1 = xsl_pool_session_current(s, NULL);
    assert(clean_j1 != j1 && clean_j1 != j2 && xsl_pool_session_active(s, clean_j1));
    assert(!xsl_pool_session_submit(s, out, sizeof out, j1, 5, low, 1, 0));
    assert(!xsl_pool_session_submit(s, out, sizeof out, j2, 5, low, 0, 0));
    assert(xsl_pool_session_submit(s, out, sizeof out, clean_j1, 5, low, 1, 0));
    assert(strstr(out, "\"req_id\":2,\"job_id\":\"j1\""));
    xsl_pool_session_disconnected(s, 56009, 100);
    assert(!xsl_pool_session_current(s, NULL) && !xsl_pool_session_active(s, clean_j1));
    assert(!xsl_pool_session_connected(s, 56108) && xsl_pool_session_connected(s, 56109));
    assert(job(s, "\"j1\"", 1, 43, 8, 56110) == XSL_POOL_EVENT_IGNORE);
    assert(frame(s, welcome, 56111) == XSL_POOL_EVENT_WELCOME);
    assert(job(s, "\"j1\"", 1, 43, 8, 56112) == XSL_POOL_EVENT_WORK);
    assert(!xsl_pool_session_active(s, clean_j1));
    uint64_t next_j1 = xsl_pool_session_current(s, NULL);
    assert(xsl_pool_session_submit(s, out, sizeof out, next_j1, 5, low, 0, 199));
    assert(strstr(out, "\"req_id\":3,\"job_id\":\"j1\""));
    assert(frame(s, "{\"type\":\"welcome\",\"protocol\":\"scruple-pool-v1\",\"network\":\"mainnet\",\"share_difficulty\":1}",
                 56113) == XSL_POOL_EVENT_FATAL_WELCOME);
    assert(!xsl_pool_session_current(s, NULL) && !xsl_pool_session_active(s, next_j1));
    xsl_pool_session_disconnected(s, 56114, 100);
    assert(xsl_pool_session_tick(s, 1000000) == XSL_POOL_EVENT_IGNORE);
    xsl_pool_session_destroy(s);
    s = xsl_pool_session_create(XSL_DEVNET, 100);
    assert(s && xsl_pool_session_connected(s, 0));
    assert(frame(s, welcome, 1) == XSL_POOL_EVENT_WELCOME);
    char id[24];
    for (unsigned i = 0; i < 128; ++i) {
        snprintf(id, sizeof id, "\"r-%u\"", i);
        assert(job(s, id, 0, 42 + i, 1, 2 + i) == XSL_POOL_EVENT_WORK);
    }
    uint64_t last = xsl_pool_session_current(s, NULL);
    assert(job(s, "\"overflow\"", 0, 180, 1, 130) == XSL_POOL_EVENT_RESOURCE);
    assert(xsl_pool_session_current(s, NULL) == last);
    assert(job(s, "\"overflow\"", 1, 180, 1, 131) == XSL_POOL_EVENT_WORK);
    assert(!xsl_pool_session_active(s, last));
    xsl_pool_session_destroy(s);
    puts("Pool session: Welcome, VarDiff, ACK, clean/nonclean work, timers and reconnect passed.");
    return 0;
}
