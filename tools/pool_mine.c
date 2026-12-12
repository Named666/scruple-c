#define _POSIX_C_SOURCE 200809L
#include "address.h"
#include "pool_session.h"
#include "pool_workers.h"
#include "pool_ws.h"
#include "wallet_payout.h"

#include <curl/curl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

enum { TICK_MS = 10, CONNECT_MS = 5000, SEND_MS = 500, READ_BUDGET = 64 };

typedef struct {
    const char *url, *address, *worker, *ca_file, *wallet;
    XslNetwork network;
    unsigned threads;
    int full_memory;
} Options;
typedef struct {
    XslPoolSession *session;
    XslPoolWorkers *workers;
    XslPoolWs *ws;
    char text[XSL_POOL_JSON_LIMIT];
    uint64_t random, hashes, sample, hps;
} Runner;

static volatile sig_atomic_t stopped;
static void stop(int signo) { (void)signo; stopped = 1; }

static uint64_t now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}

static int options(int argc, char **argv, Options *o)
{
    int network = -1;
    o->threads = 1;
    o->worker = "default";
    for (int i = 1; i < argc; ++i) {
        const char *key = argv[i];
        if (!strcmp(key, "--full-mem")) { o->full_memory = 1; continue; }
        if (++i == argc) return 0;
        const char *v = argv[i];
        if (!strcmp(key, "--pool")) o->url = v;
        else if (!strcmp(key, "--to") || !strcmp(key, "--address")) o->address = v;
        else if (!strcmp(key, "--wallet")) o->wallet = v;
        else if (!strcmp(key, "--worker")) o->worker = *v ? v : "default";
        else if (!strcmp(key, "--ca-file")) o->ca_file = v;
        else if (!strcmp(key, "--network")) {
            if (!strcmp(v, "mainnet")) network = XSL_MAINNET;
            else if (!strcmp(v, "testnet")) network = XSL_TESTNET;
            else if (!strcmp(v, "devnet")) network = XSL_DEVNET;
            else return 0;
        } else if (!strcmp(key, "--mode")) {
            if (!strcmp(v, "light")) o->full_memory = 0;
            else if (!strcmp(v, "full")) o->full_memory = 1;
            else return 0;
        } else if (!strcmp(key, "--threads")) {
            unsigned n = 0;
            if (!*v) return 0;
            for (; *v; ++v) {
                if (*v < '0' || *v > '9' || (n = n * 10 + (unsigned)(*v - '0')) > XSL_POOL_WORKER_MAX)
                    return 0;
            }
            if (!n) return 0;
            o->threads = n;
        } else return 0;
    }
    if (network < 0 || !o->url || (!o->address && !o->wallet) ||
        strlen(o->worker) > 1000 || (strncasecmp(o->url, "ws://", 5) && strncasecmp(o->url, "wss://", 6)))
        return 0;
    int actual_net;
    uint8_t version;
    XslHash payout;
    if (o->address && (!xsl_address_parse(o->address, &actual_net, &version, payout) ||
                       (actual_net >= 0 && actual_net != network))) return 0;
    o->network = (XslNetwork)network;
    return 1;
}

static void report(const XslPoolAccounting *a, uint64_t hps)
{
    fprintf(stderr, "pool: %" PRIu64 " H/s, accepted=%" PRIu64 " rejected=%" PRIu64
            " blocks=%" PRIu64 " pending=%" PRIu64 " paid=%" PRIu64 "\n",
            hps, a->accepted, a->rejected, a->blocks, a->pending_grains, a->paid_grains);
}

static void sample(Runner *r, uint64_t now)
{
    if (now - r->sample >= 1000) {
        uint64_t hashes = xsl_pool_workers_hashes(r->workers);
        r->hps = (hashes - r->hashes) * 1000 / (now - r->sample);
        r->hashes = hashes;
        r->sample = now;
    }
}

static void disconnect(Runner *r, uint64_t now)
{
    xsl_pool_workers_reset(r->workers);
    xsl_pool_ws_close(r->ws);
    r->ws = NULL;
    r->random ^= r->random << 13;
    r->random ^= r->random >> 7;
    r->random ^= r->random << 17;
    xsl_pool_session_disconnected(r->session, now, 80 + (unsigned)(r->random % 41));
}

/* 2: yield with more reads pending, 1: drained, 0: reconnect, -1: bad Welcome. */
static int receive(Runner *r)
{
    for (unsigned i = 0; i < READ_BUDGET && !stopped; ++i) {
        size_t n;
        const unsigned char *text;
        XslPoolWsResult read = xsl_pool_ws_recv(r->ws, &text, &n);
        if (read == XSL_WS_AGAIN) return 1;
        if (read == XSL_WS_PROGRESS) continue;
        if (read == XSL_WS_CONTROL) {
            xsl_pool_session_received(r->session, now_ms());
            continue;
        }
        if (read != XSL_WS_TEXT) return 0;
        XslPoolEvent e = xsl_pool_session_text(r->session, text, n, now_ms());
        if (e == XSL_POOL_EVENT_FATAL_WELCOME) {
            fprintf(stderr, "pool: incompatible Welcome protocol or network\n");
            return -1;
        }
        if (e == XSL_POOL_EVENT_RESOURCE) return 0;
        if (e == XSL_POOL_EVENT_WELCOME) fprintf(stderr, "pool: registered\n");
        if (e == XSL_POOL_EVENT_ACK) report(xsl_pool_session_accounting(r->session), r->hps);
        if (e == XSL_POOL_EVENT_WELCOME || e == XSL_POOL_EVENT_WORK ||
            e == XSL_POOL_EVENT_DIFFICULTY || e == XSL_POOL_EVENT_ACK) {
            XslPoolJob job;
            uint64_t ticket = xsl_pool_session_current(r->session, &job);
            if (ticket) xsl_pool_workers_job(r->workers, ticket, &job, e == XSL_POOL_EVENT_WORK);
        }
    }
    return 2;
}

static int submit(Runner *r, int priority)
{
    unsigned sent = 0, scanned = 0, limit = priority ? 16 : 8;
    XslPoolHitRecord hit;
    while (!stopped && sent < limit && scanned++ < 256 &&
           xsl_pool_workers_take(r->workers, priority, &hit)) {
        size_t n = xsl_pool_session_submit(r->session, r->text, sizeof r->text, hit.ticket,
                                           hit.nonce, hit.digest, hit.block, r->hps);
        if (!n) continue;
        if (!xsl_pool_ws_send(r->ws, r->text, n, SEND_MS)) return 0;
        ++sent;
    }
    return 1;
}

static int mine(Runner *r, const Options *o)
{
    struct timespec delay = {0, TICK_MS * 1000000L};
    while (!stopped) {
        if (xsl_pool_workers_failed(r->workers)) {
            fprintf(stderr, "pool: RandomX worker failed\n");
            return 1;
        }
        uint64_t now = now_ms();
        sample(r, now);
        if (!r->ws) {
            if (xsl_pool_session_tick(r->session, now) == XSL_POOL_EVENT_CONNECT) {
                char err[160];
                r->ws = xsl_pool_ws_open(o->url, o->ca_file, CONNECT_MS, err, sizeof err);
                if (!r->ws) {
                    fprintf(stderr, "pool: connect failed: %s\n", err);
                    disconnect(r, now_ms());
                } else {
                    size_t n = xsl_pool_hello(r->text, sizeof r->text, o->address, o->worker,
                                              "scruple-c", r->hps);
                    if (!n) return 1;
                    if (!xsl_pool_session_connected(r->session, now_ms()) ||
                        !xsl_pool_ws_send(r->ws, r->text, n, SEND_MS)) disconnect(r, now_ms());
                }
            }
        } else {
            int rc = receive(r);
            if (rc < 0) return 1;
            XslPoolEvent tick = xsl_pool_session_tick(r->session, now_ms());
            if (!rc || tick == XSL_POOL_EVENT_WELCOME_TIMEOUT || tick == XSL_POOL_EVENT_IDLE ||
                (rc == 1 && (!submit(r, 1) || !submit(r, 0)))) {
                disconnect(r, now_ms());
            } else if (tick == XSL_POOL_EVENT_PING) {
                size_t n = xsl_pool_ping(r->text, sizeof r->text, (uint64_t)time(NULL), r->hps);
                if (!n || !xsl_pool_ws_send(r->ws, r->text, n, SEND_MS)) disconnect(r, now_ms());
            }
        }
        nanosleep(&delay, NULL);
    }
    return 0;
}

static const char *wallet_pass(void *ctx)
{
    (void)ctx;
    return getenv("SCRUPLE_PASSPHRASE");
}

int main(int argc, char **argv)
{
    Options o = {0};
    if (!options(argc, argv, &o)) {
        fprintf(stderr, "usage: %s --pool ws[s]://host/path --network devnet|testnet|mainnet"
                        " (--to ADDRESS | --wallet PATH) [--worker NAME] [--threads N] [--mode light|full] [--ca-file PEM]\n", argv[0]);
        return 2;
    }
    char address[XSL_ADDRESS_TEXT_MAX];
    if (!o.address) {
        XslWalletViewResult view = xsl_wallet_mining_payout(o.wallet, o.network, wallet_pass, NULL, address);
        if (view != XSL_WALLET_VIEW_OK) {
            const char *why = view == XSL_WALLET_VIEW_MISSING ? "wallet does not exist; create it first" :
                              view == XSL_WALLET_VIEW_AUTH ? "cannot decrypt wallet; check SCRUPLE_PASSPHRASE" :
                              view == XSL_WALLET_VIEW_NO_KEY ? "wallet has no payout keys" :
                              "wallet is invalid or not a private regular file";
            fprintf(stderr, "pool: %s\n", why);
            return 1;
        }
        o.address = address;
    }
    if (!strncasecmp(o.url, "ws://", 5))
        fprintf(stderr, "pool: plaintext WebSocket does not authenticate the pool; prefer wss://\n");
    struct sigaction action = {0};
    sigemptyset(&action.sa_mask);
    action.sa_handler = stop;
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL)) return 1;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
    Runner *r = calloc(1, sizeof *r);
    if (!r) { curl_global_cleanup(); return 1; }
    r->sample = now_ms();
    r->random = r->sample ^ (uint64_t)getpid() ^ UINT64_C(0xdcbe6184a53e7781);
    r->session = xsl_pool_session_create(o.network, 1000);
    r->workers = xsl_pool_workers_start(o.threads, o.full_memory);
    int rc = r->session && r->workers ? mine(r, &o) : 1;
    xsl_pool_ws_close(r->ws);
    uint64_t total = xsl_pool_workers_stop(r->workers);
    if (!rc) {
        const XslPoolAccounting *a = xsl_pool_session_accounting(r->session);
        printf("{\"total_hashes\":%" PRIu64 ",\"accepted_shares\":%" PRIu64
               ",\"rejected_shares\":%" PRIu64 ",\"blocks_found\":%" PRIu64 "}\n",
               total, a->accepted, a->rejected, a->blocks);
    }
    xsl_pool_session_destroy(r->session);
    free(r);
    curl_global_cleanup();
    return rc;
}
