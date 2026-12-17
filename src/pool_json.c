#include "pool_json.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N(a) (sizeof(a) / sizeof((a)[0]))

static int text(XslJsonView f, XslJsonView *out)
{
    if (!xsl_json_utf8(f, NULL, 0, NULL)) return 0;
    *out = f;
    return 1;
}

static int option(XslJsonView f, uint64_t max, XslPoolOptionalNumber *out)
{
    if (xsl_json_null(f)) return 1;
    if (!xsl_json_uint(f, &out->value) || out->value > max) return 0;
    out->present = 1;
    return 1;
}

#define FIELDS(...) \
    const char *const names[] = {__VA_ARGS__}; \
    XslJsonView f[N(names)]; \
    if (!xsl_json_fields(root, names, f, N(names))) return 0

static int welcome(XslJsonView root, XslPoolServerMessage *m)
{
    FIELDS("protocol", "network", "share_difficulty", "pool_name", "worker_id",
           "fee_bps", "maturity", "min_payout_grains");
    return text(f[0], &m->value.welcome.protocol) && text(f[1], &m->value.welcome.network) &&
           xsl_json_uint(f[2], &m->value.welcome.share_difficulty) &&
           (!f[3].start || text(f[3], &m->value.welcome.pool_name)) &&
           (!f[4].start || text(f[4], &m->value.welcome.worker_id)) &&
           (!f[5].start || (xsl_json_uint(f[5], &m->value.welcome.fee_bps) &&
                            m->value.welcome.fee_bps <= UINT16_MAX)) &&
           (!f[6].start || xsl_json_uint(f[6], &m->value.welcome.maturity)) &&
           (!f[7].start || xsl_json_uint(f[7], &m->value.welcome.min_payout_grains));
}

static int job(XslJsonView root, XslPoolServerMessage *m)
{
    FIELDS("job_id", "header_hex", "seed_hash", "height", "share_difficulty", "nonce_start",
           "nonce_end", "network_target_bits", "share_target_hex", "clean_jobs");
    return text(f[0], &m->value.job.id) && text(f[1], &m->value.job.header_hex) &&
           text(f[2], &m->value.job.seed_hash) && xsl_json_uint(f[3], &m->value.job.height) &&
           xsl_json_uint(f[4], &m->value.job.share_difficulty) &&
           xsl_json_uint(f[5], &m->value.job.nonce_start) && xsl_json_uint(f[6], &m->value.job.nonce_end) &&
           option(f[7], UINT32_MAX, &m->value.job.network_target_bits) &&
           (!f[8].start || text(f[8], &m->value.job.share_target_hex)) &&
           (!f[9].start || xsl_json_bool(f[9], &m->value.job.clean_jobs));
}

static int ack(XslJsonView root, XslPoolServerMessage *m)
{
    FIELDS("req_id", "accepted", "block_found", "share_difficulty", "pending_grains",
           "paid_grains", "accepted_shares", "rejected_shares", "reason");
    return xsl_json_uint(f[0], &m->value.ack.req_id) && xsl_json_bool(f[1], &m->value.ack.accepted) &&
           (!f[2].start || xsl_json_bool(f[2], &m->value.ack.block_found)) &&
           option(f[3], UINT64_MAX, &m->value.ack.share_difficulty) &&
           option(f[4], UINT64_MAX, &m->value.ack.pending_grains) &&
           option(f[5], UINT64_MAX, &m->value.ack.paid_grains) &&
           option(f[6], UINT64_MAX, &m->value.ack.accepted_shares) &&
           option(f[7], UINT64_MAX, &m->value.ack.rejected_shares) &&
           (xsl_json_null(f[8]) || text(f[8], &m->value.ack.reason));
}

static int pong(XslJsonView root, XslPoolServerMessage *m)
{
    FIELDS("ts", "pool_hps", "workers", "pending_grains");
    return xsl_json_uint(f[0], &m->value.pong.ts) &&
           option(f[1], UINT64_MAX, &m->value.pong.pool_hps) &&
           option(f[2], SIZE_MAX, &m->value.pong.workers) &&
           option(f[3], UINT64_MAX, &m->value.pong.pending_grains);
}

static int set_difficulty(XslJsonView root, XslPoolServerMessage *m)
{
    FIELDS("share_difficulty");
    return xsl_json_uint(f[0], &m->value.share_difficulty);
}

static int error(XslJsonView root, XslPoolServerMessage *m)
{
    FIELDS("code", "message");
    return text(f[0], &m->value.error.code) && text(f[1], &m->value.error.message);
}
#undef FIELDS

int xsl_pool_server_json(const unsigned char *bytes, size_t size, XslPoolServerMessage *out)
{
    const char *const tag[] = {"type"};
    static const struct {
        const char *tag;
        XslPoolMessageKind kind;
        int (*read)(XslJsonView, XslPoolServerMessage *);
    } kinds[] = {
        {"welcome", XSL_POOL_WELCOME, welcome}, {"job", XSL_POOL_JOB, job},
        {"set_difficulty", XSL_POOL_SET_DIFFICULTY, set_difficulty},
        {"share_ack", XSL_POOL_SHARE_ACK, ack}, {"pong", XSL_POOL_PONG, pong},
        {"error", XSL_POOL_ERROR, error},
    };
    XslJsonView root, f[1];
    char type[24];
    size_t n;
    if (!bytes || !out || !size || size > XSL_POOL_JSON_LIMIT ||
        !xsl_json_object(bytes, size, &root) || !xsl_json_fields(root, tag, f, 1) ||
        !xsl_json_utf8(f[0], type, sizeof type, &n) || strlen(type) != n) return 0;
    for (size_t i = 0; i < N(kinds); ++i) {
        if (strcmp(kinds[i].tag, type)) continue;
        XslPoolServerMessage m = {.kind = kinds[i].kind};
        if (!kinds[i].read(root, &m)) return 0;
        *out = m;
        return 1;
    }
    return 0;
}

/* Rust str::trim uses Unicode White_Space, not the active C locale. */
static size_t space(const unsigned char *p, size_t n)
{
    if (n && (*p == ' ' || (*p >= 9 && *p <= 13))) return 1;
    if (n >= 2 && p[0] == 0xc2 && (p[1] == 0x85 || p[1] == 0xa0)) return 2;
    if (n >= 3 &&
        ((p[0] == 0xe1 && p[1] == 0x9a && p[2] == 0x80) ||
         (p[0] == 0xe2 && p[1] == 0x80 && ((p[2] >= 0x80 && p[2] <= 0x8a) ||
           p[2] == 0xa8 || p[2] == 0xa9 || p[2] == 0xaf)) ||
         (p[0] == 0xe2 && p[1] == 0x81 && p[2] == 0x9f) ||
         (p[0] == 0xe3 && p[1] == 0x80 && p[2] == 0x80))) return 3;
    return 0;
}

static const unsigned char *trim(const unsigned char *p, size_t *n)
{
    size_t skip;
    while ((skip = space(p, *n))) { p += skip; *n -= skip; }
    while (*n) {
        size_t i = *n - 1;
        while (i && (p[i] & 0xc0) == 0x80) --i;
        if (space(p + i, *n - i) != *n - i) break;
        *n = i;
    }
    return p;
}

int xsl_pool_json_welcome(XslJsonView protocol, XslJsonView network, XslNetwork expected)
{
    static const char *const names[] = {"mainnet", "testnet", "devnet"};
    char version[sizeof XSL_POOL_PROTOCOL];
    size_t n;
    if ((unsigned)expected >= N(names) || !xsl_json_utf8(protocol, version, sizeof version, &n) ||
        n != sizeof version - 1 || memcmp(version, XSL_POOL_PROTOCOL, n) ||
        !xsl_json_utf8(network, NULL, 0, &n) || n > XSL_POOL_JSON_LIMIT) return 0;
    char *buf = malloc(n + 1);
    if (!buf) return 0;
    int same = xsl_json_utf8(network, buf, n + 1, &n);
    if (same) {
        const unsigned char *p = trim((const unsigned char *)buf, &n);
        same = n == strlen(names[expected]);
        for (size_t i = 0; same && i < n; ++i) {
            unsigned c = p[i];
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            same = c == (unsigned char)names[expected][i];
        }
    }
    free(buf);
    return same;
}

static int nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode a borrowed frame string with a resource bound before examining it.
 * An empty advisory target means no declaration. An ID uses out == NULL. */
static int job_string(XslJsonView view, unsigned char *out, size_t size, int allow_empty)
{
    if (!view.start) return allow_empty;
    size_t n;
    if (!xsl_json_utf8(view, NULL, 0, &n) || n > XSL_POOL_JSON_LIMIT) return 0;
    char *buf = malloc(n + 1);
    if (!buf) return 0;
    int result = 0;
    if (xsl_json_utf8(view, buf, n + 1, &n)) {
        const unsigned char *p = trim((const unsigned char *)buf, &n);
        if (!n && allow_empty) result = 1;
        else if (!out) result = n != 0;
        else if (n == 2 * size) {
            result = 2;
            for (size_t i = 0; i < size; ++i) {
                int a = nibble(p[2*i]), b = nibble(p[2*i+1]);
                if (a < 0 || b < 0) { result = 0; break; }
                out[i] = (unsigned char)(16 * a + b);
            }
        }
    }
    free(buf);
    return result;
}

int xsl_pool_json_job(const XslPoolServerMessage *m, XslPoolJob *out)
{
    if (!m || m->kind != XSL_POOL_JOB || !job_string(m->value.job.id, NULL, 0, 0)) return 0;
    unsigned char wire[XSL_HEADER_SIZE];
    XslHash seed, advisory;
    XslHeader h;
    if (!job_string(m->value.job.header_hex, wire, sizeof wire, 0) ||
        !job_string(m->value.job.seed_hash, seed, sizeof seed, 0) ||
        xsl_header_decode(wire, sizeof wire, &h) != XSL_WIRE_OK ||
        m->value.job.network_target_bits.value > UINT32_MAX) return 0;
    int t = job_string(m->value.job.share_target_hex, advisory, sizeof advisory, 1);
    uint32_t bits = (uint32_t)m->value.job.network_target_bits.value;
    return t && xsl_pool_job(&h, seed, m->value.job.network_target_bits.present ? &bits : NULL,
                             t == 2 ? advisory : NULL, m->value.job.share_difficulty,
                             m->value.job.nonce_start, m->value.job.nonce_end, out);
}

typedef struct { char *out; size_t cap, used; } Writer;

static int write(Writer *w, const void *p, size_t n)
{
    if (n >= w->cap - w->used) return 0;
    memcpy(w->out + w->used, p, n);
    w->used += n;
    w->out[w->used] = 0;
    return 1;
}

static int literal(Writer *w, const char *s) { return write(w, s, strlen(s)); }

static int quoted(Writer *w, const char *s)
{
    static const char hex[] = "0123456789abcdef";
    if (!s || !literal(w, "\"")) return 0;
    while (*s) {
        unsigned char c = (unsigned char)*s++;
        if (c == '"' || c == '\\') {
            char pair[] = {'\\', (char)c};
            if (!write(w, pair, sizeof pair)) return 0;
        } else if (c < 32) {
            char escaped[] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15]};
            if (!write(w, escaped, sizeof escaped)) return 0;
        } else if (!write(w, &c, 1)) return 0;
    }
    return literal(w, "\"");
}

static int number(Writer *w, uint64_t value)
{
    char num[21];
    int n = snprintf(num, sizeof num, "%" PRIu64, value);
    return n > 0 && (size_t)n < sizeof num && write(w, num, (size_t)n);
}

static int hps(Writer *w, uint64_t rate)
{
    return literal(w, ",\"reported_hps\":") && number(w, rate) && literal(w, "}");
}

size_t xsl_pool_hello(char *out, size_t cap, const char *address, const char *worker,
                       const char *agent, uint64_t rate)
{
    if (!out || !cap) return 0;
    Writer w = {out, cap > XSL_POOL_JSON_LIMIT + 1 ? XSL_POOL_JSON_LIMIT + 1 : cap, 0};
    XslJsonView check;
    if (literal(&w, "{\"type\":\"hello\",\"protocol\":\"" XSL_POOL_PROTOCOL "\",\"address\":") &&
        quoted(&w, address) && literal(&w, ",\"worker\":") && quoted(&w, worker) &&
        literal(&w, ",\"agent\":") && quoted(&w, agent) && hps(&w, rate) &&
        w.used <= XSL_POOL_JSON_LIMIT &&
        xsl_json_object((const unsigned char *)out, w.used, &check)) return w.used;
    *out = 0;
    return 0;
}

size_t xsl_pool_submit(char *out, size_t cap, uint64_t req_id, XslJsonView job_id,
                        uint64_t nonce, const XslHash digest, uint64_t rate)
{
    static const char hex[] = "0123456789abcdef";
    if (!out || !cap) return 0;
    Writer w = {out, cap > XSL_POOL_JSON_LIMIT + 1 ? XSL_POOL_JSON_LIMIT + 1 : cap, 0};
    char bytes[2 * XSL_HASH_SIZE];
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) {
        bytes[2*i] = hex[digest[i] >> 4];
        bytes[2*i+1] = hex[digest[i] & 15];
    }
    if (job_id.start && (size_t)(job_id.end - job_id.start) <= XSL_POOL_JSON_LIMIT &&
        xsl_json_utf8(job_id, NULL, 0, NULL) &&
        literal(&w, "{\"type\":\"submit\",\"req_id\":") && number(&w, req_id) &&
        literal(&w, ",\"job_id\":") && write(&w, job_id.start, (size_t)(job_id.end - job_id.start)) &&
        literal(&w, ",\"nonce\":") && number(&w, nonce) && literal(&w, ",\"hash_hex\":\"") &&
        write(&w, bytes, sizeof bytes) && literal(&w, "\"") && hps(&w, rate) &&
        w.used <= XSL_POOL_JSON_LIMIT) return w.used;
    *out = 0;
    return 0;
}

size_t xsl_pool_ping(char *out, size_t cap, uint64_t ts, uint64_t rate)
{
    if (!out || !cap) return 0;
    Writer w = {out, cap > XSL_POOL_JSON_LIMIT + 1 ? XSL_POOL_JSON_LIMIT + 1 : cap, 0};
    if (literal(&w, "{\"type\":\"ping\",\"ts\":") && number(&w, ts) && hps(&w, rate))
        return w.used;
    *out = 0;
    return 0;
}
