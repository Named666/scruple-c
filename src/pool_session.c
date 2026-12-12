#include "pool_session.h"
#include "difficulty.h"

#include <stdlib.h>
#include <string.h>

enum {
    LIVE_IDS = 128, LIVE_ID_BYTES = 1024 * 1024, BACKOFF_MAX = 30000,
    WELCOME_WAIT = 10000, IDLE_WAIT = 45000, FIRST_PING = 3000, PING_INTERVAL = 15000
};
typedef enum { WAIT, HELLO, LIVE, FATAL } Phase;
typedef struct { char *ptr; size_t len; } Text;
typedef struct { Text id, wire_id; uint64_t ticket; } LiveId;

struct XslPoolSession {
    Phase phase;
    XslNetwork network;
    uint64_t opened, rx, ping, retry_at, base, backoff, next_ticket, next_request, current;
    int sent_ping;
    LiveId ids[LIVE_IDS];
    size_t count, bytes;
    Text header_hex;
    XslPoolJob work;
    XslPoolAccounting accounts;
};

static uint64_t add(uint64_t a, uint64_t b) { return UINT64_MAX - a < b ? UINT64_MAX : a + b; }
static uint64_t elapsed(uint64_t now, uint64_t was) { return now < was ? 0 : now - was; }

static int copy(XslJsonView span, Text *t)
{
    if (!xsl_json_utf8(span, NULL, 0, &t->len) || t->len > XSL_POOL_JSON_LIMIT) return 0;
    t->ptr = malloc(t->len + 1);
    return t->ptr && xsl_json_utf8(span, t->ptr, t->len + 1, NULL);
}

static int equal(Text a, Text b)
{
    return a.ptr && b.ptr && a.len == b.len && !memcmp(a.ptr, b.ptr, a.len);
}

static void clear_work(XslPoolSession *s)
{
    for (size_t i = 0; i < s->count; ++i) {
        free(s->ids[i].id.ptr);
        free(s->ids[i].wire_id.ptr);
    }
    s->count = s->bytes = 0;
    free(s->header_hex.ptr);
    s->header_hex = (Text){0};
    s->current = 0;
    s->work = (XslPoolJob){0};
}

XslPoolSession *xsl_pool_session_create(XslNetwork network, uint64_t base)
{
    if ((unsigned)network > XSL_DEVNET) return NULL;
    XslPoolSession *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->network = network;
    s->base = s->backoff = base < 50 ? 50 : base > BACKOFF_MAX ? BACKOFF_MAX : base;
    s->next_ticket = s->next_request = 1;
    return s;
}

void xsl_pool_session_destroy(XslPoolSession *s)
{
    if (s) clear_work(s);
    free(s);
}

int xsl_pool_session_connected(XslPoolSession *s, uint64_t now)
{
    if (!s || s->phase != WAIT || now < s->retry_at) return 0;
    s->phase = HELLO;
    s->opened = s->rx = s->ping = now;
    s->sent_ping = 0;
    return 1;
}

void xsl_pool_session_received(XslPoolSession *s, uint64_t now)
{
    if (s && (s->phase == HELLO || s->phase == LIVE) && now > s->rx) s->rx = now;
}

void xsl_pool_session_disconnected(XslPoolSession *s, uint64_t now, unsigned jitter_pct)
{
    if (!s || s->phase == FATAL) return;
    clear_work(s);
    s->phase = WAIT;
    if (jitter_pct < 80 || jitter_pct > 120) jitter_pct = 100;
    uint64_t delay = s->backoff * jitter_pct / 100;
    s->retry_at = add(now, delay < 50 ? 50 : delay);
    s->backoff = s->backoff >= BACKOFF_MAX / 2 ? BACKOFF_MAX : 2 * s->backoff;
}

XslPoolEvent xsl_pool_session_tick(XslPoolSession *s, uint64_t now)
{
    if (!s || s->phase == FATAL) return XSL_POOL_EVENT_IGNORE;
    if (s->phase == WAIT) return now >= s->retry_at ? XSL_POOL_EVENT_CONNECT : XSL_POOL_EVENT_IGNORE;
    if (s->phase == HELLO && elapsed(now, s->opened) >= WELCOME_WAIT)
        return XSL_POOL_EVENT_WELCOME_TIMEOUT;
    if (elapsed(now, s->rx) >= IDLE_WAIT) return XSL_POOL_EVENT_IDLE;
    if (s->phase == LIVE &&
        ((!s->sent_ping && elapsed(now, s->opened) >= FIRST_PING) ||
         elapsed(now, s->ping) >= PING_INTERVAL)) {
        s->sent_ping = 1;
        s->ping = now;
        return XSL_POOL_EVENT_PING;
    }
    return XSL_POOL_EVENT_IGNORE;
}

static XslPoolEvent install(XslPoolSession *s, const XslPoolServerMessage *m)
{
    XslPoolJob job;
    if (!xsl_pool_json_job(m, &job)) return XSL_POOL_EVENT_BAD_JOB;
    Text id = {0}, header = {0};
    XslPoolEvent result = XSL_POOL_EVENT_RESOURCE;
    if (!copy(m->value.job.id, &id) || !copy(m->value.job.header_hex, &header)) goto done;

    int clean = m->value.job.clean_jobs;
    size_t n = clean ? 0 : s->count, i = 0;
    while (i < n && !equal(id, s->ids[i].id)) ++i;
    if (i == n) {
        size_t rawlen = (size_t)(m->value.job.id.end - m->value.job.id.start);
        size_t bytes = clean ? 0 : s->bytes;
        if (n == LIVE_IDS || id.len + rawlen > LIVE_ID_BYTES - bytes || !s->next_ticket) goto done;
        char *raw = malloc(rawlen);
        if (!raw) goto done;
        memcpy(raw, m->value.job.id.start, rawlen);
        if (clean) clear_work(s);
        s->ids[i] = (LiveId){id, {raw, rawlen}, s->next_ticket++};
        s->bytes += id.len + rawlen;
        ++s->count;
        id = (Text){0};
    }

    /* Rust's restart key deliberately excludes job ID, height, difficulty
     * and pool accounting; it compares the full original header hex. */
    if (s->current && equal(header, s->header_hex) &&
        !memcmp(job.seed, s->work.seed, sizeof job.seed) &&
        job.first_nonce == s->work.first_nonce && job.last_nonce == s->work.last_nonce) {
        (void)xsl_pool_retarget(&s->work, job.difficulty);
        result = XSL_POOL_EVENT_DIFFICULTY;
    } else {
        free(s->header_hex.ptr);
        s->header_hex = header;
        header = (Text){0};
        s->work = job;
        s->current = s->ids[i].ticket;
        result = XSL_POOL_EVENT_WORK;
    }
done:
    free(id.ptr);
    free(header.ptr);
    return result;
}

static void update(uint64_t *value, XslPoolOptionalNumber from)
{
    if (from.present) *value = from.value;
}

XslPoolEvent xsl_pool_session_text(XslPoolSession *s, const unsigned char *frame, size_t len, uint64_t now)
{
    if (!s || (s->phase != LIVE && s->phase != HELLO)) return XSL_POOL_EVENT_IGNORE;
    xsl_pool_session_received(s, now);
    XslPoolServerMessage m;
    if (!xsl_pool_server_json(frame, len, &m)) return XSL_POOL_EVENT_BAD_FRAME;
    if (m.kind == XSL_POOL_WELCOME) {
        if (!xsl_pool_json_welcome(m.value.welcome.protocol, m.value.welcome.network, s->network)) {
            clear_work(s);
            s->phase = FATAL;
            return XSL_POOL_EVENT_FATAL_WELCOME;
        }
        s->phase = LIVE;
        s->backoff = s->base;
        uint64_t d = m.value.welcome.share_difficulty;
        if (s->current) (void)xsl_pool_retarget(&s->work, d ? d : 1);
        return XSL_POOL_EVENT_WELCOME;
    }
    if (m.kind == XSL_POOL_ERROR) return XSL_POOL_EVENT_SERVER_ERROR;
    if (s->phase != LIVE) return XSL_POOL_EVENT_IGNORE;
    switch (m.kind) {
    case XSL_POOL_JOB: return install(s, &m);
    case XSL_POOL_SET_DIFFICULTY:
        if (!m.value.share_difficulty) return XSL_POOL_EVENT_IGNORE;
        if (s->current) (void)xsl_pool_retarget(&s->work, m.value.share_difficulty);
        return XSL_POOL_EVENT_DIFFICULTY;
    case XSL_POOL_SHARE_ACK: {
        XslPoolAccounting *a = &s->accounts;
        if (s->current && m.value.ack.share_difficulty.present && m.value.ack.share_difficulty.value)
            (void)xsl_pool_retarget(&s->work, m.value.ack.share_difficulty.value);
        update(&a->pending_grains, m.value.ack.pending_grains);
        update(&a->paid_grains, m.value.ack.paid_grains);
        if (m.value.ack.accepted_shares.present) a->accepted = m.value.ack.accepted_shares.value;
        else if (m.value.ack.accepted) a->accepted = add(a->accepted, 1);
        if (m.value.ack.rejected_shares.present) a->rejected = m.value.ack.rejected_shares.value;
        else if (!m.value.ack.accepted) a->rejected = add(a->rejected, 1);
        if (m.value.ack.block_found) a->blocks = add(a->blocks, 1);
        return XSL_POOL_EVENT_ACK;
    }
    case XSL_POOL_PONG:
        update(&s->accounts.pool_hps, m.value.pong.pool_hps);
        update(&s->accounts.pool_workers, m.value.pong.workers);
        update(&s->accounts.pending_grains, m.value.pong.pending_grains);
        return XSL_POOL_EVENT_PONG;
    default: return XSL_POOL_EVENT_IGNORE;
    }
}

uint64_t xsl_pool_session_current(const XslPoolSession *s, XslPoolJob *work)
{
    if (!s || !s->current) return 0;
    if (work) *work = s->work;
    return s->current;
}

const XslPoolAccounting *xsl_pool_session_accounting(const XslPoolSession *s)
{
    return s ? &s->accounts : NULL;
}

static const LiveId *lookup(const XslPoolSession *s, uint64_t ticket)
{
    if (!s || s->phase != LIVE || !ticket) return NULL;
    for (size_t i = 0; i < s->count; ++i) if (s->ids[i].ticket == ticket) return &s->ids[i];
    return NULL;
}

int xsl_pool_session_active(const XslPoolSession *s, uint64_t ticket)
{
    return lookup(s, ticket) != NULL;
}

size_t xsl_pool_session_submit(XslPoolSession *s, char *out, size_t cap, uint64_t ticket,
                                uint64_t nonce, const XslHash digest, int block, uint64_t hps)
{
    const LiveId *id = lookup(s, ticket);
    if (!id) return 0;
    if (!block && s->work.difficulty >= 16) {
        XslHash grace;
        if (!xsl_pool_share_target(s->work.difficulty / 4, s->work.header.target_bits, grace) ||
            memcmp(digest, grace, sizeof grace) > 0) return 0;
    }
    const unsigned char *start = (const unsigned char *)id->wire_id.ptr;
    size_t written = xsl_pool_submit(out, cap, s->next_request, (XslJsonView){start, start + id->wire_id.len},
                                      nonce, digest, hps);
    if (written) ++s->next_request;
    return written;
}
