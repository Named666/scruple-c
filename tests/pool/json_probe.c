#include "pool_json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void number(const char *key, uint64_t n)
{
    printf(",\"%s\":%" PRIu64, key, n);
}

static void optional(const char *key, XslPoolOptionalNumber option)
{
    if (option.present) number(key, option.value);
}

static void string(const char *key, XslJsonView str)
{
    printf(",\"%s\":", key);
    if (str.start) fwrite(str.start, 1, (size_t)(str.end - str.start), stdout);
    else fputs("\"\"", stdout);
}

static void boolean(const char *key, int v)
{
    printf(",\"%s\":%s", key, v ? "true" : "false");
}

static void print_server(const XslPoolServerMessage *m)
{
    static const char *const tags[] = {"welcome", "job", "set_difficulty", "share_ack", "pong", "error"};
    printf("{\"type\":\"%s\"", tags[m->kind]);
    switch (m->kind) {
    case XSL_POOL_WELCOME:
        string("protocol", m->value.welcome.protocol);
        string("network", m->value.welcome.network);
        string("pool_name", m->value.welcome.pool_name);
        string("worker_id", m->value.welcome.worker_id);
        number("fee_bps", m->value.welcome.fee_bps);
        number("maturity", m->value.welcome.maturity);
        number("min_payout_grains", m->value.welcome.min_payout_grains);
        number("share_difficulty", m->value.welcome.share_difficulty);
        break;
    case XSL_POOL_JOB:
        string("job_id", m->value.job.id);
        string("header_hex", m->value.job.header_hex);
        string("seed_hash", m->value.job.seed_hash);
        string("share_target_hex", m->value.job.share_target_hex);
        number("height", m->value.job.height);
        number("share_difficulty", m->value.job.share_difficulty);
        number("nonce_start", m->value.job.nonce_start);
        number("nonce_end", m->value.job.nonce_end);
        optional("network_target_bits", m->value.job.network_target_bits);
        boolean("clean_jobs", m->value.job.clean_jobs);
        break;
    case XSL_POOL_SET_DIFFICULTY:
        number("share_difficulty", m->value.share_difficulty);
        break;
    case XSL_POOL_SHARE_ACK:
        number("req_id", m->value.ack.req_id);
        boolean("accepted", m->value.ack.accepted);
        boolean("block_found", m->value.ack.block_found);
        optional("share_difficulty", m->value.ack.share_difficulty);
        optional("pending_grains", m->value.ack.pending_grains);
        optional("paid_grains", m->value.ack.paid_grains);
        optional("accepted_shares", m->value.ack.accepted_shares);
        optional("rejected_shares", m->value.ack.rejected_shares);
        if (m->value.ack.reason.start) string("reason", m->value.ack.reason);
        break;
    case XSL_POOL_PONG:
        number("ts", m->value.pong.ts);
        optional("pool_hps", m->value.pong.pool_hps);
        optional("workers", m->value.pong.workers);
        optional("pending_grains", m->value.pong.pending_grains);
        break;
    case XSL_POOL_ERROR:
        string("code", m->value.error.code);
        string("message", m->value.error.message);
        break;
    }
    puts("}");
}

int main(void)
{
    static char line[XSL_POOL_JSON_LIMIT + 4], out[XSL_POOL_JSON_LIMIT + 1];
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strlen(line);
        if (n < 2 || line[n - 1] != '\n') return 2;
        if (line[0] == 'H') {
            const char *rig = "rig\"\\\n" "\xf0\x9f\x94\xa7";
            if (xsl_pool_hello(out, 7, "dxsl", rig, "scruple/c", 900) ||
                xsl_pool_hello(out, sizeof out, "dxsl", "\xc0\xaf", "scruple/c", 900) ||
                !xsl_pool_hello(out, sizeof out, "dxsl", rig, "scruple/c", 900)) return 1;
            puts(out);
        } else if (line[0] == 'P') {
            if (xsl_pool_ping(out, 2, UINT64_MAX, 0) ||
                !xsl_pool_ping(out, sizeof out, UINT64_MAX, 0)) return 1;
            puts(out);
        } else {
            XslPoolServerMessage m;
            const unsigned char *json = (const unsigned char *)line + 1;
            if (!xsl_pool_server_json(json, n - 2, &m)) puts("null");
            else if (line[0] == 'd') print_server(&m);
            else if (line[0] == 'j') {
                XslPoolJob job;
                if (!xsl_pool_json_job(&m, &job)) puts("null");
                else {
                    for (size_t i = 0; i < XSL_HASH_SIZE; ++i)
                        printf("%02x", (unsigned)job.share_target[i]);
                    putchar('\n');
                }
            } else if (line[0] == 'S' && m.kind == XSL_POOL_JOB) {
                XslHash digest;
                memset(digest, 0xa5, sizeof digest);
                char id[32];
                size_t id_bytes;
                if (!xsl_json_utf8(m.value.job.id, id, sizeof id, &id_bytes) || id_bytes != 8 ||
                    memcmp(id, "A\0\"\xf0\x9f\x94\xa7Z", 8)) return 1;
                if (!xsl_pool_submit(out, sizeof out, 5, m.value.job.id, UINT64_MAX, digest, 900))
                    return 1;
                puts(out);
            } else return 2;
        }
    }
    return ferror(stdin) ? 1 : 0;
}
