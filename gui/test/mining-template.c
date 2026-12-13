#define _POSIX_C_SOURCE 200809L
#include "mining_template.h"
#include "address.h"
#include "mining.h"
#include "solo_job.h"
#include <inttypes.h>
#include <pthread.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cancel_on(void *opaque)
{
    unsigned *calls = opaque;
    return --*calls == 0;
}

static int permit_unless_cancelled(void *ctx) { return !cancel_on(ctx); }

typedef struct {
    ScrupleSoloJob *job;
    const XslRpcClient *client;
    const char *payout;
    ScrupleSoloResult result;
} JobRun;

static void *run_job(void *data)
{
    JobRun *r = data;
    r->result = scruple_solo_run(r->job, r->client, r->payout, 4096);
    return NULL;
}

static int probe_job(const XslRpcClient *client, const char *payout, const char *mode)
{
    ScrupleSoloJob *job = scruple_solo_new();
    if (!job || scruple_solo_phase(job) != SCRUPLE_SOLO_QUEUED) return 1;
    JobRun run = {.job = job, .client = client, .payout = payout};
    int ok = 0;
    if (!strcmp(mode, "job cancelled")) {
        if (scruple_solo_cancel(job)) {
            run_job(&run);
            ok = run.result.outcome == SCRUPLE_SOLO_CANCELLED && !run.result.height;
        }
    } else if (!strcmp(mode, "job active")) {
        run_job(&run);
        ok = run.result.outcome == SCRUPLE_SOLO_ACTIVE && run.result.height != 0;
    } else {
        ScrupleSoloPhase wanted = !strcmp(mode, "job stop preparing")
            ? SCRUPLE_SOLO_PREPARING : !strcmp(mode, "job stop checking")
            ? SCRUPLE_SOLO_CHECKING : SCRUPLE_SOLO_SUBMITTING;
        pthread_t thread;
        if (pthread_create(&thread, NULL, run_job, &run) != 0) {
            scruple_solo_free(job);
            return 1;
        }
        const struct timespec retry = {0, 1000000};
        ScrupleSoloPhase phase;
        for (unsigned i = 0; i < 4000; ++i) {
            phase = scruple_solo_phase(job);
            if (phase >= wanted) break;
            nanosleep(&retry, NULL);
        }
        int stop = phase == wanted ? scruple_solo_cancel(job) : -1;
        pthread_join(thread, NULL);
        ok = !run.result.height && (wanted != SCRUPLE_SOLO_SUBMITTING
            ? stop == 1 && run.result.outcome == SCRUPLE_SOLO_CANCELLED
            : stop == 0 && run.result.outcome == SCRUPLE_SOLO_UNCERTAIN);
    }
    ok = ok && scruple_solo_phase(job) == SCRUPLE_SOLO_FINISHED && !scruple_solo_cancel(job) &&
        scruple_solo_run(job, client, payout, 4096).outcome == SCRUPLE_SOLO_ALREADY_USED;
    if (ok) printf("job %d\n", (int)run.result.outcome);
    scruple_solo_free(job);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *const statuses[] = {"ok", "payout", "network", "changed", "rpc", "invalid"};
    XslHash hash;
    memset(hash, 0x57, sizeof hash);
    char payout[XSL_ADDRESS_TEXT_MAX];
    if (!xsl_address_format_bech32m(XSL_DEVNET, 1, hash, payout, sizeof payout)) return 1;
    if (argc == 2 && !strcmp(argv[1], "address")) { puts(payout); return 0; }
    if (argc != 4) return 2;
    if (!strcmp(argv[3], "wrong network")) {
        if (!xsl_address_format_bech32m(XSL_MAINNET, 1, hash, payout, sizeof payout)) return 1;
    }
    XslRpcPin *pin = NULL;
    XslRpcClient client = {.loopback = argv[1], .cookie_path = argv[2], .timeout_ms = 5000};
    if (!strncmp(argv[3], "job ", 4)) return probe_job(&client, payout, argv[3]);
    if (xsl_rpc_pin(&client, &pin) != XSL_RPC_CALL_OK) return 1;
    ScrupleMiningTemplate res;
    ScrupleTemplateStatus status = scruple_mining_template(pin, payout, &res);
    if (status < SCRUPLE_TEMPLATE_OK || status > SCRUPLE_TEMPLATE_INVALID) return 1;
    if (status == SCRUPLE_TEMPLATE_OK) {
        if (!res.bytes || !res.size) return 1;
        if (!strcmp(argv[3], "solve")) {
            uint8_t *solved = malloc(res.size);
            XslProof *proof = xsl_proof_create();
            if (!solved || !proof) return 1;
            memcpy(solved, res.bytes, res.size);
            XslHash solved_id, observed_id, untouched;
            memset(untouched, 0x55, sizeof untouched);
            memcpy(solved_id, untouched, sizeof solved_id);
            unsigned cancel = 1;
            if (xsl_mine_block_cancellable(proof, res.seed, solved, res.size, 4096,
                    solved_id, cancel_on, &cancel) != XSL_MINE_CANCELLED ||
                memcmp(solved_id, untouched, sizeof solved_id) || memcmp(solved, res.bytes, res.size))
                return 1;
            cancel = 2;
            if (xsl_mine_block_cancellable(proof, res.seed, solved, res.size, 4096,
                    solved_id, cancel_on, &cancel) != XSL_MINE_CANCELLED ||
                memcmp(solved_id, untouched, sizeof solved_id) || memcmp(solved, res.bytes, res.size))
                return 1;
            if (xsl_mine_block(proof, res.seed, solved, res.size, 4096, solved_id) != XSL_MINE_FOUND)
                return 1;
            xsl_proof_destroy(proof);
            memcpy(observed_id, untouched, sizeof observed_id);
            unsigned after_anchor = 2;
            ScrupleMineGate gate = {cancel_on, permit_unless_cancelled, &after_anchor};
            if (scruple_mining_commit(pin, &res, solved, res.size, &gate,
                                      observed_id) != SCRUPLE_MINE_CANCELLED ||
                memcmp(observed_id, untouched, sizeof observed_id)) return 1;
            solved[0] ^= 1;
            if (scruple_mining_commit(pin, &res, solved, res.size, NULL,
                    observed_id) != SCRUPLE_MINE_BAD_RESULT) return 1;
            solved[0] ^= 1;
            ScrupleMineCommitStatus committed = scruple_mining_commit(pin, &res, solved, res.size,
                                                                        NULL, observed_id);
            if (committed == SCRUPLE_MINE_ACTIVE) {
                if (memcmp(solved_id, observed_id, sizeof observed_id)) return 1;
                printf("active %" PRIu64 " ", res.height);
                for (size_t i = 0; i < sizeof observed_id; ++i) printf("%02x", (unsigned)observed_id[i]);
                putchar('\n');
                /* Even the exact solved bytes cannot be resent on the next tip. */
                if (scruple_mining_commit(pin, &res, solved, res.size, NULL,
                        observed_id) != SCRUPLE_MINE_STALE) return 1;
            } else {
                if (memcmp(observed_id, untouched, sizeof observed_id)) return 1;
                printf("commit %d\n", (int)committed);
            }
            free(solved);
        } else printf("ok %" PRIu64 "\n", res.height);
    } else {
        if (res.bytes || res.size || res.height) return 1;
        puts(statuses[status]);
    }
    xsl_rpc_unpin(pin);
    scruple_mining_template_free(&res);
    return 0;
}
