#include "solo_job.h"
#include "mining.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

struct ScrupleSoloJob {
    pthread_mutex_t lock;
    ScrupleSoloPhase phase;
    int stop;
};

ScrupleSoloJob *scruple_solo_new(void)
{
    ScrupleSoloJob *job = calloc(1, sizeof *job);
    if (job && pthread_mutex_init(&job->lock, NULL) != 0) { free(job); return NULL; }
    return job;
}

void scruple_solo_free(ScrupleSoloJob *job)
{
    if (job) { pthread_mutex_destroy(&job->lock); free(job); }
}

ScrupleSoloPhase scruple_solo_phase(ScrupleSoloJob *job)
{
    pthread_mutex_lock(&job->lock);
    ScrupleSoloPhase phase = job->phase;
    pthread_mutex_unlock(&job->lock);
    return phase;
}

int scruple_solo_cancel(ScrupleSoloJob *job)
{
    pthread_mutex_lock(&job->lock);
    int stoppable = job->phase < SCRUPLE_SOLO_SUBMITTING;
    if (stoppable) job->stop = 1;
    pthread_mutex_unlock(&job->lock);
    return stoppable;
}

static int cancelled(void *data)
{
    ScrupleSoloJob *job = data;
    pthread_mutex_lock(&job->lock);
    int stop = job->stop;
    pthread_mutex_unlock(&job->lock);
    return stop;
}

static int begin_submit(void *data)
{
    ScrupleSoloJob *job = data;
    pthread_mutex_lock(&job->lock);
    int enter = !job->stop && job->phase == SCRUPLE_SOLO_CHECKING;
    if (enter) job->phase = SCRUPLE_SOLO_SUBMITTING;
    pthread_mutex_unlock(&job->lock);
    return enter;
}

static void set_phase(ScrupleSoloJob *job, ScrupleSoloPhase phase)
{
    pthread_mutex_lock(&job->lock);
    job->phase = phase;
    pthread_mutex_unlock(&job->lock);
}

ScrupleSoloResult scruple_solo_run(ScrupleSoloJob *job, const XslRpcClient *client,
                                  const char *payout, uint64_t max_attempts)
{
    ScrupleSoloResult result = {.outcome = SCRUPLE_SOLO_ALREADY_USED,
        .template_status = SCRUPLE_TEMPLATE_INVALID, .commit_status = SCRUPLE_MINE_BAD_RESULT};
    if (!job) return result;
    pthread_mutex_lock(&job->lock);
    int first = job->phase == SCRUPLE_SOLO_QUEUED;
    if (first) job->phase = SCRUPLE_SOLO_PREPARING;
    pthread_mutex_unlock(&job->lock);
    if (!first) return result;

    XslRpcPin *pin = NULL;
    XslProof *proof = NULL;
    ScrupleMiningTemplate t = {0};
    uint8_t *solved = NULL;
    result.outcome = SCRUPLE_SOLO_CANCELLED;
    if (cancelled(job)) goto done;
    result.outcome = SCRUPLE_SOLO_RESOURCE;
    if (!max_attempts || max_attempts > 65536) goto done;
    if (xsl_rpc_pin(client, &pin) != XSL_RPC_CALL_OK) {
        result.template_status = SCRUPLE_TEMPLATE_RPC;
        result.outcome = SCRUPLE_SOLO_NO_TEMPLATE;
        goto done;
    }
    result.template_status = scruple_mining_template(pin, payout, &t);
    if (cancelled(job)) { result.outcome = SCRUPLE_SOLO_CANCELLED; goto done; }
    if (result.template_status != SCRUPLE_TEMPLATE_OK) {
        result.outcome = SCRUPLE_SOLO_NO_TEMPLATE;
        goto done;
    }
    proof = xsl_proof_create();
    solved = malloc(t.size);
    if (!solved || !proof) goto done;
    memcpy(solved, t.bytes, t.size);
    set_phase(job, SCRUPLE_SOLO_HASHING);
    XslHash found;
    switch (xsl_mine_block_cancellable(proof, t.seed, solved, t.size, max_attempts, found, cancelled, job)) {
        case XSL_MINE_CANCELLED: result.outcome = SCRUPLE_SOLO_CANCELLED; goto done;
        case XSL_MINE_EXHAUSTED: result.outcome = SCRUPLE_SOLO_EXHAUSTED; goto done;
        case XSL_MINE_FOUND: break;
        default: goto done;
    }
    set_phase(job, SCRUPLE_SOLO_CHECKING);
    const ScrupleMineGate gate = {cancelled, begin_submit, job};
    result.commit_status = scruple_mining_commit(pin, &t, solved, t.size, &gate, result.active_id);
    switch (result.commit_status) {
        case SCRUPLE_MINE_ACTIVE:
            result.height = t.height;
            result.outcome = SCRUPLE_SOLO_ACTIVE;
            break;
        case SCRUPLE_MINE_CANCELLED: result.outcome = SCRUPLE_SOLO_CANCELLED; break;
        case SCRUPLE_MINE_UNCERTAIN: result.outcome = SCRUPLE_SOLO_UNCERTAIN; break;
        default: result.outcome = SCRUPLE_SOLO_NOT_ACTIVE;
    }
done:
    free(solved);
    xsl_proof_destroy(proof);
    scruple_mining_template_free(&t);
    xsl_rpc_unpin(pin);
    pthread_mutex_lock(&job->lock);
    if (job->stop) result.outcome = SCRUPLE_SOLO_CANCELLED;
    job->phase = SCRUPLE_SOLO_FINISHED;
    pthread_mutex_unlock(&job->lock);
    return result;
}
