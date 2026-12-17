#ifndef SCRUPLE_GUI_SOLO_JOB_H
#define SCRUPLE_GUI_SOLO_JOB_H
#include "mining_template.h"

typedef struct ScrupleSoloJob ScrupleSoloJob;
typedef enum {
    SCRUPLE_SOLO_QUEUED, SCRUPLE_SOLO_PREPARING, SCRUPLE_SOLO_HASHING,
    SCRUPLE_SOLO_CHECKING, SCRUPLE_SOLO_SUBMITTING, SCRUPLE_SOLO_FINISHED
} ScrupleSoloPhase;
typedef enum {
    SCRUPLE_SOLO_ACTIVE, SCRUPLE_SOLO_CANCELLED, SCRUPLE_SOLO_NO_TEMPLATE,
    SCRUPLE_SOLO_EXHAUSTED, SCRUPLE_SOLO_RESOURCE, SCRUPLE_SOLO_NOT_ACTIVE,
    SCRUPLE_SOLO_UNCERTAIN, SCRUPLE_SOLO_ALREADY_USED
} ScrupleSoloOutcome;
typedef struct {
    ScrupleSoloOutcome outcome;
    ScrupleTemplateStatus template_status;
    ScrupleMineCommitStatus commit_status;
    uint64_t height; /* Only set for payload proved active. */
    XslHash active_id;
} ScrupleSoloResult;

/* One worker owns run() and its borrowed RPC configuration / approved payout
 * until it returns. The UI owns lifecycle and must join before destruction or
 * shutting down the owned isolated devnet. No secrets are held by this job. */
ScrupleSoloJob *scruple_solo_new(void);
void scruple_solo_free(ScrupleSoloJob *);
ScrupleSoloPhase scruple_solo_phase(ScrupleSoloJob *);
/* Returns true only if stop is guaranteed to prevent any submission. */
int scruple_solo_cancel(ScrupleSoloJob *);
ScrupleSoloResult scruple_solo_run(ScrupleSoloJob *, const XslRpcClient *, const char *payout,
                                  uint64_t max_attempts);
#endif
