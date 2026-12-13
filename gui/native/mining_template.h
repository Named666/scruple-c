#ifndef SCRUPLE_GUI_MINING_TEMPLATE_H
#define SCRUPLE_GUI_MINING_TEMPLATE_H
#include "block.h"
#include "rpc_client.h"

typedef struct {
    uint8_t *bytes; /* Owned, released with scruple_mining_template_free. */
    size_t size;
    uint64_t height;
    XslHash seed;
} ScrupleMiningTemplate;

typedef enum {
    SCRUPLE_TEMPLATE_OK, SCRUPLE_TEMPLATE_PAYOUT, SCRUPLE_TEMPLATE_NOT_PRIVATE_DEVNET,
    SCRUPLE_TEMPLATE_CHANGED, SCRUPLE_TEMPLATE_RPC, SCRUPLE_TEMPLATE_INVALID
} ScrupleTemplateStatus;

/* Read only. Caller must bind this pinned endpoint to its owned isolated node.
 * Checks peer count, devnet genesis, active tip, expected target, epoch seed,
 * canonical block commitment and coinbase payout. No mining or submission. */
ScrupleTemplateStatus scruple_mining_template(const XslRpcPin *, const char *, ScrupleMiningTemplate *);
void scruple_mining_template_free(ScrupleMiningTemplate *);
typedef enum {
    SCRUPLE_MINE_ACTIVE, SCRUPLE_MINE_CANCELLED, SCRUPLE_MINE_BAD_RESULT,
    SCRUPLE_MINE_STALE, SCRUPLE_MINE_REJECTED, SCRUPLE_MINE_NOT_ACTIVE, SCRUPLE_MINE_UNCERTAIN
} ScrupleMineCommitStatus;

typedef struct {
    int (*cancelled)(void *);
    /* Atomically grant the final send transition or refuse it as cancelled. */
    int (*begin_submit)(void *);
    void *context;
} ScrupleMineGate;

/* Keep the original template immutable while solving a separate copy.
 * After begin_submit succeeds, do not retry: an interrupted or unproved
 * result may already have been accepted. A NULL gate is synchronous. */
ScrupleMineCommitStatus scruple_mining_commit(const XslRpcPin *, const ScrupleMiningTemplate *,
    const uint8_t *solved, size_t, const ScrupleMineGate *, XslHash active_id);

#endif
