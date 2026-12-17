#ifndef XSL_POOL_JSON_H
#define XSL_POOL_JSON_H
#include "json_view.h"
#include "pool_work.h"

#define XSL_POOL_PROTOCOL "scruple-pool-v1"
#define XSL_POOL_JSON_LIMIT (256u * 1024u)

typedef enum {
    XSL_POOL_WELCOME, XSL_POOL_JOB, XSL_POOL_SET_DIFFICULTY, XSL_POOL_SHARE_ACK,
    XSL_POOL_PONG, XSL_POOL_ERROR
} XslPoolMessageKind;

typedef struct { uint64_t value; int present; } XslPoolOptionalNumber;

typedef struct {
    XslPoolMessageKind kind;
    union {
        struct {
            XslJsonView protocol, network, pool_name, worker_id;
            uint64_t fee_bps, maturity, min_payout_grains, share_difficulty;
        } welcome;
        struct {
            XslJsonView id, header_hex, seed_hash, share_target_hex;
            XslPoolOptionalNumber network_target_bits;
            uint64_t height, share_difficulty, nonce_start, nonce_end;
            int clean_jobs;
        } job;
        uint64_t share_difficulty;
        struct {
            uint64_t req_id;
            int accepted, block_found;
            XslPoolOptionalNumber share_difficulty, pending_grains, paid_grains,
                                  accepted_shares, rejected_shares;
            XslJsonView reason;
        } ack;
        struct {
            uint64_t ts;
            XslPoolOptionalNumber pool_hps, workers, pending_grains;
        } pong;
        struct { XslJsonView code, message; } error;
    } value;
} XslPoolServerMessage;

/* String spans borrow the original frame. An absent default string has a
 * zero span and means "". For an optional string, zero means None. */
int xsl_pool_server_json(const unsigned char *, size_t, XslPoolServerMessage *);
/* Match the expected network using the reference's trim and ASCII-case rules. */
int xsl_pool_json_welcome(XslJsonView protocol, XslJsonView network, XslNetwork);

/* Apply Rust's parse_job checks once the session admits a decoded job. */
int xsl_pool_json_job(const XslPoolServerMessage *, XslPoolJob *);

/* Return the JSON byte length excluding NUL, or zero on failure. hello takes
 * UTF-8 C strings. submit uses the exact opaque ID span from the decoded job.
 * Output must not alias inputs. */
size_t xsl_pool_hello(char *, size_t, const char *address, const char *worker,
                       const char *agent, uint64_t hps);
size_t xsl_pool_submit(char *, size_t, uint64_t req_id, XslJsonView job_id,
                        uint64_t nonce, const XslHash digest, uint64_t hps);
size_t xsl_pool_ping(char *, size_t, uint64_t ts, uint64_t hps);
#endif
