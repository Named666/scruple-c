#ifndef XSL_MULTISIG_CHUNKS_H
#define XSL_MULTISIG_CHUNKS_H

#include <stddef.h>
#include <stdint.h>

enum { XSL_MSQR_CHUNKS_MAX = 2048, XSL_MSQR_CHUNK_DEFAULT = 360,
       XSL_MSQR_CHUNK_PAYLOAD_MAX = 40 * 1024 * 1024 };

/* A plan initialized with xsl_msqr_chunk_plan; the immutable payload must
 * outlive every frame and must not overlap the destination buffer. */
typedef struct {
    const char *payload;
    size_t length, chunk, count;
    uint8_t id[2];
} XslMsQrChunkPlan;

typedef struct XslMsQrAssembler XslMsQrAssembler;
typedef struct {
    uint8_t id[2];
    size_t received, total;
    /* Non-null once complete. Caller owns it, length excludes trailing NUL. */
    char *completed;
    size_t length;
} XslMsQrProgress;

typedef enum {
    XSL_MSQR_CHUNK_OK, XSL_MSQR_CHUNK_INVALID, XSL_MSQR_CHUNK_INTEGRITY, XSL_MSQR_CHUNK_RESOURCE
} XslMsQrChunkStatus;

/* Rust v0.0.7 xslms1:c framing (0-based local frame index, one-based wire).
 * A short payload is unchanged. Chunked payloads are ASCII, length-capped
 * and use a two-byte BLAKE3 transfer id, not authentication. */
int xsl_msqr_chunk_plan(const char *, size_t, size_t max_chunk, XslMsQrChunkPlan *);
int xsl_msqr_chunk_frame(const XslMsQrChunkPlan *, size_t index, char *, size_t cap, size_t *written);
XslMsQrAssembler *xsl_msqr_assembler_new(void);
/* Optional cumulative payload ceiling. It remains in force across resets. */
XslMsQrAssembler *xsl_msqr_assembler_new_limited(size_t max_payload);
void xsl_msqr_assembler_reset(XslMsQrAssembler *);
void xsl_msqr_assembler_free(XslMsQrAssembler *);
XslMsQrChunkStatus xsl_msqr_assembler_feed(XslMsQrAssembler *, const char *, size_t, XslMsQrProgress *);

#endif
