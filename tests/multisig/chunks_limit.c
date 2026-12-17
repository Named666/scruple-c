#include "multisig_chunks.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"chunk limit:%d: %s\n",__LINE__,#x); return 1; } } while (0)

int main(void)
{
    char payload[129], frames[3][96];
    memset(payload,'A',sizeof payload);
    XslMsQrChunkPlan plan;
    CHECK(xsl_msqr_chunk_plan(payload,sizeof payload,64,&plan) && plan.count == 3);
    for (size_t i = 0; i < plan.count; ++i) {
        size_t n;
        CHECK(xsl_msqr_chunk_frame(&plan,i,frames[i],sizeof frames[i],&n));
    }
    CHECK(!xsl_msqr_assembler_new_limited(0));
    CHECK(!xsl_msqr_assembler_new_limited(XSL_MSQR_CHUNK_PAYLOAD_MAX + 1u));
    XslMsQrAssembler *q = xsl_msqr_assembler_new_limited(sizeof payload - 1);
    CHECK(q);
    for (unsigned run = 0; run < 2; ++run) {
        XslMsQrProgress r;
        CHECK(xsl_msqr_assembler_feed(q,frames[1],strlen(frames[1]),&r) == XSL_MSQR_CHUNK_OK && r.received == 1);
        CHECK(xsl_msqr_assembler_feed(q,frames[1],strlen(frames[1]),&r) == XSL_MSQR_CHUNK_OK && r.received == 1);
        CHECK(xsl_msqr_assembler_feed(q,frames[0],strlen(frames[0]),&r) == XSL_MSQR_CHUNK_OK && r.received == 2);
        CHECK(xsl_msqr_assembler_feed(q,frames[2],strlen(frames[2]),&r) == XSL_MSQR_CHUNK_RESOURCE);
        CHECK(r.received == 2 && !r.completed);
        xsl_msqr_assembler_reset(q);
    }
    xsl_msqr_assembler_free(q);
    q = xsl_msqr_assembler_new_limited(sizeof payload);
    CHECK(q);
    XslMsQrProgress r;
    for (size_t i = plan.count; i > 0; --i) {
        CHECK(xsl_msqr_assembler_feed(q,frames[i-1],strlen(frames[i-1]),&r) == XSL_MSQR_CHUNK_OK);
        CHECK(r.received == plan.count - i + 1);
    }
    CHECK(r.completed && r.length == sizeof payload && !memcmp(r.completed,payload,sizeof payload));
    free(r.completed);
    xsl_msqr_assembler_free(q);
    puts("Chunk payload budget preserves duplicates, exact boundary and resets.");
    return 0;
}
