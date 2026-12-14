#include "multisig_chunks.h"
#include "multisig_qr_internal.h"
#include "blake3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { FRAME_HEADER_MAX = 25, RAW_FRAME_MAX = XSL_MSQR_CHUNK_PAYLOAD_MAX + 128 };

static int ascii(const char *p, size_t n)
{
    for (size_t i = 0; i < n; ++i) if ((unsigned char)p[i] > 127) return 0;
    return 1;
}

static void transfer(const char *p, size_t n, uint8_t id[static 2])
{
    static const char domain[] = "scruple-ms-chunk-v1";
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, domain, sizeof domain-1);
    blake3_hasher_update(&h, p, n);
    blake3_hasher_finalize(&h, id, 2);
}

int xsl_msqr_chunk_plan(const char *p, size_t n, size_t chunk, XslMsQrChunkPlan *out)
{
    if (!p || !out || n > XSL_MSQR_CHUNK_PAYLOAD_MAX) return 0;
    if (chunk < 64) chunk = 64;
    size_t count = n > chunk ? (n-1)/chunk + 1 : 1;
    if (count > XSL_MSQR_CHUNKS_MAX || (count > 1 && !ascii(p,n))) return 0;
    XslMsQrChunkPlan plan = {.payload=p,.length=n,.chunk=chunk,.count=count};
    if (count > 1) transfer(p,n,plan.id);
    *out = plan;
    return 1;
}

int xsl_msqr_chunk_frame(const XslMsQrChunkPlan *plan, size_t index, char *out, size_t cap, size_t *written)
{
    if (!plan || !plan->payload || !written || plan->length > XSL_MSQR_CHUNK_PAYLOAD_MAX ||
        plan->chunk < 64 || !plan->count || plan->count > XSL_MSQR_CHUNKS_MAX ||
        index >= plan->count) return 0;
    const size_t expected = plan->length > plan->chunk ? (plan->length-1)/plan->chunk + 1 : 1;
    if (expected != plan->count) return 0;
    size_t start = index * plan->chunk;
    size_t n = plan->length - start;
    if (n > plan->chunk) n = plan->chunk;
    char header[FRAME_HEADER_MAX];
    size_t used = 0;
    if (plan->count > 1) {
        int fields = snprintf(header, sizeof header, "xslms1:c:%02x%02x:%zu/%zu:",
            (unsigned)plan->id[0], (unsigned)plan->id[1], index+1, plan->count);
        if (fields <= 0 || (size_t)fields >= sizeof header) return 0;
        used = (size_t)fields;
    }
    if (out) {
        if (cap <= used + n) return 0;
        if (used) memcpy(out, header, used);
        memcpy(out + used, plan->payload + start, n);
        out[used+n] = 0;
    }
    *written = used+n;
    return 1;
}

typedef struct { char *p; size_t n; } Slot;
struct XslMsQrAssembler {
    uint8_t id[2];
    size_t total, received, bytes;
    Slot pieces[XSL_MSQR_CHUNKS_MAX];
};

XslMsQrAssembler *xsl_msqr_assembler_new(void)
{
    return calloc(1, sizeof(XslMsQrAssembler));
}

void xsl_msqr_assembler_reset(XslMsQrAssembler *q)
{
    if (!q) return;
    for (size_t i = 0; i < q->total; ++i) free(q->pieces[i].p);
    memset(q, 0, sizeof *q);
}

void xsl_msqr_assembler_free(XslMsQrAssembler *q)
{
    xsl_msqr_assembler_reset(q);
    free(q);
}

/* Rust char::is_whitespace, limited to the exact UTF-8 forms it trims. */
static size_t space(const unsigned char *p, size_t n)
{
    if (!n) return 0;
    if (p[0] == 0x20 || (p[0] >= 0x09 && p[0] <= 0x0d)) return 1;
    if (n >= 2 && p[0] == 0xc2 && (p[1] == 0x85 || p[1] == 0xa0)) return 2;
    if (n < 3) return 0;
    if (p[0] == 0xe1 && p[1] == 0x9a && p[2] == 0x80) return 3;
    if (p[0] == 0xe2 && p[1] == 0x80 &&
        ((p[2] >= 0x80 && p[2] <= 0x8a) || p[2] == 0xa8 || p[2] == 0xa9 || p[2] == 0xaf)) return 3;
    if (p[0] == 0xe2 && p[1] == 0x81 && p[2] == 0x9f) return 3;
    return p[0] == 0xe3 && p[1] == 0x80 && p[2] == 0x80 ? 3 : 0;
}

static void trim(const char **p, size_t *n)
{
    size_t m;
    while ((m=space((const unsigned char *)*p,*n)) != 0) { *p += m; *n -= m; }
    while (*n) {
        size_t start = *n-1;
        while (start && *n-start < 3 && (((unsigned char)(*p)[start] & 0xc0) == 0x80)) --start;
        if (space((const unsigned char *)*p + start,*n-start) != *n-start) break;
        *n = start;
    }
}

static int hex(unsigned char c)
{
    if (c >= '0' && c <= '9') return c-'0';
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    return c >= 'A' && c <= 'F' ? c-'A'+10 : -1;
}

static int number(const char **p, const char *end, char delimiter, size_t *out)
{
    if (*p != end && **p == '+') ++*p;
    size_t n = 0, digits = 0;
    for (; *p != end && **p >= '0' && **p <= '9'; ++*p) {
        unsigned d = (unsigned)(**p-'0');
        if (n > (XSL_MSQR_CHUNKS_MAX-d)/10) return 0;
        n = n*10 + d;
        ++digits;
    }
    if (!digits || !n || *p == end || *(*p)++ != delimiter) return 0;
    *out = n;
    return 1;
}

XslMsQrChunkStatus xsl_msqr_assembler_feed(XslMsQrAssembler *q, const char *p, size_t n,
                                         XslMsQrProgress *out)
{
    if (!q || !p || !out || n > RAW_FRAME_MAX) return XSL_MSQR_CHUNK_INVALID;
    trim(&p,&n);
    if (n < 19 || !xsl_msqr_prefix(p,'c') || p[13]!=':') return XSL_MSQR_CHUNK_INVALID;
    uint8_t id[2];
    for (size_t i=0;i<2;++i) {
        int a=hex((unsigned char)p[9+i*2]), b=hex((unsigned char)p[10+i*2]);
        if (a<0 || b<0) return XSL_MSQR_CHUNK_INVALID;
        id[i]=(uint8_t)(16*a+b);
    }
    const char *end=p+n;
    p+=14;
    size_t seq,total;
    if (!number(&p,end,'/',&seq) || !number(&p,end,':',&total) || seq>total ||
        p==end || !ascii(p,(size_t)(end-p))) return XSL_MSQR_CHUNK_INVALID;
    const size_t len=(size_t)(end-p);
    int same=total==q->total && !memcmp(id,q->id,sizeof id);
    size_t prior=same ? q->bytes-q->pieces[seq-1].n : 0;
    if (len > XSL_MSQR_CHUNK_PAYLOAD_MAX-prior) return XSL_MSQR_CHUNK_RESOURCE;
    char *bytes=malloc(len);
    if (!bytes) return XSL_MSQR_CHUNK_RESOURCE;
    memcpy(bytes,p,len);
    if (!same) {
        xsl_msqr_assembler_reset(q);
        q->total=total;
        memcpy(q->id,id,sizeof id);
    }
    Slot *slot=&q->pieces[seq-1];
    if (!slot->p) ++q->received;
    free(slot->p);
    *slot=(Slot){bytes,len};
    q->bytes=prior+len;
    XslMsQrProgress progress={.id={id[0],id[1]},.received=q->received,.total=total};
    if (q->received == total) {
        char *all=malloc(q->bytes+1);
        if (!all) return XSL_MSQR_CHUNK_RESOURCE;
        size_t at=0;
        for (size_t i=0;i<total;++i) {
            memcpy(all+at,q->pieces[i].p,q->pieces[i].n);
            at+=q->pieces[i].n;
        }
        all[at]=0;
        uint8_t check[2];
        transfer(all,at,check);
        xsl_msqr_assembler_reset(q);
        if (memcmp(id,check,sizeof id)) {
            free(all);
            return XSL_MSQR_CHUNK_INTEGRITY;
        }
        progress.completed=all;
        progress.length=at;
    }
    *out=progress;
    return XSL_MSQR_CHUNK_OK;
}
