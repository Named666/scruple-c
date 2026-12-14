#define _POSIX_C_SOURCE 200809L
#include "multisig_chunks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr, "chunks:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static int digit(unsigned char c)
{
    if (c >= '0' && c <= '9') return c-'0';
    return c >= 'a' && c <= 'f' ? c-'a'+10 : -1;
}

static int unhex(char *line, size_t *n)
{
    if (*n % 2) return 0;
    for (size_t i=0;i<*n;i+=2) {
        int a=digit((unsigned char)line[i]), b=digit((unsigned char)line[i+1]);
        if (a<0 || b<0) return 0;
        line[i/2]=(char)(16*a+b);
    }
    *n/=2;
    return 1;
}

static void hex(const void *data, size_t n)
{
    const unsigned char *p=data;
    for (size_t i=0;i<n;++i) printf("%02x",(unsigned)p[i]);
}

int main(int argc, char **argv)
{
    CHECK(argc==3 || argc==2);
    int emit=!strcmp(argv[1],"emit");
    CHECK(emit ? argc==3 : (argc==2 && !strcmp(argv[1],"feed")));
    size_t chunk=emit ? strtoul(argv[2],NULL,10) : 0;
    XslMsQrAssembler *q=xsl_msqr_assembler_new();
    CHECK(q);
    char *line=NULL;
    size_t cap=0;
    ssize_t r;
    while ((r=getline(&line,&cap,stdin))>=0) {
        size_t n=(size_t)r;
        if (n && line[n-1]=='\n') --n;
        if (!unhex(line,&n)) { puts("invalid"); continue; }
        if (emit) {
            XslMsQrChunkPlan plan;
            if (!xsl_msqr_chunk_plan(line,n,chunk,&plan)) {
                puts("invalid");
                continue;
            }
            for (size_t i=0;i<plan.count;++i) {
                size_t bytes, actual;
                CHECK(xsl_msqr_chunk_frame(&plan,i,NULL,0,&bytes));
                char *frame=malloc(bytes+1);
                CHECK(frame);
                CHECK(xsl_msqr_chunk_frame(&plan,i,frame,bytes+1,&actual) && actual==bytes);
                hex(frame,bytes);
                putchar('\n');
                free(frame);
            }
            continue;
        }
        XslMsQrProgress progress, marker;
        memset(&progress,0x66,sizeof progress);
        memcpy(&marker,&progress,sizeof marker);
        XslMsQrChunkStatus status=xsl_msqr_assembler_feed(q,line,n,&progress);
        if (status!=XSL_MSQR_CHUNK_OK) {
            CHECK(!memcmp(&progress,&marker,sizeof progress));
            puts(status==XSL_MSQR_CHUNK_INTEGRITY ? "integrity" : "invalid");
            continue;
        }
        hex(progress.id,sizeof progress.id);
        printf(" %zu %zu ",progress.received,progress.total);
        if (progress.completed) {
            hex(progress.completed,progress.length);
            free(progress.completed);
        } else putchar('-');
        putchar('\n');
    }
    free(line);
    xsl_msqr_assembler_free(q);
    return 0;
}
