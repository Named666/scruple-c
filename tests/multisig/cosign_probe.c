#define _POSIX_C_SOURCE 200809L
#include "multisig_cosign.h"
#include "multisig_cosign_json.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1],"--encode") && strcmp(argv[1],"--json")
        && strcmp(argv[1],"--import-json") && strcmp(argv[1],"--pretty-json-hex"))) return 2;
    const int import = argc == 2 && !strcmp(argv[1],"--import-json");
    const int json = argc == 2 && !strcmp(argv[1],"--json");
    const int pretty = argc == 2 && !strcmp(argv[1],"--pretty-json-hex");
    int (*encode)(const XslCosignRequest *, char **, size_t *) =
        pretty ? xsl_cosign_json_encode_pretty : json ? xsl_cosign_json_encode : xsl_cosign_encode;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line,&cap,stdin)) > 0) {
        if (line[n-1] == '\n') --n;
        char sentinel;
        if (import) {
            char *encoded = &sentinel;
            size_t size = 77;
            if (!xsl_cosign_json_to_code(line,(size_t)n,XSL_DEVNET,&encoded,&size)) {
                if (encoded != &sentinel || size != 77) return 1;
                puts("invalid");
                continue;
            }
            if (strlen(encoded) != size) return 1;
            puts(encoded);
            free(encoded);
            continue;
        }
        XslCosignRequest *p = (void *)&sentinel;
        if (!xsl_cosign_decode(line,(size_t)n,&p)) {
            if (p != (void *)&sentinel) return 1;
            puts("invalid");
            continue;
        }
        if (argc == 2) {
            char *encoded = &sentinel;
            size_t size = 77;
            XslCosignRequest invalid = *p;
            invalid.network = (XslNetwork)3;
            if (encode(&invalid, &encoded, &size) || encoded != &sentinel || size != 77) return 1;
            if (!encode(p, &encoded, &size) || strlen(encoded) != size) return 1;
            if (pretty) {
                for (size_t i = 0; i < size; ++i) printf("%02x",(unsigned)(unsigned char)encoded[i]);
                putchar('\n');
            } else puts(encoded);
            free(encoded);
            xsl_cosign_free(p);
            continue;
        }
        XslCosignMeasure measured;
        if (!xsl_cosign_measure(p,&measured)) return 1;
        size_t coinbase = 0;
        for (size_t i=0;i<p->input_count;++i) coinbase += p->inputs[i].coinbase;
        printf("%u %zu %zu %zu %zu %zu %" PRIu64 " %" PRIu64 " %" PRIu64 " %zu\n",
            (unsigned)p->network,p->input_count,p->output_count,p->descriptor_count,p->signature_count,
            coinbase,measured.input_total,measured.output_total,measured.fee,measured.final_bytes);
        xsl_cosign_free(p);
    }
    free(line);
    return 0;
}
