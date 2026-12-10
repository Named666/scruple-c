#include "proof.h"
#include "sqi_verify_ref.h"
#include "store.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

int main(int argc, char **argv)
{
    if (argc < 4 || argc > 5) return 2;
    XslNetwork net;
    if (!strcmp(argv[2], "devnet")) net = XSL_DEVNET;
    else if (!strcmp(argv[2], "testnet")) net = XSL_TESTNET;
    else return 2;
    XslStore *s = NULL;
    XslStoreStatus status = xsl_store_open(argv[1], net, &s);
    if (status != XSL_STORE_OK) { fprintf(stderr, "open %d\n", (int)status); return 1; }
    XslIndexedHeader tip;
    int error = 1;
    if (argc == 4 && !strcmp(argv[3], "missing")) {
        XslHash ids[64];
        size_t n = 0;
        if (!xsl_store_missing_bodies(s, ids, 64, &n)) goto done;
        for (size_t i = 0; i < n; ++i) {
            if (i) putchar(',');
            for (size_t j = 0; j < sizeof ids[i]; ++j) printf("%02x", (unsigned)ids[i][j]);
        }
        putchar('\n');
        error = 0;
        goto done;
    }
    if (!xsl_store_tip(s, &tip)) goto done;
    int submit = !strcmp(argv[3], "submit");
    int header_only = !strcmp(argv[3], "header");
    if ((submit || header_only || !strcmp(argv[3], "connect")) && argc == 5) {
        static uint8_t data[XSL_MAX_BLOCK_BYTES + 1];
        FILE *f = fopen(argv[4], "rb");
        if (!f) goto done;
        size_t len = fread(data, 1, sizeof data, f);
        int io = ferror(f);
        fclose(f);
        XslHeader raw;
        if (io || len < XSL_HEADER_SIZE || len > XSL_MAX_BLOCK_BYTES ||
            xsl_header_decode(data, XSL_HEADER_SIZE, &raw) != XSL_WIRE_OK) goto done;
        XslProof *proof = xsl_proof_create();
        if (!proof) goto done;
        XslIndexedHeader accepted;
        time_t now = time(NULL);
        XslHeaderStatus h = xsl_verify_header(proof, net, &raw, (uint64_t)now,
                                              xsl_store_header, s, &accepted);
        xsl_proof_destroy(proof);
        if (h != XSL_HEADER_OK) { fprintf(stderr, "header %d\n", (int)h); goto done; }
        XslBlockStatus body = XSL_BLOCK_OK;
        status = header_only ? xsl_store_add_header(s, &accepted, NULL)
               : submit ? xsl_store_submit(s, &accepted, data, len,
                                           xsl_verify_signature_reference, NULL, &body, NULL)
                        : xsl_store_connect(s, &accepted, data, len,
                                            xsl_verify_signature_reference, NULL, &body);
        if (status != XSL_STORE_OK) {
            fprintf(stderr, "connect %d body %d\n", (int)status, (int)body);
            goto done;
        }
    } else if (!strcmp(argv[3], "disconnect") && argc == 4) {
        status = xsl_store_disconnect(s, tip.id);
        if (status != XSL_STORE_OK) { fprintf(stderr, "disconnect %d\n", (int)status); goto done; }
    } else if (!strcmp(argv[3], "best-at") && argc == 5) {
        if (sscanf(argv[4], "%" SCNu64, &tip.height) != 1 ||
            xsl_store_best_hash_at(s, tip.height, tip.id) != 1) goto done;
    } else if ((strcmp(argv[3], "tip") && strcmp(argv[3], "best")) || argc != 4) goto done;

    if (!strcmp(argv[3], "best") || header_only) {
        if (!xsl_store_best_header(s, &tip, NULL)) goto done;
    } else if (strcmp(argv[3], "best-at") && !xsl_store_tip(s, &tip)) goto done;
    printf("%" PRIu64 " ", tip.height);
    for (size_t i = 0; i < sizeof tip.id; ++i) printf("%02x", (unsigned)tip.id[i]);
    putchar('\n');
    error = 0;
done:
    xsl_store_close(s);
    return error;
}
