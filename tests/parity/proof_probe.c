#include "proof.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { BYTES = XSL_HASH_SIZE + XSL_HEADER_SIZE };

int main(void)
{
    char line[2 * BYTES + 2];
    uint8_t bytes[BYTES];
    XslProof *ctx = xsl_proof_create();
    if (!ctx) return 1;
    while (fgets(line, sizeof line, stdin)) {
        if (strlen(line) != 2 * BYTES + 1 || line[2 * BYTES] != '\n') return 2;
        for (size_t i = 0; i < BYTES; ++i) {
            unsigned v;
            if (sscanf(line + 2 * i, "%2x", &v) != 1) return 2;
            bytes[i] = (uint8_t)v;
        }
        XslHeader header;
        XslHash digest;
        if (xsl_header_decode(bytes + XSL_HASH_SIZE, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK)
            return 2;
        if (!xsl_proof_hash(ctx, bytes, &header, digest)) return 1;
        XslProofStatus s = xsl_proof_verify(ctx, bytes, &header);
        if (s == XSL_PROOF_RESOURCE) return 1;
        for (size_t i = 0; i < sizeof digest; ++i) printf("%02x", (unsigned)digest[i]);
        puts(s == XSL_PROOF_VALID ? " valid" : s == XSL_PROOF_TOO_HIGH ? " high" : " bounds");
    }
    assert(!ferror(stdin));
    xsl_proof_destroy(ctx);
    return 0;
}
