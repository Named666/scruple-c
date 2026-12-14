#define _POSIX_C_SOURCE 200809L
#include "multisig_pop.h"
#include "multisig_response.h"
#include "sqi_verify_ref.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "pop:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static void print_hash(const XslHash h)
{
    for (size_t i = 0; i < XSL_HASH_SIZE; ++i) printf("%02x", (unsigned)h[i]);
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int decode(const char *s, unsigned char *out, size_t n)
{
    if (!s || strlen(s) != 2*n) return 0;
    for (size_t i = 0; i < n; ++i) {
        int a = nibble(s[2*i]), b = nibble(s[2*i+1]);
        if (a < 0 || b < 0) return 0;
        out[i] = (uint8_t)(16*a + b);
    }
    return 1;
}

static int is_cancelled(void *p)
{
    return p != NULL;
}

static int unavailable(void *ctx, const uint8_t key[XSL_SQISIGN_KEY_BYTES],
    const XslHash digest, const uint8_t sig[XSL_SQISIGN_SIG_BYTES])
{
    (void)ctx; (void)key; (void)digest; (void)sig;
    return -1;
}

static int verify_cases(void)
{
    char line[2048];
    while (fgets(line, sizeof line, stdin)) {
        const char *answer = strtok(line, " \n"), *net = strtok(NULL, " \n"), *expected = strtok(NULL, " \n");
        const char *cancel = strtok(NULL, " \n");
        REQUIRE(answer && net && expected && cancel);
        XslMultisigResponseProof proof = {.network = (XslNetwork)strtoul(net, NULL, 10)};
        uint8_t session[8], initiator[83], extra[3 * 83];
        REQUIRE(decode(strtok(NULL, " \n"), proof.session, sizeof proof.session));
        REQUIRE(decode(strtok(NULL, " \n"), session, sizeof session));
        REQUIRE(decode(strtok(NULL, " \n"), initiator, sizeof initiator));
        REQUIRE(decode(strtok(NULL, " \n"), proof.key, sizeof proof.key));
        REQUIRE(decode(strtok(NULL, " \n"), proof.signature, sizeof proof.signature));
        const char *hex = strtok(NULL, " \n");
        REQUIRE(hex && !strtok(NULL, " \n"));
        if (strcmp(hex, "-")) {
            REQUIRE(strlen(hex) % (2 * 83) == 0 && strlen(hex) <= 2 * sizeof extra);
            REQUIRE(decode(hex, extra, strlen(hex) / 2));
            proof.extra_keys = extra;
            proof.extra_count = strlen(hex) / (2 * 83);
        }
        XslMultisigProofStatus actual = xsl_multisig_response_verify(&proof,
            (XslNetwork)strtoul(expected, NULL, 10), session, initiator,
            xsl_verify_signature_reference, NULL, is_cancelled, *cancel == '1' ? session : NULL);
        REQUIRE((unsigned long)actual == strtoul(answer, NULL, 10));
        if (actual == XSL_MS_POP_OK)
            REQUIRE(xsl_multisig_response_verify(&proof, (XslNetwork)strtoul(expected, NULL, 10),
                session, initiator, unavailable, NULL, NULL, NULL) == XSL_MS_POP_BACKEND);
        puts("matched");
    }
    return 0;
}

static int normalize(void)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) >= 0) {
        size_t size = (size_t)n;
        if (size && line[size-1] == '\n') --size;
        XslMultisigResponse sentinel = {0};
        XslMultisigResponse *decoded = &sentinel;
        if (!xsl_multisig_response_decode(line, size, &decoded)) {
            REQUIRE(decoded == &sentinel);
            puts("invalid");
            continue;
        }
        size_t bytes, after;
        REQUIRE(xsl_multisig_response_encode(decoded, NULL, 0, &bytes));
        char *text = malloc(bytes+1);
        REQUIRE(text);
        REQUIRE(xsl_multisig_response_encode(decoded, text, bytes+1, &after) && after == bytes);
        puts(text);
        free(text);
        xsl_multisig_response_free(decoded);
    }
    free(line);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "verify")) return verify_cases();
    if (argc == 2 && !strcmp(argv[1], "decode")) return normalize();
    REQUIRE(argc == 1);
    const size_t maximum = XSL_VAULT_MAX_POOL - 1;
    uint8_t *extra = malloc(maximum * 83);
    REQUIRE(extra);
    for (size_t i = 0; i < maximum * 83; ++i) extra[i] = (uint8_t)(i + i/83);
    for (unsigned fixture = 0; fixture < 1024; ++fixture) {
        uint8_t session[8] = {0}, initiator[83], cosigner[83];
        memset(session, (int)(fixture & 255), sizeof session);
        memset(initiator, (int)((fixture * 3) & 255), sizeof initiator);
        memset(cosigner, (int)((fixture * 5) & 255), sizeof cosigner);
        size_t count = fixture == 1023 ? maximum : fixture % 9;
        XslHash digest, key;
        REQUIRE(xsl_multisig_response_digest((XslNetwork)(fixture % 3), session, initiator,
            cosigner, extra, count, digest));
        REQUIRE(xsl_multisig_key_share_digest((XslNetwork)(fixture % 3), cosigner, key));
        print_hash(digest);
        putchar(' ');
        print_hash(key);
        puts("");
    }
    free(extra);
    return 0;
}
