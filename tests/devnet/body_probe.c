#include "block.h"
#ifdef XSL_USE_NATIVE_SQI
#include "sqi_verify_ref.h"
#endif

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { XslUtxo coins[128]; size_t count; } Ledger;

static int same_point(const XslOutPoint *a, const XslOutPoint *b)
{
    return a->height == b->height && a->tx_index == b->tx_index && a->out_index == b->out_index;
}

static size_t locate(const Ledger *l, const XslOutPoint *point)
{
    for (size_t i = 0; i < l->count; ++i)
        if (same_point(&l->coins[i].point, point)) return i;
    return l->count;
}

static int lookup(void *ctx, const XslOutPoint *point, XslUtxo *out)
{
    const Ledger *l = ctx;
    size_t i = locate(l, point);
    if (i == l->count) return 0;
    *out = l->coins[i];
    return 1;
}

static void hex(const uint8_t *bytes, size_t n)
{
    for (size_t i = 0; i < n; ++i) printf("%02x", (unsigned)bytes[i]);
}

#ifndef XSL_USE_NATIVE_SQI
static int verify(void *ctx, const uint8_t *key, const XslHash digest, const uint8_t *sig)
{
    (void)ctx;
    /* Test-only synchronous oracle handshake; this is not a node backend. */
    fputs("signature ", stdout);
    hex(key, XSL_SQISIGN_KEY_BYTES);
    hex(digest, XSL_HASH_SIZE);
    hex(sig, XSL_SQISIGN_SIG_BYTES);
    putchar('\n');
    if (fflush(stdout) == EOF) return -1;
    char reply[8];
    if (!fgets(reply, sizeof reply, stdin)) return -1;
    if (!strcmp(reply, "yes\n")) return 1;
    if (!strcmp(reply, "no\n")) return 0;
    return -1;
}

#else
#define verify xsl_verify_signature_reference
#endif

static int digit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static void apply(Ledger *l, const XslUtxo *remove, size_t removed,
                  const XslUtxo *insert, size_t inserted)
{
    for (size_t i = 0; i < removed; ++i) {
        size_t at = locate(l, &remove[i].point);
        assert(at < l->count);
        l->coins[at] = l->coins[--l->count];
    }
    for (size_t i = 0; i < inserted; ++i) {
        assert(locate(l, &insert[i].point) == l->count);
        assert(l->count < sizeof l->coins / sizeof *l->coins);
        l->coins[l->count++] = insert[i];
    }
}

static int equal_ledgers(const Ledger *a, const Ledger *b)
{
    if (a->count != b->count) return 0;
    for (size_t i = 0; i < a->count; ++i) {
        const XslUtxo *coin = &a->coins[i];
        XslUtxo other;
        if (!lookup((void *)b, &coin->point, &other)) return 0;
        if (coin->coinbase != other.coinbase ||
            coin->output.amount != other.output.amount ||
            coin->output.address_version != other.output.address_version ||
            memcmp(coin->output.creating_txid, other.output.creating_txid, XSL_HASH_SIZE) ||
            memcmp(coin->output.address_hash, other.output.address_hash, XSL_HASH_SIZE)) return 0;
    }
    return 1;
}

int main(void)
{
    static char frame[2 * XSL_MAX_BLOCK_BYTES + 2];
    static uint8_t bytes[XSL_MAX_BLOCK_BYTES];
    Ledger ledger = {0};
    uint64_t height = 0;
    while (fgets(frame, sizeof frame, stdin)) {
        size_t count = strlen(frame);
        if (count < 3 || frame[count - 1] != '\n' || !(count % 2)) return 2;
        size_t len = (count - 1) / 2;
        for (size_t i = 0; i < len; ++i) {
            int a = digit(frame[i*2]), b = digit(frame[i*2+1]);
            if (a < 0 || b < 0) return 2;
            bytes[i] = (uint8_t)(a * 16 + b);
        }
        XslHeader header;
        XslHash accepted_id;
        /* The integration runner separately verifies these same headers in C. */
        if (len < XSL_HEADER_SIZE ||
            xsl_header_decode(bytes, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK) return 2;
        xsl_header_id(&header, accepted_id);
        XslBlockDelta *delta = NULL;
        XslBlockWire wire;
        assert(xsl_block_inspect(bytes, len, &wire) == XSL_WIRE_OK);
        ++height;
        if (wire.tx_count > 1) {
            assert(xsl_validate_block_body(XSL_DEVNET, bytes, len, accepted_id, height,
                                          lookup, &ledger, NULL, NULL, &delta) == XSL_BLOCK_BACKEND);
            assert(!delta);
        }
        XslBlockStatus status = xsl_validate_block_body(XSL_DEVNET, bytes, len, accepted_id, height,
                                                       lookup, &ledger, verify, NULL, &delta);
        if (status != XSL_BLOCK_OK) {
            fprintf(stderr, "height %" PRIu64 " body: %d\n", height, (int)status);
            return 1;
        }
        size_t removed, added;
        const XslUtxo *spent = xsl_block_spent(delta, &removed);
        const XslUtxo *created = xsl_block_created(delta, &added);
        Ledger before = ledger;
        apply(&ledger, spent, removed, created, added);
        Ledger after = ledger;
        apply(&ledger, created, added, spent, removed);
        assert(equal_ledgers(&before, &ledger));
        apply(&ledger, spent, removed, created, added);
        assert(equal_ledgers(&after, &ledger));
        printf("accepted %" PRIu64 " %" PRIu64 "\n", height, xsl_block_fees(delta));
        xsl_block_delta_free(delta);
        if (fflush(stdout) == EOF) return 2;
    }
    for (size_t i = 0; i < ledger.count; ++i) {
        const XslUtxo *u = &ledger.coins[i];
        printf("utxo %" PRIu64 " %" PRIu32 " %" PRIu32 " ",
               u->point.height, u->point.tx_index, u->point.out_index);
        hex(u->output.creating_txid, XSL_HASH_SIZE);
        printf(" %u ", (unsigned)u->output.address_version);
        hex(u->output.address_hash, XSL_HASH_SIZE);
        printf(" %" PRIu64 " %d\n", u->output.amount, u->coinbase);
    }
    return ferror(stdin) ? 2 : 0;
}
