#define _POSIX_C_SOURCE 200809L
#include "block.h"
#include "mempool.h"
#include "sqi_verify_ref.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t amount; int coinbase, found, changed; uint8_t owner[32]; } Fixture;

static int lookup(void *ctx, const XslOutPoint *p, XslUtxo *out)
{
    Fixture *f = ctx;
    if (f->found < 0) return -1;
    if (!f->found || p->height != 1 || p->tx_index != 0 || p->out_index != 0) return 0;
    memset(out, 0, sizeof *out);
    out->point = *p;
    memset(out->output.creating_txid, f->changed ? 0x56 : 0x55, 32);
    memcpy(out->output.address_hash, f->owner, 32);
    out->output.address_version = 1;
    out->output.amount = f->amount;
    out->coinbase = f->coinbase;
    return 1;
}

static int unhex(const char *s, uint8_t *out, size_t cap, size_t *len)
{
    size_t n = strlen(s);
    if ((n & 1) || n / 2 > cap) return 0;
    for (size_t i = 0; i < n / 2; ++i) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    *len = n / 2;
    return 1;
}

static const char *status_name(XslBlockStatus s)
{
    switch (s) {
    case XSL_BLOCK_OK: return "ok";
    case XSL_BLOCK_WIRE: return "wire";
    case XSL_BLOCK_SIZE: return "size";
    case XSL_BLOCK_COINBASE: return "coinbase";
    case XSL_BLOCK_TX_RULE: return "consensus";
    case XSL_BLOCK_SPENT: return "utxo";
    case XSL_BLOCK_SIGNATURE: return "signature";
    case XSL_BLOCK_POLICY: return "policy";
    case XSL_BLOCK_FEE: return "fee";
    case XSL_BLOCK_BACKEND: return "backend";
    default: return "other";
    }
}

int main(void)
{
    char line[250000];
    while (fgets(line, sizeof line, stdin)) {
        char *save = NULL;
        char *name = strtok_r(line, " \t\r\n", &save);
        char *amount = strtok_r(NULL, " \t\r\n", &save);
        char *coinbase = strtok_r(NULL, " \t\r\n", &save);
        char *found = strtok_r(NULL, " \t\r\n", &save);
        char *owner = strtok_r(NULL, " \t\r\n", &save);
        char *hex = strtok_r(NULL, " \t\r\n", &save);
        if (!name || !amount || !coinbase || !found || !owner || !hex) return 2;
        Fixture f = {0};
        f.amount = strtoull(amount, NULL, 10);
        f.coinbase = atoi(coinbase);
        f.found = atoi(found);
        size_t owner_len = 0, len = 0;
        uint8_t raw_owner[32], tx[100000];
        if (!unhex(owner, raw_owner, sizeof raw_owner, &owner_len) || owner_len != 32 ||
            !unhex(hex, tx, sizeof tx, &len)) return 2;
        memcpy(f.owner, raw_owner, 32);
        XslBlockDelta *delta = NULL;
        XslBlockStatus status = xsl_validate_mempool_tx(
            XSL_DEVNET, tx, len, 2, lookup, &f, xsl_verify_signature_reference, NULL, &delta);
        XslMempool *pool = xsl_mempool_new(XSL_DEVNET, 50000000, 86400);
        if (!pool) return 3;
        XslBlockStatus pool_validation = XSL_BLOCK_BACKEND;
        XslHash id;
        uint64_t pool_fee = 0;
        XslMempoolStatus first = xsl_mempool_add(pool, tx, len, 2, 100,
            lookup, &f, xsl_verify_signature_reference, NULL, &pool_validation, id, &pool_fee);
        XslMempoolStatus second = XSL_MEMPOOL_BACKEND;
        if (first == XSL_MEMPOOL_ACCEPTED || first == XSL_MEMPOOL_ALREADY_KNOWN)
            second = xsl_mempool_add(pool, tx, len, 2, 101,
                lookup, &f, xsl_verify_signature_reference, NULL, &pool_validation, id, &pool_fee);
        size_t before_count = xsl_mempool_count(pool);
        size_t before_bytes = xsl_mempool_bytes(pool);
        size_t expired = xsl_mempool_prune_expired(pool, 86500);
        printf("%s %s %u %u %zu %zu %llu %zu %u\n", name, status_name(status),
            (unsigned)first, (unsigned)second, before_count, before_bytes,
            (unsigned long long)pool_fee, expired, (unsigned)xsl_mempool_count(pool));
        if (first == XSL_MEMPOOL_ACCEPTED) {
            /* A backend failure must not release the reservation. Then
             * replace just the creating txid (same owner, amount and point). */
            if (xsl_mempool_add(pool, tx, len, 2, 100, lookup, &f,
                               xsl_verify_signature_reference, NULL, &pool_validation,
                               id, &pool_fee) != XSL_MEMPOOL_ACCEPTED) return 4;
            size_t pruned = 0;
            f.found = -1;
            if (xsl_mempool_prune(pool, 101, 2, lookup, &f, &pruned) || pruned ||
                xsl_mempool_bytes(pool) != len || xsl_mempool_count(pool) != 1) return 5;
            f.found = 1;
            f.changed = 1;
            if (!xsl_mempool_prune(pool, 101, 2, lookup, &f, &pruned) || pruned != 1 ||
                xsl_mempool_bytes(pool) || xsl_mempool_count(pool)) return 6;
            f.changed = 0;
            if (xsl_mempool_add(pool, tx, len, 2, 102, lookup, &f,
                               xsl_verify_signature_reference, NULL, &pool_validation,
                               id, &pool_fee) != XSL_MEMPOOL_ACCEPTED) return 7;
        }
        xsl_mempool_free(pool);
        xsl_block_delta_free(delta);
    }
    return ferror(stdin) ? 1 : 0;
}
