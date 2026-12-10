#define _POSIX_C_SOURCE 200809L
#include "block.h"
#include "sqi_verify_ref.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t amount; int coinbase, found; uint8_t owner[32]; } Fixture;

static int lookup(void *ctx, const XslOutPoint *p, XslUtxo *out)
{
    Fixture *f = ctx;
    if (!f->found || p->height != 1 || p->tx_index != 0 || p->out_index != 0) return 0;
    memset(out, 0, sizeof *out);
    out->point = *p;
    memset(out->output.creating_txid, 0x55, 32);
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
        if (status == XSL_BLOCK_OK)
            printf("%s ok %llu\n", name, (unsigned long long)xsl_block_fees(delta));
        else
            printf("%s %s 0\n", name, status_name(status));
        xsl_block_delta_free(delta);
    }
    return ferror(stdin) ? 1 : 0;
}
