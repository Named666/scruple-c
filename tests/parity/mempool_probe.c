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

typedef struct { XslHash owner, ids[2]; int dead; } BumpFixture;

static int bump_lookup(void *opaque, const XslOutPoint *point, XslUtxo *out)
{
    BumpFixture *f = opaque;
    if (f->dead && point->height == 1) return 0;
    if (point->height < 1 || point->height > 2 || point->tx_index || point->out_index) return 0;
    *out = (XslUtxo){.point = *point, .coinbase = 1};
    memcpy(out->output.creating_txid, f->ids[point->height - 1], XSL_HASH_SIZE);
    memcpy(out->output.address_hash, f->owner, XSL_HASH_SIZE);
    out->output.address_version = 1;
    out->output.amount = 100000000;
    return 1;
}

static int bump_row(const char *name, char *save)
{
    char *owner = strtok_r(NULL, " \t\r\n", &save);
    char *one = strtok_r(NULL, " \t\r\n", &save);
    char *two = strtok_r(NULL, " \t\r\n", &save);
    char *originals = strtok_r(NULL, " \t\r\n", &save);
    char *payload = strtok_r(NULL, " \t\r\n", &save);
    if (!owner || !one || !two || !originals || !payload) return 0;
    size_t n, len;
    BumpFixture f = {0};
    uint8_t raw[XSL_MAX_TX_BUMP_BYTES];
    if (!unhex(owner, f.owner, sizeof f.owner, &n) || n != XSL_HASH_SIZE ||
        !unhex(one, f.ids[0], sizeof f.ids[0], &n) || n != XSL_HASH_SIZE ||
        !unhex(two, f.ids[1], sizeof f.ids[1], &n) || n != XSL_HASH_SIZE ||
        !unhex(payload, raw, sizeof raw, &len)) return 0;
    XslMempoolBump *bump;
    XslBlockStatus validation;
    if (xsl_mempool_bump_prepare(XSL_DEVNET, raw, len, 4, bump_lookup, &f, &validation, &bump) !=
        XSL_MEMPOOL_ACCEPTED) return 0;
    int capped = !strncmp(name, "rbf-capacity", 12);
    size_t digits = 0;
    for (const char *cur = originals; capped && *cur; ++cur)
        if (*cur != ',') ++digits;
    size_t cap = capped ? digits / 2 : XSL_DEFAULT_MEMPOOL_BYTES;
    XslMempool *pool = xsl_mempool_new(XSL_DEVNET, cap, XSL_DEFAULT_MEMPOOL_TTL_SECONDS);
    if (!pool) { xsl_mempool_bump_free(bump); return 0; }

    XslHash ids[2];
    size_t old_count = 0;
    char *old_save = NULL;
    int ok = 1;
    uint64_t fee;
    if (strcmp(originals, "-")) {
        for (char *old = strtok_r(originals, ",", &old_save); old; old = strtok_r(NULL, ",", &old_save)) {
            if (old_count == 2 || !unhex(old, raw, sizeof raw, &n) ||
                xsl_mempool_add(pool, raw, n, 4, 100, bump_lookup, &f,
                                xsl_verify_signature_reference, NULL, &validation,
                                ids[old_count], &fee) != XSL_MEMPOOL_ACCEPTED) {
                ok = 0;
                break;
            }
            ++old_count;
        }
    }
    if (ok) {
        size_t before_bytes = xsl_mempool_bytes(pool);
        XslRbfOutcome result;
        XslDsProofSummary alerts[2], stored[2];
        /* Commit before off-lock verification must be a non-mutating error. */
        ok = xsl_mempool_bump_commit(pool, bump, 101, &result, alerts, 2) == XSL_MEMPOOL_BACKEND &&
             xsl_mempool_count(pool) == old_count && xsl_mempool_bytes(pool) == before_bytes &&
             xsl_mempool_bump_verify(bump, xsl_verify_signature_reference, NULL, &validation) ==
             XSL_MEMPOOL_ACCEPTED;
        if (ok) {
            XslMempoolStatus status = xsl_mempool_bump_commit(pool, bump, 101, &result, alerts, 2);
            size_t alert_count = xsl_mempool_dsproofs(pool, stored, 2);
            if (alert_count != result.alert_count || alert_count > 2) ok = 0;
            for (size_t i = 0; ok && i < alert_count; ++i) {
                uint64_t height = alerts[i].point.height;
                ok = height >= 1 && height <= old_count && height == stored[i].point.height &&
                     !memcmp(ids[height - 1], alerts[i].original_id, XSL_HASH_SIZE) &&
                     !memcmp(result.txid, alerts[i].conflicting_id, XSL_HASH_SIZE);
            }
            XslMempoolTx first;
            if (status == XSL_MEMPOOL_ACCEPTED) {
                ok = ok && !capped && xsl_mempool_count(pool) == 1 && xsl_mempool_get(pool, 0, &first) &&
                     xsl_mempool_bytes(pool) == result.bytes && first.size == result.bytes &&
                     first.fee == result.fee && !memcmp(first.txid, result.txid, XSL_HASH_SIZE) &&
                     result.replaced_count == old_count;
                for (size_t i = 0; ok && i < old_count; ++i) {
                    XslMempoolSnapshot snap;
                    int found = xsl_mempool_snapshot(pool, ids[i], 102, &snap);
                    if (found > 0) xsl_mempool_snapshot_clear(&snap);
                    ok = found == 0 && !memcmp(ids[i], result.replaced[i], XSL_HASH_SIZE);
                }
                if (ok) printf("%s accept:%llu:%zu", name, (unsigned long long)result.fee,
                               result.replaced_count);
            } else {
                ok = ok && (status == XSL_MEMPOOL_INVALID || (capped && status == XSL_MEMPOOL_FULL)) &&
                     result.replaced_count == 0 && xsl_mempool_count(pool) == old_count &&
                     xsl_mempool_bytes(pool) == before_bytes;
                for (size_t i = 0; ok && i < old_count; ++i) {
                    XslMempoolSnapshot snap;
                    int found = xsl_mempool_snapshot(pool, ids[i], 102, &snap);
                    if (found > 0) xsl_mempool_snapshot_clear(&snap);
                    ok = found == 1;
                }
                const char *reason = status == XSL_MEMPOOL_FULL ? "capacity" :
                                     result.rejection == XSL_RBF_RATE ? "rate" :
                                     result.rejection == XSL_RBF_ABSOLUTE ? "absolute" :
                                     result.rejection == XSL_RBF_OWNER ? "owner" :
                                     result.rejection == XSL_RBF_PROOF_SIGNATURE ? "signature" : NULL;
                if (ok && reason) printf("%s reject:%s", name, reason);
                else ok = 0;
            }
            if (ok) {
                putchar(':');
                if (!alert_count) putchar('-');
                for (size_t i = 0; i < alert_count; ++i)
                    printf("%s%llu", i ? "," : "", (unsigned long long)alerts[i].point.height);
                putchar('\n');
            }
        }
    }
    xsl_mempool_free(pool);
    xsl_mempool_bump_free(bump);
    return ok;
}

static int dsproof_row(const char *name, char *save)
{
    char *owner = strtok_r(NULL, " \t\r\n", &save);
    char *one = strtok_r(NULL, " \t\r\n", &save);
    char *two = strtok_r(NULL, " \t\r\n", &save);
    char *original = strtok_r(NULL, " \t\r\n", &save);
    char *replacement = strtok_r(NULL, " \t\r\n", &save);
    char *payload = strtok_r(NULL, " \t\r\n", &save);
    if (!owner || !one || !two || !original || !replacement || !payload) return 0;
    size_t n;
    BumpFixture f = {0};
    uint8_t raw[XSL_MAX_TX_BUMP_BYTES];
    if (!unhex(owner, f.owner, sizeof f.owner, &n) || n != XSL_HASH_SIZE ||
        !unhex(one, f.ids[0], sizeof f.ids[0], &n) || n != XSL_HASH_SIZE ||
        !unhex(two, f.ids[1], sizeof f.ids[1], &n) || n != XSL_HASH_SIZE) return 0;
    XslMempool *pool = xsl_mempool_new(XSL_DEVNET, XSL_DEFAULT_MEMPOOL_BYTES, XSL_DEFAULT_MEMPOOL_TTL_SECONDS);
    if (!pool) return 0;
    XslPendingDsProof *proof = NULL;
    XslBlockStatus validation;
    XslHash id;
    uint64_t fee;
    const char *verdict = NULL;
    if (strcmp(original, "-") && (!unhex(original, raw, sizeof raw, &n) ||
        xsl_mempool_add(pool, raw, n, 4, 100, bump_lookup, &f, xsl_verify_signature_reference,
                         NULL, &validation, id, &fee) != XSL_MEMPOOL_ACCEPTED)) goto done;
    if (strcmp(replacement, "-")) {
        XslMempoolBump *bump;
        if (!unhex(replacement, raw, sizeof raw, &n) ||
            xsl_mempool_bump_prepare(XSL_DEVNET, raw, n, 4, bump_lookup, &f, &validation, &bump) !=
            XSL_MEMPOOL_ACCEPTED) goto done;
        XslRbfOutcome out;
        int ok = xsl_mempool_bump_verify(bump, xsl_verify_signature_reference, NULL, &validation) ==
                 XSL_MEMPOOL_ACCEPTED && xsl_mempool_bump_commit(pool, bump, 101, &out, NULL, 0) ==
                 XSL_MEMPOOL_ACCEPTED && out.replaced_count == 1;
        xsl_mempool_bump_free(bump);
        if (!ok) goto done;
    }
    if (!unhex(payload, raw, sizeof raw, &n)) goto done;
    if (!strcmp(name, "dsp-dead")) f.dead = 1;
    XslMempoolStatus state = xsl_mempool_dsproof_prepare(XSL_DEVNET, raw, n, 4, bump_lookup, &f, &proof);
    if (state == XSL_MEMPOOL_ACCEPTED) {
        if (xsl_mempool_dsproof_commit(pool, proof) != XSL_MEMPOOL_BACKEND ||
            xsl_mempool_dsproofs(pool, NULL, 0) != 0) goto done;
        state = xsl_mempool_dsproof_verify(proof, xsl_verify_signature_reference, NULL);
        if (state == XSL_MEMPOOL_ACCEPTED)
            state = xsl_mempool_dsproof_commit(pool, proof);
    }
    if (state == XSL_MEMPOOL_ACCEPTED) {
        XslDsProofSummary stored;
        if (xsl_mempool_dsproofs(pool, &stored, 1) != 1 ||
            memcmp(stored.original_id, id, XSL_HASH_SIZE) ||
            !xsl_mempool_has_dsproof(pool, id) ||
            xsl_mempool_dsproof_commit(pool, proof) != XSL_MEMPOOL_ALREADY_KNOWN) goto done;
        size_t removed;
        if (!xsl_mempool_prune(pool, 102, 5, bump_lookup, &f, &removed) || removed ||
            xsl_mempool_dsproofs(pool, NULL, 0) != 1) goto done;
        f.ids[0][0] ^= 1;  /* same positional outpoint and amount, different creating txid */
        if (!xsl_mempool_prune(pool, 103, 5, bump_lookup, &f, &removed) || removed != 1 ||
            xsl_mempool_dsproofs(pool, NULL, 0) || xsl_mempool_has_dsproof(pool, id)) goto done;
        verdict = "accept";
    } else if (xsl_mempool_dsproofs(pool, NULL, 0) == 0) {
        if (state == XSL_MEMPOOL_ALREADY_KNOWN) verdict = "ignore";
        else if (state == XSL_MEMPOOL_INVALID) verdict = "reject";
    }
done:
    if (verdict) printf("%s %s\n", name, verdict);
    xsl_mempool_dsproof_free(proof);
    xsl_mempool_free(pool);
    return verdict != NULL;
}

int main(void)
{
    char line[250000];
    while (fgets(line, sizeof line, stdin)) {
        char *save = NULL;
        char *name = strtok_r(line, " \t\r\n", &save);
        if (name && !strncmp(name, "dsp-", 4)) {
            if (!dsproof_row(name, save)) return 9;
            continue;
        }
        if (name && !strncmp(name, "rbf-", 4)) {
            if (!bump_row(name, save)) return 8;
            continue;
        }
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
