#include "wallet_receive.h"
#include "wallet_payment_internal.h"
#include "wallet_scan.h"

#include <stdlib.h>
#include <string.h>

enum { BATCH = 1000, MAX_KEYS = XSL_SCAN_MAX_INDEX + 1 };
typedef struct {
    char address[XSL_ADDRESS_TEXT_MAX];
    XslHash hash;
    uint32_t index;
    int indexed, used;
} Entry;

static int receives(const Entry *key) { return !key->indexed || !(key->index & 1); }

/* Rust orders explicit receiving indices first and stably leaves legacy
 * addresses in file order. An unused even index behind the highest observed
 * index is not a fresh candidate, even if that individual key was never used. */
static const Entry *choose(const Entry *keys, size_t count, int *fallback)
{
    const Entry *first = NULL, *last = NULL;
    uint32_t highest = 0;
    int have_used_index = 0;
    for (size_t i = 0; i < count; ++i) {
        const Entry *k = &keys[i];
        if (receives(k) && k->indexed && k->used &&
            (!have_used_index || k->index > highest)) {
            highest = k->index;
            have_used_index = 1;
        }
    }
    for (size_t i = 0; i < count; ++i) {
        const Entry *k = &keys[i];
        if (!receives(k)) continue;
        if (!last || !k->indexed || (last->indexed && k->index >= last->index)) last = k;
        if (k->used || (k->indexed && have_used_index && k->index <= highest)) continue;
        if (!first || (k->indexed && (!first->indexed || k->index < first->index))) first = k;
    }
    *fallback = !first;
    return first ? first : last ? last : count ? keys + count - 1 : NULL;
}

static int load_keys(XslJsonView doc, Entry *keys, size_t *count)
{
    const char *const names[] = {"keys"};
    XslJsonView field, row;
    XslJsonArray array;
    unsigned char indices[MAX_KEYS] = {0};
    if (!xsl_json_fields(doc, names, &field, 1) || !xsl_json_array(field, &array)) return 0;
    int next;
    while ((next = xsl_json_next(&array, &row)) > 0) {
        XslWalletPublicKey key = {0};
        if (*count == MAX_KEYS || !xsl_wallet_read_key(row, &key, 1) ||
            (key.indexed && (key.index >= MAX_KEYS || indices[key.index]))) return 0;
        if (key.indexed) indices[key.index] = 1;
        Entry *e = &keys[(*count)++];
        e->indexed = key.indexed;
        e->index = key.index;
        memcpy(e->hash, key.hash, sizeof e->hash);
        strcpy(e->address, key.address);
    }
    return next == 0;
}

static int mark_used(const XslRpcPin *node, Entry *keys, size_t count)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t start = 0; start < count; start += BATCH) {
        size_t n = count - start < BATCH ? count - start : BATCH;
        char hashes[BATCH][65];
        const char *args[BATCH];
        for (size_t i = 0; i < n; ++i) {
            const Entry *e = &keys[start + i];
            for (size_t j = 0; j < sizeof e->hash; ++j) {
                hashes[i][2*j] = digits[e->hash[j] >> 4];
                hashes[i][2*j+1] = digits[e->hash[j] & 15];
            }
            hashes[i][64] = 0;
            args[i] = hashes[i];
        }
        XslRpcAnswer answer;
        if (xsl_rpc_pinned_read(node, XSL_RPC_READ_SEEN, 0, args, n, &answer) != XSL_RPC_CALL_OK)
            return 0;
        XslJsonArray array;
        XslJsonView row;
        size_t seen = 0;
        int next = -1;
        if (xsl_json_array(answer.result, &array)) while ((next = xsl_json_next(&array, &row)) > 0) {
            char hex[65];
            XslHash hash;
            if (++seen > n || !xsl_wallet_text(row, hex, sizeof hex) || strlen(hex) != 64 ||
                !xsl_wallet_unhex(hex, 64, hash)) break;
            int hit = 0;
            for (size_t i = start; i < start + n; ++i)
                if (!memcmp(keys[i].hash, hash, sizeof hash)) { keys[i].used = 1; hit = 1; }
            if (!hit) break;
        }
        xsl_rpc_answer_free(&answer);
        if (next) return 0;
    }
    return 1;
}

ScrupleReceiveStatus scruple_wallet_next_receive(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *rpc, XslNetwork network, ScrupleNextReceive *out)
{
    if (!out) return SCRUPLE_RECEIVE_WALLET;
    *out = (ScrupleNextReceive){0};
    XslWalletDocument doc;
    if (!path || xsl_wallet_document_load(path, 1, password, ctx, &doc) != XSL_WALLET_VIEW_OK)
        return SCRUPLE_RECEIVE_WALLET;
    Entry *keys = calloc(MAX_KEYS, sizeof *keys);
    size_t count = 0;
    int ok = keys && load_keys(doc.payload, keys, &count);
    xsl_wallet_document_wipe(&doc);
    XslRpcPin *node = NULL;
    ScrupleReceiveStatus result = SCRUPLE_RECEIVE_WALLET;
    if (!ok) goto done;
    if (!count) { result = SCRUPLE_RECEIVE_EMPTY; goto done; }
    result = SCRUPLE_RECEIVE_UNAVAILABLE;
    if (xsl_rpc_pin(rpc, &node) != XSL_RPC_CALL_OK) goto done;
    XslWalletTip before, after;
    XslRpcCallResult rpc_error;
    if (xsl_wallet_read_tip(node, network, &before, &rpc_error) != XSL_PREVIEW_OK ||
        !mark_used(node, keys, count) ||
        xsl_wallet_read_tip(node, network, &after, &rpc_error) != XSL_PREVIEW_OK) goto done;
    if (before.height != after.height || memcmp(before.id, after.id, sizeof before.id)) {
        result = SCRUPLE_RECEIVE_STALE;
        goto done;
    }
    int fallback;
    const Entry *key = choose(keys, count, &fallback);
    if (key) {
        out->indexed = key->indexed;
        out->key.index = key->index;
        strcpy(out->key.address, key->address);
        result = fallback ? SCRUPLE_RECEIVE_FALLBACK : SCRUPLE_RECEIVE_OK;
    } else result = SCRUPLE_RECEIVE_EMPTY;
done:
    xsl_rpc_unpin(node);
    free(keys);
    return result;
}
