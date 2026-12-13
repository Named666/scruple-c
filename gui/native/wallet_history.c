#include "wallet_history.h"
#include "wallet_payment_internal.h"
#include "blake3.h"

#include <stdlib.h>
#include <string.h>

enum { HASHES = 1000 };
typedef struct {
    char text[HASHES][65];
    const char *hashes[HASHES];
    size_t count;
} Filter;

static ScrupleHistoryStatus read_keys(XslJsonView payload, Filter *f)
{
    const char *const names[] = {"keys"};
    XslJsonView value, row;
    XslJsonArray array;
    if (!xsl_json_fields(payload, names, &value, 1) || !xsl_json_array(value, &array))
        return SCRUPLE_HISTORY_WALLET;
    int next;
    while ((next = xsl_json_next(&array, &row)) > 0) {
        XslWalletPublicKey key = {0};
        if (!xsl_wallet_read_key(row, &key, 1)) return SCRUPLE_HISTORY_WALLET;
        if (f->count == HASHES) return SCRUPLE_HISTORY_LIMIT;
        static const char digits[] = "0123456789abcdef";
        char *hex = f->text[f->count];
        for (size_t j = 0; j < sizeof key.hash; ++j) {
            hex[2*j] = digits[key.hash[j] >> 4];
            hex[2*j+1] = digits[key.hash[j] & 15];
        }
        hex[64] = 0;
        f->hashes[f->count++] = hex;
    }
    return next == 0 ? SCRUPLE_HISTORY_OK : SCRUPLE_HISTORY_WALLET;
}

static int amount(XslJsonView v, ScrupleHistoryRow *row)
{
    if (!v.start || !v.end || v.start == v.end) return 0;
    row->negative = *v.start == '-';
    if (row->negative) ++v.start;
    return xsl_json_uint(v, &row->magnitude) &&
           row->magnitude <= (uint64_t)INT64_MAX + (unsigned)row->negative &&
           (!row->negative || row->magnitude);
}

static int parse_row(XslJsonView value, uint64_t tip, ScrupleHistoryRow *r)
{
    enum { TXID, DIR, AMOUNT, FEE, HEIGHT, TIME, CONF, FIELDS };
    const char *const keys[FIELDS] = {
        "txid", "direction", "amount", "fee", "block_height", "timestamp", "confirmations"
    };
    XslJsonView f[FIELDS];
    char dir[12];
    if (!xsl_json_fields(value, keys, f, FIELDS) ||
        !xsl_wallet_text(f[TXID], r->txid, sizeof r->txid) || !xsl_rpc_client_hash(r->txid) ||
        !xsl_wallet_text(f[DIR], dir, sizeof dir) || !amount(f[AMOUNT], r) ||
        !xsl_json_uint(f[FEE], &r->fee) || !xsl_json_uint(f[CONF], &r->confirmations) ||
        !f[HEIGHT].start || !f[TIME].start) return 0;
    for (size_t i = 0; i < 64; ++i)
        if (r->txid[i] >= 'A' && r->txid[i] <= 'F') r->txid[i] += 'a' - 'A';
    const char *const directions[] = {"mined", "received", "sent", "self"};
    size_t kind;
    for (kind = 0; kind < sizeof directions / sizeof directions[0]; ++kind)
        if (!strcmp(dir, directions[kind])) break;
    if (kind == sizeof directions / sizeof directions[0]) return 0;
    r->direction = (ScrupleHistoryDirection)kind;
    r->pending = xsl_json_null(f[HEIGHT]);
    if (r->pending) return r->confirmations == 0 && xsl_json_null(f[TIME]) &&
                          r->direction != SCRUPLE_HISTORY_MINED;
    return xsl_json_uint(f[HEIGHT], &r->height) && r->height <= tip &&
           xsl_json_uint(f[TIME], &r->timestamp) && r->confirmations == tip - r->height + 1;
}

static int parse_page(XslJsonView payload, ScrupleWalletHistory *page)
{
    XslJsonArray array;
    if (!xsl_json_array(payload, &array)) return 0;
    XslJsonView value;
    int next, confirmed = 0;
    uint64_t last_height = page->height;
    while ((next = xsl_json_next(&array, &value)) > 0) {
        ScrupleHistoryRow row = {0};
        if (page->more || !parse_row(value, page->height, &row) ||
            (row.pending && page->cursor.confirmed_only) ||
            (row.pending && confirmed) || (!row.pending && row.height > last_height)) return 0;
        if (!row.pending) { confirmed = 1; last_height = row.height; }
        for (size_t j = 0; j < page->count; ++j)
            if (!strcmp(page->rows[j].txid, row.txid)) return 0;
        if (page->count == SCRUPLE_HISTORY_ROWS) page->more = 1;
        else page->rows[page->count++] = row;
    }
    return next == 0;
}

ScrupleHistoryStatus scruple_wallet_history_page(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *client, XslNetwork network, ScrupleHistoryCursor cursor,
    ScrupleWalletHistory *out)
{
    if (!out) return SCRUPLE_HISTORY_WALLET;
    *out = (ScrupleWalletHistory){0};
    if (cursor.offset > SCRUPLE_HISTORY_MAX_OFFSET || cursor.offset % SCRUPLE_HISTORY_ROWS ||
        (cursor.offset && (!cursor.anchored || !cursor.confirmed_only))) return SCRUPLE_HISTORY_LIMIT;
    XslWalletDocument doc;
    if (!path || xsl_wallet_document_load(path, 1, password, ctx, &doc) != XSL_WALLET_VIEW_OK)
        return SCRUPLE_HISTORY_WALLET;
    Filter *filter = calloc(1, sizeof *filter);
    ScrupleHistoryStatus result = filter ? read_keys(doc.payload, filter) : SCRUPLE_HISTORY_LIMIT;
    xsl_wallet_document_wipe(&doc);
    XslRpcPin *node = NULL;
    XslRpcAnswer answer = {0};
    XslWalletTip before, after;
    XslRpcCallResult error;
    ScrupleWalletHistory page = {0};
    if (result != SCRUPLE_HISTORY_OK) goto done;
    result = SCRUPLE_HISTORY_RPC;
    if (xsl_rpc_pin(client, &node) != XSL_RPC_CALL_OK ||
        xsl_wallet_read_tip(node, network, &before, &error) != XSL_PREVIEW_OK) goto done;
    page.height = before.height;
    page.cursor = (ScrupleHistoryCursor){.offset = cursor.offset, .confirmed_only = cursor.confirmed_only,
                                       .anchored = cursor.confirmed_only, .network = network};
    memcpy(page.cursor.tip, before.id, sizeof page.cursor.tip);
    blake3_hasher fingerprint;
    blake3_hasher_init(&fingerprint);
    for (size_t i = 0; i < filter->count; ++i)
        blake3_hasher_update(&fingerprint, filter->text[i], 64);
    blake3_hasher_finalize(&fingerprint, page.cursor.keys, sizeof page.cursor.keys);
    if (cursor.anchored &&
        (cursor.network != network || memcmp(cursor.tip, page.cursor.tip, sizeof cursor.tip) ||
         memcmp(cursor.keys, page.cursor.keys, sizeof cursor.keys))) {
        result = SCRUPLE_HISTORY_STALE;
        goto done;
    }
    if (filter->count) {
        XslRpcCallResult call = cursor.confirmed_only ?
            xsl_rpc_pinned_history_page(node, cursor.offset, SCRUPLE_HISTORY_ROWS + 1,
                                        filter->hashes, filter->count, &answer) :
            xsl_rpc_pinned_read(node, XSL_RPC_READ_HISTORY, SCRUPLE_HISTORY_ROWS + 1,
                                filter->hashes, filter->count, &answer);
        if (call != XSL_RPC_CALL_OK) goto done;
    }
    if (xsl_wallet_read_tip(node, network, &after, &error) != XSL_PREVIEW_OK) goto done;
    if (before.height != after.height || memcmp(before.id, after.id, sizeof before.id)) {
        result = SCRUPLE_HISTORY_STALE;
        goto done;
    }
    if (filter->count && !parse_page(answer.result, &page)) { result = SCRUPLE_HISTORY_RESPONSE; goto done; }
    *out = page;
    result = SCRUPLE_HISTORY_OK;
done:
    xsl_rpc_answer_free(&answer);
    xsl_rpc_unpin(node);
    free(filter);
    return result;
}

ScrupleHistoryStatus scruple_wallet_history(const char *path, XslWalletPassphrase password,
    void *ctx, const XslRpcClient *client, XslNetwork network, ScrupleWalletHistory *out)
{
    return scruple_wallet_history_page(path, password, ctx, client, network,
                                       (ScrupleHistoryCursor){0}, out);
}
