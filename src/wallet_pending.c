#include "wallet_pending.h"
#include "wallet_file.h"
#include "wallet_rpc_coin.h"
#include "wallet_write_internal.h"
#include "wire_internal.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

enum { SPENT, FROZEN, RAW, HISTORY, KEYS, FIELD_COUNT };
static const char *const names[FIELD_COUNT] = {
    "pending_spent", "frozen_outpoints", "pending_tx_raw", "tx_history", "keys"
};

typedef struct { char *s; size_t size, used; } Buffer;

static int append(Buffer *b, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(b->s + b->used, b->size - b->used, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= b->size - b->used) return 0;
    b->used += (size_t)n;
    return 1;
}

static int hex(Buffer *b, const uint8_t *p, size_t size)
{
    if (2 * size >= b->size - b->used) return 0;
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < size; ++i) {
        b->s[b->used++] = digits[p[i] >> 4];
        b->s[b->used++] = digits[p[i] & 15];
    }
    b->s[b->used] = 0;
    return 1;
}

static int points(Buffer *buf, const XslOutPoint *a, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!append(buf, "%s{\"height\":%" PRIu64 ",\"tx_index\":%" PRIu32 ",\"out_index\":%" PRIu32 "}",
                    i ? "," : "", a[i].height, a[i].tx_index, a[i].out_index)) return 0;
    return 1;
}

static int skip_points(XslJsonView pending, const XslOutPoint *points, size_t n, size_t *existing)
{
    *existing = 0;
    if (!pending.start) return 1;
    XslJsonArray array;
    XslJsonView row;
    if (!xsl_json_array(pending, &array)) return -1;
    int next;
    while ((next = xsl_json_next(&array, &row)) > 0) {
        XslOutPoint point;
        if (!xsl_wallet_rpc_point(row, &point)) return -1;
        ++*existing;
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            int order = xsl_wallet_rpc_point_order(&points[mid], &point);
            if (!order) return 0;
            if (order < 0) lo = mid + 1;
            else hi = mid;
        }
    }
    return next < 0 ? -1 : 1;
}

static int history_entries(XslJsonView history, const char *id, size_t *count)
{
    *count = 0;
    if (!history.start) return 1;
    static const char *const fields[] = {"txid_hex"};
    XslJsonArray rows;
    XslJsonView row, f[1];
    if (!xsl_json_array(history, &rows)) return -1;
    int next;
    while ((next = xsl_json_next(&rows, &row)) > 0) {
        char entry[65];
        if (!xsl_json_fields(row, fields, f, 1) || !xsl_wallet_text(f[0], entry, sizeof entry))
            return -1;
        if (!strcmp(entry, id)) return 0;
        ++*count;
    }
    return next < 0 ? -1 : 1;
}

static int raw_entries(XslJsonView raw, const char *id, size_t *count)
{
    *count = 0;
    if (!raw.start) return 1;
    XslJsonMembers rows;
    XslJsonView key, value;
    if (!xsl_json_members(raw, &rows)) return -1;
    int next;
    while ((next = xsl_json_member_next(&rows, &key, &value)) > 0) {
        char entry[65];
        if (!xsl_wallet_text(key, entry, sizeof entry) || !xsl_rpc_json_text(&value, NULL, 0, NULL))
            return -1;
        if (!strcmp(entry, id)) return 0;
        ++*count;
    }
    return next < 0 ? -1 : 1;
}

static int append_field_prefix(Buffer *b, XslJsonView fields[FIELD_COUNT], size_t counts[FIELD_COUNT],
                      unsigned i)
{
    if (!fields[i].start)
        return append(b, ",\"%s\":%c", names[i], i == RAW ? '{' : '[');
    return !counts[i] || append(b, ",");
}

XslWalletPendingResult xsl_wallet_reserve_staged_spend(const char *path, const XslWalletDocument *doc,
                                                XslJsonView staged,
                                                const XslWalletSignedTx *tx,
                                                const XslWalletPendingPayment *pay)
{
    XslTxWire wire;
    XslTxIds ids;
    XslOutPoint input[XSL_MAX_TX_IO];
    XslOutput outputs[XSL_MAX_TX_IO];
    XslTxFields parsed = {input, outputs, NULL};
    char recipient[XSL_ADDRESS_TEXT_MAX];
    if (!path || !doc || !staged.start || !tx || !tx->raw || !pay ||
        !tx->size || tx->size > XSL_MAX_TRANSACTION_BYTES ||
        xsl_read_tx_fields(tx->raw, tx->size, &parsed, &wire) != XSL_WIRE_OK ||
        wire.is_coinbase || !wire.input_count || !wire.auth_count ||
        !xsl_address_format_legacy(pay->version, pay->hash, recipient, sizeof recipient) ||
        xsl_tx_ids(tx->raw, tx->size, &ids) != XSL_WIRE_OK ||
        memcmp(ids.txid, tx->ids.txid, XSL_HASH_SIZE) || memcmp(ids.wtxid, tx->ids.wtxid, XSL_HASH_SIZE))
        return XSL_WALLET_PENDING_INVALID;

    int pays = 0;
    for (size_t i = 0; i < wire.output_count; ++i)
        if (outputs[i].version == pay->version && outputs[i].amount == pay->amount &&
            !memcmp(outputs[i].address, pay->hash, XSL_HASH_SIZE)) ++pays;
    if (pays != 1 || pay->amount < 5000 || pay->fee < tx->size) return XSL_WALLET_PENDING_INVALID;
    for (size_t i = 1; i < wire.input_count; ++i)
        if (xsl_wallet_rpc_point_order(&input[i-1], &input[i]) >= 0) return XSL_WALLET_PENDING_INVALID;

    char id[65];
    Buffer hex_id = {id, sizeof id, 0};
    if (!hex(&hex_id, ids.txid, XSL_HASH_SIZE)) return XSL_WALLET_PENDING_INVALID;
    XslJsonView f[FIELD_COUNT];
    size_t counts[FIELD_COUNT];
    XslJsonArray keys;
    XslJsonView first;
    if (!xsl_json_fields(staged, names, f, FIELD_COUNT) ||
        !xsl_json_array(f[KEYS], &keys) || xsl_json_next(&keys, &first) != 1)
        return XSL_WALLET_PENDING_INVALID;
    int match = skip_points(f[FROZEN], input, wire.input_count, &counts[FROZEN]);
    if (match <= 0) return match < 0 ? XSL_WALLET_PENDING_INVALID : XSL_WALLET_PENDING_FROZEN;
    match = skip_points(f[SPENT], input, wire.input_count, &counts[SPENT]);
    if (match <= 0) return match < 0 ? XSL_WALLET_PENDING_INVALID : XSL_WALLET_PENDING_RESERVED;
    match = raw_entries(f[RAW], id, &counts[RAW]);
    if (match <= 0) return match < 0 ? XSL_WALLET_PENDING_INVALID : XSL_WALLET_PENDING_RESERVED;
    match = history_entries(f[HISTORY], id, &counts[HISTORY]);
    if (match <= 0) return match < 0 ? XSL_WALLET_PENDING_INVALID : XSL_WALLET_PENDING_RESERVED;

    Buffer b = {.size = 2 * tx->size + 192 * wire.input_count + 1024};
    b.s = malloc(b.size);
    if (!b.s) return XSL_WALLET_PENDING_IO;
    XslWalletBytes payload = {0}, file = {0};
    XslWalletEdit edits[3];
    size_t n = 0, first_missing = 0;
    XslWalletPendingResult result = XSL_WALLET_PENDING_IO;
    /* Write insertions into this one buffer. Any absent fields are adjacent
     * and become one edit at the root's closing brace. */
    for (unsigned missing = 0; missing < 2; ++missing) {
        if (missing) first_missing = b.used;
        for (unsigned i = 0; i < KEYS; ++i) {
            if (i == FROZEN || (unsigned)!f[i].start != missing) continue;
            size_t start = b.used;
            if (!append_field_prefix(&b, f, counts, i)) goto done;
            if (i == SPENT) {
                if (!points(&b, input, wire.input_count)) goto done;
            } else if (i == RAW) {
                if (!append(&b, "\"%s\":\"", id) || !hex(&b, tx->raw, tx->size) || !append(&b, "\""))
                    goto done;
            } else if (!append(&b, "{\"txid_hex\":\"%s\",\"direction\":\"sent\",\"recipient_address\":\"%s\","
                                    "\"amount\":%" PRIu64 ",\"fee\":%" PRIu64 ",\"timestamp\":%" PRIu64
                                    ",\"confirmed\":false,\"spent_outpoints\":[",
                                id, recipient, pay->amount, pay->fee, pay->timestamp) ||
                       !points(&b, input, wire.input_count) || !append(&b, "]}")) goto done;
            if (missing) {
                if (!append(&b, "%c", i == RAW ? '}' : ']')) goto done;
            } else edits[n++] = (XslWalletEdit){xsl_wallet_span(f[i].end - 1, 0),
                                                 xsl_wallet_span(b.s + start, b.used - start)};
        }
    }
    if (b.used != first_missing)
        edits[n++] = (XslWalletEdit){xsl_wallet_span(staged.end - 1, 0),
                                      xsl_wallet_span(b.s + first_missing, b.used - first_missing)};
    if (!xsl_wallet_edit(staged, edits, n, &payload) ||
        !xsl_wallet_edit_envelope(doc, payload, &file)) goto done;
    XslWalletFileStatus save = xsl_wallet_file_replace_durable_0600(path, file.data, file.size, &doc->identity);
    if (save == XSL_WALLET_FILE_OK) result = XSL_WALLET_PENDING_OK;
    else if (save == XSL_WALLET_FILE_UNCERTAIN) result = XSL_WALLET_PENDING_UNCERTAIN;
done:
    xsl_wallet_bytes_wipe(file);
    xsl_wallet_bytes_wipe(payload);
    xsl_wallet_bytes_wipe((XslWalletBytes){(unsigned char *)b.s, b.size});
    return result;
}

XslWalletPendingResult xsl_wallet_reserve_spend(const char *path, const XslWalletDocument *doc,
                                                const XslWalletSignedTx *tx,
                                                const XslWalletPendingPayment *pay)
{
    if (!doc) return XSL_WALLET_PENDING_INVALID;
    return xsl_wallet_reserve_staged_spend(path, doc, doc->payload, tx, pay);
}
