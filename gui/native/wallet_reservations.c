#include "wallet_reservations.h"
#include "wallet_pending_internal.h"
#include "wallet_rpc_coin.h"
#include "wire_internal.h"

#include <stdlib.h>
#include <string.h>

enum { MAX_LOCKS = 65536, MAX_SAVED = 4096 };
typedef struct { XslOutPoint outpoint; int matched; } Lock;

static int order(const void *left, const void *right)
{
    const Lock *a = left, *b = right;
    return xsl_wallet_rpc_point_order(&a->outpoint, &b->outpoint);
}

static ScrupleReservationStatus load_locks(XslJsonView view, Lock *locks, size_t *count)
{
    if (!view.start) return SCRUPLE_RESERVATIONS_OK;
    XslJsonArray in;
    XslJsonView row;
    if (!xsl_json_array(view, &in)) return SCRUPLE_RESERVATIONS_INVALID;
    int next;
    while ((next = xsl_json_next(&in, &row)) > 0) {
        if (*count >= MAX_LOCKS) return SCRUPLE_RESERVATIONS_LIMIT;
        if (!xsl_wallet_rpc_point(row, &locks[*count].outpoint)) return SCRUPLE_RESERVATIONS_INVALID;
        ++*count;
    }
    if (next < 0) return SCRUPLE_RESERVATIONS_INVALID;
    qsort(locks, *count, sizeof *locks, order);
    for (size_t i = 1; i < *count; ++i)
        if (!order(&locks[i-1], &locks[i])) return SCRUPLE_RESERVATIONS_INVALID;
    return SCRUPLE_RESERVATIONS_OK;
}

static void insert_row(ScrupleReservations *report, ScrupleReservationRow row)
{
    size_t i = 0;
    while (i < report->count && strcmp(report->rows[i].txid, row.txid) < 0) ++i;
    if (i == SCRUPLE_RESERVATION_ROWS) return;
    if (report->count < SCRUPLE_RESERVATION_ROWS) ++report->count;
    memmove(report->rows + i + 1, report->rows + i, (report->count - i - 1) * sizeof row);
    report->rows[i] = row;
}

static ScrupleReservationStatus match_saved(XslJsonView view, Lock *locks, ScrupleReservations *report)
{
    if (!view.start || !report->total) return SCRUPLE_RESERVATIONS_OK;
    XslJsonMembers in;
    XslJsonView id, value;
    if (!xsl_json_members(view, &in)) return SCRUPLE_RESERVATIONS_INVALID;
    int next;
    size_t examined = 0;
    while ((next = xsl_json_member_next(&in, &id, &value)) > 0) {
        if (++examined > MAX_SAVED) return SCRUPLE_RESERVATIONS_LIMIT;
        ScrupleReservationRow row = {0};
        XslWalletBytes raw = {0};
        XslOutPoint points[XSL_MAX_TX_IO];
        XslTxFields fields = {points, NULL, NULL};
        XslTxWire wire;
        int ok = xsl_wallet_text(id, row.txid, sizeof row.txid) &&
                 xsl_wallet_decode_pending(value, row.txid, &raw) &&
                 xsl_read_tx_fields(raw.data, raw.size, &fields, &wire) == XSL_WIRE_OK;
        xsl_wallet_bytes_wipe(raw);
        if (!ok) return SCRUPLE_RESERVATIONS_INVALID;
        for (size_t i = 0; i < 64; ++i)
            if (row.txid[i] >= 'A' && row.txid[i] <= 'F') row.txid[i] += 'a' - 'A';
        row.inputs = wire.input_count;
        for (size_t i = 0; i < wire.input_count; ++i) {
            const Lock key = {.outpoint = points[i]};
            Lock *match = bsearch(&key, locks, report->total, sizeof *locks, order);
            if (!match) continue;
            /* Ambiguous linkage is not proof that a lock can be released. */
            if (match->matched) return SCRUPLE_RESERVATIONS_INVALID;
            match->matched = 1;
            ++row.held;
        }
        if (!row.held) continue;
        report->linked += row.held;
        ++report->transactions;
        insert_row(report, row);
    }
    return next == 0 ? SCRUPLE_RESERVATIONS_OK : SCRUPLE_RESERVATIONS_INVALID;
}

ScrupleReservationStatus scruple_wallet_reservations(const char *path, XslWalletPassphrase password,
                                                      void *ctx, ScrupleReservations *out)
{
    if (!out) return SCRUPLE_RESERVATIONS_INVALID;
    *out = (ScrupleReservations){0};
    XslWalletDocument doc;
    if (!path || xsl_wallet_document_load(path, 1, password, ctx, &doc) != XSL_WALLET_VIEW_OK)
        return SCRUPLE_RESERVATIONS_WALLET;
    const char *const names[] = {"pending_spent", "pending_tx_raw"};
    XslJsonView f[2];
    ScrupleReservations report = {0};
    Lock *locks = calloc(MAX_LOCKS, sizeof *locks);
    ScrupleReservationStatus status = SCRUPLE_RESERVATIONS_LIMIT;
    if (locks) {
        status = SCRUPLE_RESERVATIONS_INVALID;
        if (xsl_json_fields(doc.payload, names, f, 2)) {
            status = load_locks(f[0], locks, &report.total);
            if (status == SCRUPLE_RESERVATIONS_OK) status = match_saved(f[1], locks, &report);
        }
    }
    free(locks);
    xsl_wallet_document_wipe(&doc);
    if (status == SCRUPLE_RESERVATIONS_OK) *out = report;
    return status;
}
