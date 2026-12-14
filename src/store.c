#include "store.h"
#include "difficulty.h"
#include "wire_internal.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct XslStore { sqlite3 *db; XslNetwork network; int lookup_failed; int txindex_enabled; };

enum { HEIGHT = 8, KEY = 16, VALUE = 74, STORED_HEADER = 117 };
enum { ACTIVE_HEADERS, SIDE_HEADERS, PENDING_HEADERS };

static void encode_be(uint8_t *p, size_t n, uint64_t v)
{
    while (n) { p[--n] = (uint8_t)v; v >>= 8; }
}

static uint64_t decode_be(const uint8_t *p, size_t n)
{
    uint64_t v = 0;
    while (n--) v = (v << 8) | *p++;
    return v;
}

static void encode_key(uint8_t p[KEY], const XslOutPoint *op)
{
    encode_be(p, 8, op->height);
    encode_be(p + 8, 4, op->tx_index);
    encode_be(p + 12, 4, op->out_index);
}

static void encode_value(uint8_t p[VALUE], const XslUtxo *u)
{
    memcpy(p, u->output.creating_txid, 32);
    p[32] = (uint8_t)u->coinbase;
    p[33] = u->output.address_version;
    memcpy(p + 34, u->output.address_hash, 32);
    for (size_t i = 0; i < 8; ++i) p[66+i] = (uint8_t)(u->output.amount >> (8*i));
}

static int decode_value(const uint8_t data[VALUE], const XslOutPoint *point, XslUtxo *out)
{
    if (data[32] > 1) return 0;
    XslUtxo u = {0};
    u.point = *point;
    memcpy(u.output.creating_txid, data, 32);
    u.coinbase = data[32];
    u.output.address_version = data[33];
    memcpy(u.output.address_hash, data + 34, 32);
    for (size_t i = 0; i < 8; ++i) u.output.amount |= (uint64_t)data[66+i] << (8*i);
    *out = u;
    return 1;
}

static void decode_key(const uint8_t p[KEY], XslOutPoint *op)
{
    op->height = decode_be(p, 8);
    op->tx_index = (uint32_t)decode_be(p + 8, 4);
    op->out_index = (uint32_t)decode_be(p + 12, 4);
}

static int exec_sql(XslStore *s, const char *sql)
{
    return sqlite3_exec(s->db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static int blob(sqlite3_stmt *q, int col, void *out, int n);

typedef struct {
    sqlite3_stmt *insert;
    XslOutPoint *inputs;
    XslOutput *outputs;
    XslWireAuth *authors;
    int failed;
} SeenScan;

static void seen_scan_tx(void *opaque, const uint8_t *data, size_t body_len, size_t len)
{
    SeenScan *scan = opaque;
    (void)body_len;
    if (scan->failed) return;
    XslTxFields fields = {scan->inputs, scan->outputs, scan->authors};
    XslTxWire tx;
    if (xsl_read_tx_fields(data, len, &fields, &tx) != XSL_WIRE_OK) {
        scan->failed = 1;
        return;
    }
    for (size_t i = 0; i < tx.output_count; ++i) {
        sqlite3_reset(scan->insert);
        sqlite3_clear_bindings(scan->insert);
        if (sqlite3_bind_blob(scan->insert, 1, scan->outputs[i].address,
                              XSL_HASH_SIZE, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_step(scan->insert) != SQLITE_DONE) {
            scan->failed = 1;
            return;
        }
    }
}

static int seen_scan_block(sqlite3_stmt *insert, const uint8_t *body, size_t length)
{
    SeenScan scan = {0};
    scan.insert = insert;
    scan.inputs = malloc(XSL_MAX_TX_IO * sizeof *scan.inputs);
    scan.outputs = malloc(XSL_MAX_TX_IO * sizeof *scan.outputs);
    scan.authors = malloc(XSL_MAX_TX_IO * sizeof *scan.authors);
    if (!scan.inputs || !scan.outputs || !scan.authors) scan.failed = 1;
    XslBlockWire block;
    int ok = !scan.failed && xsl_scan_block(body, length, &block, seen_scan_tx, &scan) == XSL_WIRE_OK &&
             !scan.failed;
    free(scan.inputs);
    free(scan.outputs);
    free(scan.authors);
    return ok;
}

static int backfill_seen_addresses(XslStore *s)
{
    sqlite3_stmt *insert = NULL, *blocks = NULL;
    int ok = sqlite3_prepare_v2(s->db,
        "INSERT OR IGNORE INTO seen_addr(hash) VALUES(?1)", -1, &insert, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(s->db,
        "SELECT body FROM active WHERE h>x'0000000000000000' ORDER BY h", -1, &blocks, NULL) == SQLITE_OK;
    int step = SQLITE_DONE;
    while (ok && (step = sqlite3_step(blocks)) == SQLITE_ROW) {
        const uint8_t *body = sqlite3_column_blob(blocks, 0);
        int length = sqlite3_column_bytes(blocks, 0);
        if (!body || length <= 0 || !seen_scan_block(insert, body, (size_t)length)) ok = 0;
    }
    if (ok && step != SQLITE_DONE) ok = 0;
    sqlite3_finalize(blocks);
    sqlite3_finalize(insert);
    return ok;
}

typedef struct { sqlite3_stmt *insert; uint64_t height; uint32_t tx_index; int failed; } TxScan;

static void tx_scan_visit(void *opaque, const uint8_t *data, size_t body_len, size_t len)
{
    TxScan *scan = opaque;
    (void)len;
    if (scan->failed) return;
    XslHash txid;
    uint8_t location[12];
    xsl_wire_txid(data, body_len, txid);
    encode_be(location, 8, scan->height);
    encode_be(location + 8, 4, scan->tx_index);
    sqlite3_reset(scan->insert);
    sqlite3_clear_bindings(scan->insert);
    if (sqlite3_bind_blob(scan->insert, 1, txid, sizeof txid, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(scan->insert, 2, location, sizeof location, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(scan->insert) != SQLITE_DONE) scan->failed = 1;
    if (scan->tx_index == UINT32_MAX) scan->failed = 1;
    else ++scan->tx_index;
}

static int index_block(XslStore *s, uint64_t height, const uint8_t *body, size_t length)
{
    sqlite3_stmt *insert = NULL;
    if (sqlite3_prepare_v2(s->db, "INSERT INTO tx_index(txid,loc) VALUES(?1,?2)",
                           -1, &insert, NULL) != SQLITE_OK) return 0;
    TxScan scan = {insert, height, 0, 0};
    XslBlockWire block;
    int ok = xsl_scan_block(body, length, &block, tx_scan_visit, &scan) == XSL_WIRE_OK &&
             !scan.failed;
    sqlite3_finalize(insert);
    return ok;
}

static int rebuild_txindex(XslStore *s)
{
    sqlite3_stmt *insert = NULL, *blocks = NULL;
    int ok = exec_sql(s, "DELETE FROM tx_index") &&
        sqlite3_prepare_v2(s->db, "INSERT INTO tx_index(txid,loc) VALUES(?1,?2)",
                           -1, &insert, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(s->db, "SELECT h,body FROM active ORDER BY h", -1,
                           &blocks, NULL) == SQLITE_OK;
    int step = SQLITE_DONE;
    while (ok && (step = sqlite3_step(blocks)) == SQLITE_ROW) {
        uint8_t height_key[HEIGHT];
        const uint8_t *body = sqlite3_column_blob(blocks, 1);
        int length = sqlite3_column_bytes(blocks, 1);
        if (!blob(blocks, 0, height_key, HEIGHT) || !body || length <= 0) { ok = 0; break; }
        TxScan scan = {insert, decode_be(height_key, HEIGHT), 0, 0};
        XslBlockWire block;
        if (xsl_scan_block(body, (size_t)length, &block, tx_scan_visit, &scan) != XSL_WIRE_OK ||
            scan.failed) ok = 0;
    }
    if (ok && step != SQLITE_DONE) ok = 0;
    sqlite3_finalize(blocks);
    sqlite3_finalize(insert);
    return ok;
}

static int blob(sqlite3_stmt *q, int col, void *out, int n)
{
    if (sqlite3_column_type(q, col) != SQLITE_BLOB || sqlite3_column_bytes(q, col) != n)
        return 0;
    const void *p = sqlite3_column_blob(q, col);
    if (!p) return 0;
    memcpy(out, p, (size_t)n);
    return 1;
}

typedef struct { const void *ptr; int size; } Bytes;
static sqlite3_stmt *query(XslStore *s, const char *sql, const Bytes *args, int n)
{
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(s->db, sql, -1, &q, NULL) != SQLITE_OK) return NULL;
    for (int i = 0; i < n; ++i)
        if (sqlite3_bind_blob(q, i + 1, args[i].ptr, args[i].size, SQLITE_STATIC) != SQLITE_OK) {
            sqlite3_finalize(q);
            return NULL;
        }
    return q;
}

static int insert(XslStore *s, const char *sql, const Bytes *args, int n)
{
    sqlite3_stmt *q = query(s, sql, args, n);
    if (!q) return 0;
    int ok = sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    return ok;
}

static int header_row(sqlite3_stmt *q, XslIndexedHeader *out)
{
    XslIndexedHeader h;
    uint8_t height[HEIGHT], data[STORED_HEADER];
    if (!blob(q, 0, height, HEIGHT) || !blob(q, 1, h.id, XSL_HASH_SIZE) ||
        !blob(q, 2, data, STORED_HEADER) ||
        xsl_header_decode(data, XSL_HEADER_SIZE, &h.header) != XSL_WIRE_OK)
        return 0;
    XslHash id;
    xsl_header_id(&h.header, id);
    if (memcmp(h.id, id, XSL_HASH_SIZE)) return 0;
    h.height = decode_be(height, HEIGHT);
    memcpy(h.chain_work, data + XSL_HEADER_SIZE, XSL_HASH_SIZE);
    *out = h;
    return 1;
}

static int header_get(XslStore *s, const char *sql, const Bytes *args, int count,
                      XslIndexedHeader *out, int *body)
{
    sqlite3_stmt *q = query(s, sql, args, count);
    if (!q) return -1;
    int step = sqlite3_step(q);
    int result = step == SQLITE_DONE ? 0 :
                 step == SQLITE_ROW && header_row(q, out) ? 1 : -1;
    if (result == 1 && body) *body = sqlite3_column_int(q, 3);
    sqlite3_finalize(q);
    return result;
}

int xsl_store_active_headers(XslStore *s, uint64_t first, size_t count,
                              XslActiveHeader *out, size_t *written)
{
    *written = 0;
    if (!count) return 1;
    uint64_t bump = (uint64_t)(count - 1);
    uint64_t last = bump > UINT64_MAX - first ? UINT64_MAX : first + bump;
    uint8_t start[HEIGHT], end[HEIGHT];
    encode_be(start, HEIGHT, first);
    encode_be(end, HEIGHT, last);
    const Bytes range[] = {{start, HEIGHT}, {end, HEIGHT}};
    /* Only the bounded count prefix leaves SQLite. No body deserializing
     * and no per-height lookups or allocations. */
    sqlite3_stmt *q = query(s, "SELECT h,id,header,length(body),substr(body,?3,?4)"
                               " FROM active WHERE h>=?1 AND h<=?2 ORDER BY h", range, 2);
    if (!q) return 0;
    if (sqlite3_bind_int(q, 3, XSL_HEADER_SIZE + 1) != SQLITE_OK ||
        sqlite3_bind_int(q, 4, XSL_VARINT_MAX) != SQLITE_OK) {
        sqlite3_finalize(q);
        return 0;
    }
    size_t n = 0;
    int step, ok = 1;
    while ((step = sqlite3_step(q)) == SQLITE_ROW) {
        XslActiveHeader row = {0};
        if (n == count || !header_row(q, &row.indexed)) { ok = 0; break; }
        if (row.indexed.height != first + n) break;
        sqlite3_int64 len = sqlite3_column_int64(q, 3);
        if (len > XSL_HEADER_SIZE) {
            row.block_bytes = (uint64_t)len;
            const uint8_t *prefix = sqlite3_column_blob(q, 4);
            size_t size = (size_t)sqlite3_column_bytes(q, 4);
            row.have_tx_count = prefix &&
                xsl_block_count_prefix(prefix, size, &row.tx_count) == XSL_WIRE_OK;
        }
        out[n++] = row;
    }
    if (step != SQLITE_ROW && step != SQLITE_DONE) ok = 0;
    sqlite3_finalize(q);
    if (ok) *written = n;
    return ok;
}

static int header_by_id(XslStore *s, const XslHash id, XslIndexedHeader *out, int table)
{
    const Bytes key = {id, 32};
    const char *sql[] = {"SELECT h,id,header FROM active WHERE id=?1",
                         "SELECT h,id,header FROM side WHERE id=?1",
                         "SELECT h,id,header FROM pending_header WHERE id=?1"};
    return header_get(s, sql[table], &key, 1, out, NULL);
}

static int any_header(XslStore *s, const XslHash id, XslIndexedHeader *out)
{
    int found = header_by_id(s, id, out, ACTIVE_HEADERS);
    if (found == 0) found = header_by_id(s, id, out, SIDE_HEADERS);
    if (found == 0) found = header_by_id(s, id, out, PENDING_HEADERS);
    return found;
}

int xsl_store_header(void *ctx, const XslHash id, XslIndexedHeader *out)
{
    return any_header(ctx, id, out) == 1;
}

int xsl_store_tip(XslStore *s, XslIndexedHeader *out)
{
    return header_get(s, "SELECT h,id,header FROM active ORDER BY h DESC LIMIT 1",
                      NULL, 0, out, NULL) == 1;
}

int xsl_store_best_header(XslStore *s, XslIndexedHeader *out, int *has_body)
{
    return header_get(s,
        "WITH top(id) AS (SELECT id FROM best_height ORDER BY h DESC LIMIT 1)"
        " SELECT h,id,header,1 FROM active WHERE id=(SELECT id FROM top)"
        " UNION ALL SELECT h,id,header,1 FROM side WHERE id=(SELECT id FROM top)"
        " UNION ALL SELECT h,id,header,0 FROM pending_header WHERE id=(SELECT id FROM top)",
        NULL, 0, out, has_body) == 1;
}

static int hash_at_height(XslStore *s, const char *sql, uint64_t height, XslHash out)
{
    uint8_t key[HEIGHT], value[32];
    encode_be(key, HEIGHT, height);
    const Bytes arg = {key, HEIGHT};
    sqlite3_stmt *q = query(s, sql, &arg, 1);
    if (!q) return -1;
    int step = sqlite3_step(q), result = -1;
    if (step == SQLITE_DONE) result = 0;
    if (step == SQLITE_ROW && blob(q, 0, value, 32)) {
        memcpy(out, value, 32);
        result = 1;
    }
    sqlite3_finalize(q);
    return result;
}

int xsl_store_active_hash_at(XslStore *s, uint64_t height, XslHash out)
{
    return hash_at_height(s, "SELECT id FROM active WHERE h=?1", height, out);
}

int xsl_store_best_hash_at(XslStore *s, uint64_t height, XslHash out)
{
    return hash_at_height(s, "SELECT id FROM best_height WHERE h=?1", height, out);
}

int xsl_store_header_locator(XslStore *s, XslHash *out, size_t capacity, size_t *written)
{
    *written = 0;
    if (!capacity || !exec_sql(s, "BEGIN")) return 0;
    XslIndexedHeader best;
    if (!xsl_store_best_header(s, &best, NULL)) goto fail;
    uint64_t height = best.height, step = 1;
    size_t count = 0;
    for (;;) {
        if (count + 1 == capacity) height = 0;
        if (xsl_store_best_hash_at(s, height, out[count++]) != 1) goto fail;
        if (!height) break;
        if (count >= 10) step = step > UINT64_MAX / 2 ? UINT64_MAX : step * 2;
        height = height > step ? height - step : 0;
    }
    if (!exec_sql(s, "COMMIT")) goto fail;
    *written = count;
    return 1;
fail:
    exec_sql(s, "ROLLBACK");
    return 0;
}

int xsl_store_headers_after(XslStore *s, const uint8_t *locator, size_t count,
                            uint8_t *out, size_t capacity, size_t *written)
{
    *written = 0;
    if (!exec_sql(s, "BEGIN")) return 0;
    uint64_t common = 0;
    XslIndexedHeader known;
    XslHash best;
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *id = locator + 32 * i;
        int found = any_header(s, id, &known);
        if (found < 0) goto fail;
        if (!found) continue;
        found = xsl_store_best_hash_at(s, known.height, best);
        if (found < 0) goto fail;
        if (found && memcmp(best, id, 32) == 0) {
            common = known.height;
            break;
        }
    }

    size_t n = 0;
    for (; n < capacity && common < UINT64_MAX; ++n) {
        int found = xsl_store_best_hash_at(s, ++common, best);
        if (found < 0) goto fail;
        if (!found) break;
        if (any_header(s, best, &known) != 1 || known.height != common) goto fail;
        xsl_header_encode(&known.header, out + n * XSL_HEADER_SIZE);
    }
    if (!exec_sql(s, "COMMIT")) goto fail;
    *written = n;
    return 1;
fail:
    exec_sql(s, "ROLLBACK");
    return 0;
}

int xsl_store_block_validated(XslStore *s, const XslHash id)
{
    const Bytes key = {id, 32};
    sqlite3_stmt *q = query(s, "SELECT 1 FROM active WHERE id=?1"
                               " UNION ALL SELECT 1 FROM side WHERE id=?1 LIMIT 1", &key, 1);
    if (!q) return -1;
    int step = sqlite3_step(q);
    sqlite3_finalize(q);
    return step == SQLITE_ROW ? 1 : (step == SQLITE_DONE ? 0 : -1);
}

int xsl_store_has_block(XslStore *s, const XslHash id)
{
    const Bytes key = {id, 32};
    sqlite3_stmt *q = query(s, "SELECT 1 FROM active WHERE id=?1 AND length(body)>0"
                               " UNION ALL SELECT 1 FROM side WHERE id=?1 AND length(body)>0 LIMIT 1", &key, 1);
    if (!q) return -1;
    int step = sqlite3_step(q);
    sqlite3_finalize(q);
    return step == SQLITE_ROW ? 1 : (step == SQLITE_DONE ? 0 : -1);
}

int xsl_store_block(XslStore *s, const XslHash id, uint8_t *out, size_t capacity,
                    size_t *written)
{
    if (!s || !id || !out || !written) return -1;
    *written = 0;
    const Bytes key = {id, 32};
    sqlite3_stmt *q = query(s, "SELECT body FROM active WHERE id=?1"
                               " UNION ALL SELECT body FROM side WHERE id=?1 LIMIT 1", &key, 1);
    if (!q) return -1;
    int step = sqlite3_step(q), result = -1;
    if (step == SQLITE_DONE) result = 0;
    else if (step == SQLITE_ROW && sqlite3_column_type(q, 0) == SQLITE_BLOB) {
        int n = sqlite3_column_bytes(q, 0);
        if (n == 0) result = 0;
        else if ((size_t)n > capacity) result = -2;
        else if (n > 0 && blob(q, 0, out, n)) {
            *written = (size_t)n;
            result = 1;
        }
    }
    sqlite3_finalize(q);
    return result;
}

int xsl_store_peer_remember(XslStore *s, const char *address)
{
    if (!s || !address) return -1;
    size_t length = strlen(address);
    if (!length || length > 128) return -1;
    time_t now = time(NULL);
    if (now < 0) now = 0;
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return -1;
    sqlite3_stmt *q = NULL;
    int ok = sqlite3_prepare_v2(s->db,
        "INSERT INTO peer(addr,seen) VALUES(?1,?2)"
        " ON CONFLICT(addr) DO UPDATE SET seen=excluded.seen", -1, &q, NULL) == SQLITE_OK;
    if (ok) ok = sqlite3_bind_text(q, 1, address, (int)length, SQLITE_TRANSIENT) == SQLITE_OK &&
                 sqlite3_bind_int64(q, 2, (sqlite3_int64)now) == SQLITE_OK &&
                 sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    if (ok) ok = exec_sql(s,
        "DELETE FROM peer WHERE addr NOT IN"
        " (SELECT addr FROM peer ORDER BY seen DESC,addr ASC LIMIT 256)");
    if (ok && exec_sql(s, "COMMIT")) return 1;
    (void)exec_sql(s, "ROLLBACK");
    return -1;
}

int xsl_store_peers(XslStore *s, char (*out)[129], size_t capacity, size_t *count)
{
    if (!s || !count || (capacity && !out)) return 0;
    *count = 0;
    if (!capacity) return 1;
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT addr FROM peer ORDER BY seen DESC,addr ASC LIMIT ?1", -1, &q, NULL) != SQLITE_OK)
        return 0;
    if (sqlite3_bind_int64(q, 1, (sqlite3_int64)capacity) != SQLITE_OK) {
        sqlite3_finalize(q);
        return 0;
    }
    size_t n = 0;
    int step;
    while ((step = sqlite3_step(q)) == SQLITE_ROW) {
        const unsigned char *address = sqlite3_column_text(q, 0);
        int bytes = sqlite3_column_bytes(q, 0);
        if (!address || bytes <= 0 || bytes > 128 || memchr(address, '\0', (size_t)bytes)) {
            sqlite3_finalize(q);
            return 0;
        }
        memcpy(out[n], address, (size_t)bytes);
        out[n][bytes] = '\0';
        ++n;
    }
    sqlite3_finalize(q);
    if (step != SQLITE_DONE) return 0;
    *count = n;
    return 1;
}

int xsl_store_seen_address(XslStore *s, const XslHash address_hash)
{
    if (!s || !address_hash) return -1;
    const Bytes key = {address_hash, XSL_HASH_SIZE};
    sqlite3_stmt *q = query(s, "SELECT 1 FROM seen_addr WHERE hash=?1", &key, 1);
    if (!q) return -1;
    int step = sqlite3_step(q);
    sqlite3_finalize(q);
    return step == SQLITE_ROW ? 1 : step == SQLITE_DONE ? 0 : -1;
}

static int address_utxos(XslStore *s, const XslHash address_hash, sqlite3_int64 limit,
                         XslUtxoVisitor visit, void *context)
{
    if (!s || !address_hash || !visit) return 0;
    uint8_t first[48] = {0}, last[48];
    memcpy(first, address_hash, XSL_HASH_SIZE);
    memcpy(last, address_hash, XSL_HASH_SIZE);
    memset(last + XSL_HASH_SIZE, 0xff, KEY);
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(s->db,
        "SELECT u.k,u.v FROM addr_utxo a JOIN utxo u ON u.k=substr(a.k,33,16)"
        " WHERE a.k>=?1 AND a.k<=?2 ORDER BY a.k LIMIT ?3", -1, &q, NULL) != SQLITE_OK)
        return 0;
    int ok = sqlite3_bind_blob(q, 1, first, sizeof first, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_bind_blob(q, 2, last, sizeof last, SQLITE_TRANSIENT) == SQLITE_OK &&
             sqlite3_bind_int64(q, 3, limit) == SQLITE_OK;
    int step = SQLITE_DONE;
    while (ok && (step = sqlite3_step(q)) == SQLITE_ROW) {
        uint8_t key[KEY], value[VALUE];
        XslOutPoint point;
        if (!blob(q, 0, key, KEY) || !blob(q, 1, value, VALUE)) { ok = 0; break; }
        decode_key(key, &point);
        XslUtxo coin;
        if (!decode_value(value, &point, &coin) || !visit(context, &coin)) { ok = 0; break; }
    }
    if (ok && step != SQLITE_DONE) ok = 0;
    sqlite3_finalize(q);
    return ok;
}

int xsl_store_visit_address_utxos(XslStore *s, const XslHash address_hash,
                                  XslUtxoVisitor visit, void *context)
{
    return address_utxos(s, address_hash, -1, visit, context);
}

typedef struct { XslUtxo *out; size_t count; } UtxoCopy;

static int copy_address_utxo(void *opaque, const XslUtxo *coin)
{
    UtxoCopy *dest = opaque;
    dest->out[dest->count++] = *coin;
    return 1;
}

int xsl_store_address_utxos(XslStore *s, const XslHash address_hash,
                            XslUtxo *out, size_t capacity, size_t *count)
{
    if (!s || !address_hash || !count || (capacity && !out) || capacity > INT64_MAX) return 0;
    *count = 0;
    UtxoCopy dest = {.out = out};
    if (!address_utxos(s, address_hash, (sqlite3_int64)capacity, copy_address_utxo, &dest))
        return 0;
    *count = dest.count;
    return 1;
}

static int retention_read(XslStore *s, uint64_t *keep, uint64_t *below)
{
    sqlite3_stmt *q = query(s, "SELECT keep,below FROM prune_state WHERE id=0", NULL, 0);
    uint8_t k[HEIGHT], b[HEIGHT];
    int ok = q && sqlite3_step(q) == SQLITE_ROW && blob(q, 0, k, HEIGHT) && blob(q, 1, b, HEIGHT);
    sqlite3_finalize(q);
    if (ok) {
        *keep = decode_be(k, HEIGHT);
        *below = decode_be(b, HEIGHT);
    }
    return ok;
}

int xsl_store_pruned_below(XslStore *s, uint64_t *height)
{
    uint64_t keep;
    return s && height && retention_read(s, &keep, height);
}

/* Preserve side metadata for ancestry lookup and the too-deep reorg check.
 * A best-header branch may still need its already-received bodies for sync. */
static int prune_side_bodies(XslStore *s, const Bytes *floor)
{
    return insert(s, "UPDATE side SET body=x'' WHERE h<?1 AND length(body)>0"
                  " AND NOT EXISTS (SELECT 1 FROM best_height"
                  " WHERE best_height.h=side.h AND best_height.id=side.id)", floor, 1);
}

/* Requires the active writer transaction; prune only after fork selection.
 * Empty body is an explicit tombstone: active identity and work survive. */
static int prune_retained(XslStore *s, uint64_t tip, int reconcile)
{
    uint64_t keep, below;
    if (!retention_read(s, &keep, &below)) return 0;
    if (!keep) return 1;
    uint64_t floor = tip > keep ? tip - keep + 1 : 0;
    if (floor <= below) {
        if (!reconcile || !below) return 1;
        uint8_t boundary[HEIGHT];
        encode_be(boundary, HEIGHT, below);
        const Bytes marker = {boundary, HEIGHT};
        return prune_side_bodies(s, &marker);
    }
    uint8_t first[HEIGHT], end[HEIGHT];
    encode_be(first, HEIGHT, below ? below : 1);
    encode_be(end, HEIGHT, floor);
    const Bytes range[] = {{first, HEIGHT}, {end, HEIGHT}};
    const Bytes marker = {end, HEIGHT};
    return insert(s, "UPDATE active SET body=x'' WHERE h>=?1 AND h<?2", range, 2) &&
           insert(s, "DELETE FROM undo WHERE h>=?1 AND h<?2", range, 2) &&
           insert(s, "UPDATE prune_state SET below=?1 WHERE id=0", &marker, 1) &&
           prune_side_bodies(s, &marker);
}

static int txindex_setting(XslStore *s, int *indexed)
{
    sqlite3_stmt *q = query(s, "SELECT value FROM store_config WHERE key='txindex_enabled'", NULL, 0);
    int ok = q && sqlite3_step(q) == SQLITE_ROW;
    if (ok) *indexed = sqlite3_column_int(q, 0) != 0;
    sqlite3_finalize(q);
    return ok;
}

int xsl_store_txindex_enable(XslStore *s, int enabled)
{
    if (!s || (enabled != 0 && enabled != 1)) return 0;
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return 0;
    uint64_t keep, below;
    int indexed;
    int ok = retention_read(s, &keep, &below) && txindex_setting(s, &indexed);
    if (ok && enabled && (keep || below)) ok = 0;
    if (ok && indexed == enabled) {
        ok = exec_sql(s, "COMMIT");
        if (ok) { s->txindex_enabled = enabled; return 1; }
    }
    if (ok) ok = enabled ? rebuild_txindex(s) : exec_sql(s, "DELETE FROM tx_index");
    if (ok) ok = exec_sql(s, enabled ?
        "UPDATE store_config SET value=1 WHERE key='txindex_enabled'" :
        "UPDATE store_config SET value=0 WHERE key='txindex_enabled'");
    if (ok && exec_sql(s, "COMMIT")) {
        s->txindex_enabled = enabled;
        return 1;
    }
    (void)exec_sql(s, "ROLLBACK");
    return 0;
}

int xsl_store_tx_location(XslStore *s, const XslHash txid,
                          uint64_t *height, uint32_t *tx_index)
{
    if (!s || !txid || !height || !tx_index) return -1;
    if (!s->txindex_enabled) return -2;
    const Bytes key = {txid, XSL_HASH_SIZE};
    sqlite3_stmt *q = query(s, "SELECT loc FROM tx_index WHERE txid=?1", &key, 1);
    if (!q) return -1;
    int step = sqlite3_step(q), result = -1;
    uint8_t location[12];
    if (step == SQLITE_DONE) result = 0;
    else if (step == SQLITE_ROW && blob(q, 0, location, sizeof location)) {
        *height = decode_be(location, 8);
        *tx_index = (uint32_t)decode_be(location + 8, 4);
        result = 1;
    }
    sqlite3_finalize(q);
    return result;
}

int xsl_store_next_body_through(XslStore *s, uint64_t height, const XslHash tip, XslHash id)
{
    uint8_t key[HEIGHT];
    encode_be(key, HEIGHT, height);
    const Bytes args[] = {{key, HEIGHT}, {tip, XSL_HASH_SIZE}};
    sqlite3_stmt *q = query(s, "SELECT p.id FROM pending_header p"
                               " JOIN best_height b ON b.h=p.h AND b.id=p.id"
                               " WHERE p.h<=?1 AND EXISTS"
                               " (SELECT 1 FROM best_height t WHERE t.h=?1 AND t.id=?2)"
                               " ORDER BY p.h LIMIT 1", args, 2);
    int step = q ? sqlite3_step(q) : SQLITE_ERROR;
    int result = step == SQLITE_DONE ? 0 :
                 step == SQLITE_ROW && blob(q, 0, id, XSL_HASH_SIZE) ? 1 : -1;
    sqlite3_finalize(q);
    return result;
}

int xsl_store_missing_bodies(XslStore *s, XslHash *ids, size_t capacity, size_t *count)
{
    *count = 0;
    if (!capacity) return 1;
    sqlite3_stmt *q = query(s, "SELECT p.id FROM pending_header p"
                               " JOIN best_height b ON b.h=p.h AND b.id=p.id ORDER BY p.h",
                            NULL, 0);
    if (!q) return 0;
    int step = SQLITE_DONE;
    size_t n = 0;
    while (n < capacity && (step = sqlite3_step(q)) == SQLITE_ROW) {
        if (!blob(q, 0, ids[n], 32)) { sqlite3_finalize(q); return 0; }
        n++;
    }
    sqlite3_finalize(q);
    if (n < capacity && step != SQLITE_DONE) return 0;
    *count = n;
    return 1;
}

/* Replace just the best path suffix. Header arrival and block promotion call
 * this under the same outer transaction as their index changes. */
static int set_best(XslStore *s, const XslIndexedHeader *head)
{
    XslIndexedHeader at = *head;
    uint8_t key[HEIGHT];
    for (;;) {
        XslHash previous;
        int found = xsl_store_best_hash_at(s, at.height, previous);
        if (found < 0) return 0;
        if (found && memcmp(previous, at.id, 32) == 0) break;
        encode_be(key, HEIGHT, at.height);
        const Bytes row[] = {{key, HEIGHT}, {at.id, 32}};
        if (!insert(s, "INSERT INTO best_height VALUES(?1,?2)"
                       " ON CONFLICT(h) DO UPDATE SET id=excluded.id", row, 2)) return 0;
        if (at.height == 0) break;
        XslIndexedHeader parent;
        if (any_header(s, at.header.prev_hash, &parent) != 1 || parent.height != at.height - 1)
            return 0;
        at = parent;
    }
    encode_be(key, HEIGHT, head->height);
    const Bytes arg = {key, HEIGHT};
    return insert(s, "DELETE FROM best_height WHERE h>?1", &arg, 1);
}

int xsl_store_utxo(void *ctx, const XslOutPoint *op, XslUtxo *out)
{
    XslStore *s = ctx;
    uint8_t key[KEY], data[VALUE];
    encode_key(key, op);
    const Bytes arg = {key, KEY};
    sqlite3_stmt *q = query(s, "SELECT v FROM utxo WHERE k=?1", &arg, 1);
    int step = q ? sqlite3_step(q) : SQLITE_ERROR, result = -1;
    if (step == SQLITE_DONE) result = 0;
    if (step == SQLITE_ROW && blob(q, 0, data, VALUE) && data[32] <= 1) {
        XslUtxo u = {0};
        u.point = *op;
        memcpy(u.output.creating_txid, data, 32);
        u.coinbase = data[32];
        u.output.address_version = data[33];
        memcpy(u.output.address_hash, data + 34, 32);
        for (size_t i = 0; i < 8; ++i) u.output.amount |= (uint64_t)data[66+i] << (8*i);
        *out = u;
        result = 1;
    }
    if (result == -1) s->lookup_failed = 1;
    sqlite3_finalize(q);
    return result;
}

static int block_insert(XslStore *s, const XslIndexedHeader *h, const uint8_t *body, size_t n, int side)
{
    uint8_t height[HEIGHT], data[STORED_HEADER];
    encode_be(height, HEIGHT, h->height);
    xsl_header_encode(&h->header, data);
    memcpy(data + XSL_HEADER_SIZE, h->chain_work, 32);
    const Bytes args[] = {{ height, HEIGHT }, { h->id, 32 },
                          { data, STORED_HEADER }, { body, (int)n }};
    return insert(s, side ? "INSERT INTO side VALUES(?1,?2,?3,?4)"
                          : "INSERT INTO active VALUES(?1,?2,?3,?4)", args, 4);
}

static XslStoreStatus finish(XslStore *s, XslStoreStatus status)
{
    if (status == XSL_STORE_OK) {
        if (exec_sql(s, "COMMIT")) return XSL_STORE_OK;
        status = XSL_STORE_IO;
    }
    if (!sqlite3_get_autocommit(s->db) && !exec_sql(s, "ROLLBACK")) return XSL_STORE_IO;
    return status;
}

XslStoreStatus xsl_store_prune_configure(XslStore *s, uint64_t keep)
{
    if (!s || !exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslIndexedHeader tip;
    int indexed;
    if (!txindex_setting(s, &indexed) || !xsl_store_tip(s, &tip))
        return finish(s, XSL_STORE_IO);
    if (indexed && keep) return finish(s, XSL_STORE_PRUNED);
    uint8_t limit[HEIGHT];
    encode_be(limit, HEIGHT, keep);
    const Bytes arg = {limit, HEIGHT};
    int ok = insert(s, "UPDATE prune_state SET keep=?1 WHERE id=0", &arg, 1) &&
             prune_retained(s, tip.height, 1);
    return finish(s, ok ? XSL_STORE_OK : XSL_STORE_IO);
}

int xsl_store_spent_prevout(XslStore *s, const XslHash id, const XslOutPoint *point, XslOutput *out)
{
    uint8_t key[KEY], data[VALUE];
    encode_key(key, point);
    const Bytes args[] = {{id, XSL_HASH_SIZE}, {key, KEY}};
    sqlite3_stmt *q = query(s, "SELECT undo.v FROM undo JOIN active ON active.h=undo.h "
                              "WHERE active.id=?1 AND undo.k=?2 AND undo.v IS NOT NULL", args, 2);
    int step = q ? sqlite3_step(q) : SQLITE_ERROR;
    int result = step == SQLITE_DONE ? 0 : -1;
    XslUtxo coin;
    if (step == SQLITE_ROW && blob(q, 0, data, VALUE) && decode_value(data, point, &coin)) {
        XslOutput value = {.amount = coin.output.amount, .version = coin.output.address_version};
        memcpy(value.address, coin.output.address_hash, XSL_HASH_SIZE);
        *out = value;
        result = 1;
    }
    sqlite3_finalize(q);
    return result;
}

int xsl_store_utxo_count(XslStore *s, uint64_t *out)
{
    sqlite3_stmt *q = query(s, "SELECT count(*) FROM utxo", NULL, 0);
    int ok = q && sqlite3_step(q) == SQLITE_ROW;
    if (ok) *out = (uint64_t)sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    return ok;
}

int xsl_store_utxo_analytics_bounded(XslStore *s, const uint8_t *expected_tip,
                                    int (*cancel)(void *), void *ctx, XslStoreUtxoAnalytics *out)
{
    if (!s || !out || (cancel && cancel(ctx)) || !xsl_store_read_begin(s)) return 0;
    if (cancel) sqlite3_progress_handler(s->db, 1024, cancel, ctx);
    XslIndexedHeader tip, best;
    XslUtxoAnalyticsScan scan = {0};
    XslStoreUtxoAnalytics result;
    uint64_t expected, decoded = 0;
    int ok = xsl_store_tip(s, &tip) &&
             (!expected_tip || (!memcmp(expected_tip, tip.id, XSL_HASH_SIZE) &&
                xsl_store_best_header(s, &best, NULL) && tip.height >= best.height)) &&
             xsl_store_utxo_count(s, &expected);
    sqlite3_stmt *q = NULL;
    if (ok) ok = sqlite3_prepare_v2(s->db,
        "SELECT a.k,u.v FROM addr_utxo a LEFT JOIN utxo u ON u.k=substr(a.k,33,16)"
        " ORDER BY a.k", -1, &q, NULL) == SQLITE_OK;
    int step = SQLITE_DONE;
    while (ok && (step = sqlite3_step(q)) == SQLITE_ROW) {
        uint8_t index[XSL_HASH_SIZE + KEY], value[VALUE];
        XslOutPoint op;
        XslUtxo coin;
        if (!blob(q, 0, index, sizeof index) || !blob(q, 1, value, VALUE) || decoded == expected) {
            ok = 0;
            break;
        }
        decode_key(index + XSL_HASH_SIZE, &op);
        if (!decode_value(value, &op, &coin) || memcmp(index, coin.output.address_hash, XSL_HASH_SIZE) ||
            !xsl_utxo_analytics_add(&scan, &coin)) {
            ok = 0;
            break;
        }
        ++decoded;
    }
    if (ok) ok = step == SQLITE_DONE && decoded == expected &&
                 xsl_utxo_analytics_finish(&scan, &result.summary);
    sqlite3_finalize(q);
    if (cancel) sqlite3_progress_handler(s->db, 0, NULL, NULL);
    if (!xsl_store_read_end(s) || !ok || (cancel && cancel(ctx))) return 0;
    result.height = tip.height;
    memcpy(result.tip, tip.id, sizeof result.tip);
    *out = result;
    return 1;
}

int xsl_store_utxo_analytics(XslStore *s, XslStoreUtxoAnalytics *out)
{
    return xsl_store_utxo_analytics_bounded(s, NULL, NULL, NULL, out);
}

int xsl_store_miner_dominance_bounded(XslStore *s, const uint8_t *expected_tip,
                                     int (*cancel)(void *), void *ctx, XslStoreMinerDominance *out)
{
    if (!s || !out || (cancel && cancel(ctx)) || !xsl_store_read_begin(s)) return 0;
    if (cancel) sqlite3_progress_handler(s->db, 1024, cancel, ctx);
    XslIndexedHeader tip;
    uint64_t first;
    int ok = xsl_store_tip(s, &tip) && (!expected_tip || !memcmp(tip.id, expected_tip, XSL_HASH_SIZE)) &&
             xsl_store_pruned_below(s, &first);
    uint8_t low[HEIGHT];
    if (ok) encode_be(low, HEIGHT, first ? first : 1);
    const Bytes bound = {low, HEIGHT};
    /* Only a small prefix of each body's first coinbase reaches the caller.
     * Descending primary-key range; no full body parsing or side lookups. */
    sqlite3_stmt *q = ok ? query(s,
        "SELECT h,substr(body,?2,?3) FROM active WHERE h>=?1 AND length(body)>0"
        " ORDER BY h DESC LIMIT ?4", &bound, 1) : NULL;
    ok = q && sqlite3_bind_int(q, 2, XSL_HEADER_SIZE + 1) == SQLITE_OK &&
         sqlite3_bind_int(q, 3, XSL_COINBASE_PAYOUT_PREFIX_MAX) == SQLITE_OK &&
         sqlite3_bind_int(q, 4, XSL_DOMINANCE_WINDOW) == SQLITE_OK;
    XslBlockMiner blocks[XSL_DOMINANCE_WINDOW];
    size_t n = 0;
    int step = SQLITE_DONE;
    while (ok && (step = sqlite3_step(q)) == SQLITE_ROW) {
        uint8_t key[HEIGHT];
        XslOutput payout;
        if (n == XSL_DOMINANCE_WINDOW || !blob(q, 0, key, HEIGHT)) { ok = 0; break; }
        uint64_t height = decode_be(key, HEIGHT);
        const uint8_t *prefix = sqlite3_column_blob(q, 1);
        size_t size = (size_t)sqlite3_column_bytes(q, 1);
        if (height > tip.height || !prefix ||
            xsl_coinbase_payout_prefix(prefix, size, height, &payout) != XSL_WIRE_OK) {
            ok = 0;
            break;
        }
        blocks[n].height = height;
        blocks[n].version = payout.version;
        memcpy(blocks[n++].hash, payout.address, XSL_HASH_SIZE);
    }
    XslStoreMinerDominance result;
    if (ok) ok = step == SQLITE_DONE && xsl_miner_dominance(blocks, n, &result.summary);
    sqlite3_finalize(q);
    if (cancel) sqlite3_progress_handler(s->db, 0, NULL, NULL);
    if (!xsl_store_read_end(s) || !ok || (cancel && cancel(ctx))) return 0;
    result.height = tip.height;
    memcpy(result.tip, tip.id, XSL_HASH_SIZE);
    *out = result;
    return 1;
}

int xsl_store_miner_dominance(XslStore *s, XslStoreMinerDominance *out)
{
    return xsl_store_miner_dominance_bounded(s, NULL, NULL, NULL, out);
}

int xsl_store_has_txindex(const XslStore *s)
{
    return s->txindex_enabled;
}

int xsl_store_read_begin(XslStore *s)
{
    return exec_sql(s, "BEGIN");
}

int xsl_store_tip_guard_begin(XslStore *s)
{
    return exec_sql(s, "BEGIN IMMEDIATE");
}

int xsl_store_read_end(XslStore *s)
{
    return finish(s, XSL_STORE_OK) == XSL_STORE_OK;
}

static XslStoreStatus check_retained_active_in_tx(XslStore *s)
{
    uint64_t keep, below;
    XslIndexedHeader tip;
    XslStoreStatus status = XSL_STORE_IO;
    if (!retention_read(s, &keep, &below) || !xsl_store_tip(s, &tip)) goto done;
    /* Disconnects may leave the tip immediately below the first retained height. */
    if (below && below - 1 > tip.height) { status = XSL_STORE_FORMAT; goto done; }
    sqlite3_stmt *q = query(s, "SELECT h,id,header,length(body) FROM active ORDER BY h",
                            NULL, 0);
    if (!q) goto done;
    uint64_t expected = 0;
    int step, reached = 0;
    XslHash previous_id = {0}, previous_work = {0}, work = {0};
    uint32_t work_bits = 0; /* Zero is not a valid compact target. */
    while ((step = sqlite3_step(q)) == SQLITE_ROW) {
        XslIndexedHeader row;
        sqlite3_int64 length = sqlite3_column_int64(q, 3);
        if (reached || !header_row(q, &row) || row.height != expected ||
            (expected >= below &&
             (length <= XSL_HEADER_SIZE || length > XSL_MAX_BLOCK_BYTES))) break;
        if (expected != 0) {
            if (row.header.version != 1 || memcmp(row.header.prev_hash, previous_id, XSL_HASH_SIZE)) break;
            if (row.header.target_bits != work_bits) {
                if (!xsl_work_from_bits(row.header.target_bits, work)) break;
                work_bits = row.header.target_bits;
            }
            if (!work_bits) break;
            xsl_add_chain_work(previous_work, work, previous_work);
            if (memcmp(row.chain_work, previous_work, XSL_HASH_SIZE)) break;
        } else {
            /* Open already checked the selected network's genesis and work. */
            memcpy(previous_work, row.chain_work, XSL_HASH_SIZE);
        }
        memcpy(previous_id, row.id, XSL_HASH_SIZE);
        if (expected == tip.height) reached = 1;
        else ++expected;
    }
    if (step == SQLITE_DONE) status = reached ? XSL_STORE_OK : XSL_STORE_FORMAT;
    else if (step == SQLITE_ROW) status = XSL_STORE_FORMAT;
    sqlite3_finalize(q);
done:
    return status;
}

XslStoreStatus xsl_store_check_retained_active(XslStore *s)
{
    if (!s || !xsl_store_read_begin(s)) return XSL_STORE_IO;
    return finish(s, check_retained_active_in_tx(s));
}

static int write_active_tip(XslStore *s, const XslIndexedHeader *tip)
{
    uint8_t height[HEIGHT];
    encode_be(height, HEIGHT, tip->height);
    const Bytes args[] = {{height, HEIGHT}, {tip->id, XSL_HASH_SIZE}};
    return insert(s, "UPDATE active_tip SET h=?1,id=?2 WHERE slot=0", args, 2) &&
           sqlite3_changes(s->db) == 1;
}

static XslStoreStatus check_active_tip(XslStore *s)
{
    sqlite3_stmt *q = query(s, "SELECT 1 FROM active_tip JOIN active USING(h,id) "
                               "WHERE slot=0 AND h=(SELECT max(h) FROM active)", NULL, 0);
    int step = q ? sqlite3_step(q) : SQLITE_ERROR;
    sqlite3_finalize(q);
    if (step == SQLITE_ROW) return XSL_STORE_OK;
    return step == SQLITE_DONE ? XSL_STORE_FORMAT : XSL_STORE_IO;
}

XslStoreStatus xsl_store_open(const char *path, XslNetwork network, XslStore **out)
{
    XslIndexedHeader gen;
    uint8_t body[XSL_GENESIS_SIZE], stored[XSL_GENESIS_SIZE], id[32];
    XslHash seed;
    if (!xsl_genesis_entry(network, &gen) || !xsl_genesis(network, body, seed))
        return XSL_STORE_NETWORK;
    XslStore *s = calloc(1, sizeof *s);
    if (!s) return XSL_STORE_IO;
    s->network = network;
    XslStoreStatus status = XSL_STORE_IO;
    if (sqlite3_open_v2(path, &s->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK ||
        sqlite3_busy_timeout(s->db, 5000) != SQLITE_OK ||
        !exec_sql(s, "PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; BEGIN IMMEDIATE"))
        goto fail;
    sqlite3_stmt *q = query(s, "PRAGMA user_version", NULL, 0);
    int version = q && sqlite3_step(q) == SQLITE_ROW ? sqlite3_column_int(q, 0) : -1;
    sqlite3_finalize(q);
    if (version < 0) goto fail;
    if (version == 0) {
        q = query(s, "SELECT count(*) FROM sqlite_master", NULL, 0);
        if (!q || sqlite3_step(q) != SQLITE_ROW) { sqlite3_finalize(q); goto fail; }
        int empty = sqlite3_column_int(q, 0) == 0;
        sqlite3_finalize(q);
        if (!empty) { status = XSL_STORE_FORMAT; goto fail; }
        if (!exec_sql(s,
            "CREATE TABLE active(h BLOB PRIMARY KEY NOT NULL CHECK(length(h)=8),"
              "id BLOB UNIQUE NOT NULL CHECK(length(id)=32),"
              "header BLOB NOT NULL CHECK(length(header)=117),body BLOB NOT NULL) WITHOUT ROWID;"
            "CREATE TABLE utxo(k BLOB PRIMARY KEY NOT NULL CHECK(length(k)=16),"
              "v BLOB NOT NULL CHECK(length(v)=74)) WITHOUT ROWID;"
            "CREATE TABLE undo(h BLOB NOT NULL REFERENCES active(h) ON DELETE CASCADE,"
              "k BLOB NOT NULL CHECK(length(k)=16),v BLOB CHECK(v IS NULL OR length(v)=74),"
              "PRIMARY KEY(h,k)) WITHOUT ROWID;"
            "PRAGMA user_version=1") || !block_insert(s, &gen, body, sizeof body, 0))
            goto fail;
    } else if (version != 1 && version != 2 && version != 3 && version != 4 && version != 5 && version != 6 && version != 7 && version != 8 && version != 9 && version != 10) {
        status = XSL_STORE_FORMAT;
        goto fail;
    }
    q = query(s, "SELECT id,body FROM active WHERE h=x'0000000000000000'", NULL, 0);
    int found = q && sqlite3_step(q) == SQLITE_ROW && blob(q, 0, id, 32) &&
                blob(q, 1, stored, XSL_GENESIS_SIZE);
    sqlite3_finalize(q);
    if (!found) { status = XSL_STORE_FORMAT; goto fail; }
    if (memcmp(id, gen.id, 32) != 0) { status = XSL_STORE_NETWORK; goto fail; }
    XslIndexedHeader loaded;
    if (memcmp(stored, body, sizeof body) != 0 || header_by_id(s, gen.id, &loaded, ACTIVE_HEADERS) != 1 ||
        loaded.height != 0 || memcmp(loaded.chain_work, gen.chain_work, 32) != 0) {
        status = XSL_STORE_FORMAT;
        goto fail;
    }
    if (version <= 1 && !exec_sql(s,
        "CREATE TABLE side(h BLOB NOT NULL CHECK(length(h)=8),"
          "id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),"
          "header BLOB NOT NULL CHECK(length(header)=117),body BLOB NOT NULL) WITHOUT ROWID;"
        "PRAGMA user_version=2"))
        goto fail;
    if (version <= 2) {
        XslIndexedHeader best;
        if (!exec_sql(s,
            "CREATE TABLE pending_header(h BLOB NOT NULL CHECK(length(h)=8),"
              "id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32),"
              "header BLOB NOT NULL CHECK(length(header)=117)) WITHOUT ROWID;"
            "CREATE INDEX pending_by_height ON pending_header(h);"
            "CREATE TABLE best_height(h BLOB PRIMARY KEY NOT NULL CHECK(length(h)=8),"
              "id BLOB NOT NULL CHECK(length(id)=32)) WITHOUT ROWID;"
            "INSERT INTO best_height SELECT h,id FROM active; PRAGMA user_version=3") ||
            !xsl_store_tip(s, &best))
            goto fail;
        XslIndexedHeader side;
        int side_found = header_get(s, "SELECT h,id,header FROM side"
            " ORDER BY substr(header,86,32) DESC,id LIMIT 1", NULL, 0, &side, NULL);
        if (side_found < 0 || (side_found && memcmp(side.chain_work, best.chain_work, 32) > 0 &&
                               !set_best(s, &side))) goto fail;
    }
    if (version <= 3 && !exec_sql(s,
        "CREATE TABLE invalid_header(id BLOB PRIMARY KEY NOT NULL CHECK(length(id)=32)) WITHOUT ROWID;"
        "CREATE INDEX pending_by_parent ON pending_header(substr(header,2,32));"
        "PRAGMA user_version=4")) goto fail;
    if (version <= 4 && !exec_sql(s,
        "CREATE TABLE peer(addr TEXT PRIMARY KEY NOT NULL CHECK(length(addr) BETWEEN 1 AND 128),"
          "seen INTEGER NOT NULL) WITHOUT ROWID;"
        "CREATE INDEX peer_by_seen ON peer(seen DESC,addr ASC);"
        "PRAGMA user_version=5")) goto fail;
    if (version <= 5 && (!exec_sql(s,
        "CREATE TABLE seen_addr(hash BLOB PRIMARY KEY NOT NULL CHECK(length(hash)=32)) WITHOUT ROWID;"
        "PRAGMA user_version=6") || !backfill_seen_addresses(s))) goto fail;
    if (version <= 6 && !exec_sql(s,
        "CREATE TABLE addr_utxo(k BLOB PRIMARY KEY NOT NULL CHECK(length(k)=48)) WITHOUT ROWID;"
        "INSERT INTO addr_utxo SELECT CAST(substr(v,35,32)||k AS BLOB) FROM utxo;"
        "PRAGMA user_version=7")) goto fail;
    if (version <= 7 && !exec_sql(s,
        "CREATE TABLE tx_index(txid BLOB PRIMARY KEY NOT NULL CHECK(length(txid)=32),"
          "loc BLOB NOT NULL CHECK(length(loc)=12)) WITHOUT ROWID;"
        "CREATE TABLE store_config(key TEXT PRIMARY KEY NOT NULL, value INTEGER NOT NULL);"
        "INSERT INTO store_config(key,value) VALUES('txindex_enabled',0);"
        "PRAGMA user_version=8")) goto fail;
    if (version <= 8 && !exec_sql(s,
        "CREATE TABLE prune_state(id INTEGER PRIMARY KEY CHECK(id=0),"
          "keep BLOB NOT NULL CHECK(length(keep)=8),below BLOB NOT NULL CHECK(length(below)=8));"
        "INSERT INTO prune_state VALUES(0,zeroblob(8),zeroblob(8));"
        "PRAGMA user_version=9")) goto fail;
    if (!exec_sql(s, "CREATE INDEX IF NOT EXISTS side_bodies_by_height ON side(h)"
                     " WHERE length(body)>0")) goto fail;
    uint64_t keep, below;
    if (!txindex_setting(s, &s->txindex_enabled) || !retention_read(s, &keep, &below) ||
        (s->txindex_enabled && (keep || below))) { status = XSL_STORE_FORMAT; goto fail; }
    XslIndexedHeader best;
    if (!xsl_store_best_header(s, &best, NULL)) { status = XSL_STORE_FORMAT; goto fail; }
    if (version <= 9) {
        /* Seed legacy databases only after inspecting their retained history.
           The marker is independent of the active index, not a cascading FK. */
        status = check_retained_active_in_tx(s);
        if (status != XSL_STORE_OK) goto fail;
        status = XSL_STORE_IO;
        if (!exec_sql(s, "CREATE TABLE active_tip(slot INTEGER PRIMARY KEY CHECK(slot=0),"
                         "h BLOB NOT NULL CHECK(length(h)=8),"
                         "id BLOB NOT NULL CHECK(length(id)=32));"
                         "INSERT INTO active_tip SELECT 0,h,id FROM active ORDER BY h DESC LIMIT 1;"
                         "PRAGMA user_version=10")) goto fail;
    }
    status = check_active_tip(s);
    if (status != XSL_STORE_OK) goto fail;
    status = finish(s, XSL_STORE_OK);
    if (status == XSL_STORE_OK) { *out = s; return status; }
fail:
    if (s->db) finish(s, status);
    xsl_store_close(s);
    return status;
}

XslStoreStatus xsl_store_open_readonly(const char *path, XslNetwork net, XslStore **out)
{
    XslIndexedHeader expected;
    if (!path || !out) return XSL_STORE_IO;
    if (!xsl_genesis_entry(net, &expected)) return XSL_STORE_NETWORK;
    XslStore *s = calloc(1, sizeof *s);
    if (!s) return XSL_STORE_IO;
    s->network = net;
    XslStoreStatus status = XSL_STORE_IO;
    if (sqlite3_open_v2(path, &s->db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_busy_timeout(s->db, 100) == SQLITE_OK && xsl_store_read_begin(s)) {
        XslHash genesis;
        int found = xsl_store_active_hash_at(s, 0, genesis);
        if (found == 1 && memcmp(genesis, expected.id, XSL_HASH_SIZE)) status = XSL_STORE_NETWORK;
        else if (found == 1 && check_active_tip(s) == XSL_STORE_OK &&
                 txindex_setting(s, &s->txindex_enabled)) status = XSL_STORE_OK;
        else status = XSL_STORE_FORMAT;
        if (!xsl_store_read_end(s)) status = XSL_STORE_IO;
    }
    if (status == XSL_STORE_OK) *out = s;
    else xsl_store_close(s);
    return status;
}

void xsl_store_close(XslStore *s)
{
    if (s) { sqlite3_close(s->db); free(s); }
}

static int apply_coin(XslStore *s, const uint8_t height[HEIGHT], const XslUtxo *u, int spent)
{
    uint8_t key[KEY], data[VALUE], address_key[48];
    encode_key(key, &u->point);
    encode_value(data, u);
    memcpy(address_key, u->output.address_hash, XSL_HASH_SIZE);
    memcpy(address_key + XSL_HASH_SIZE, key, KEY);
    const Bytes args[] = {{height, HEIGHT}, {key, KEY}, {data, VALUE},
                          {address_key, sizeof address_key}};
    if (spent)
        return insert(s, "INSERT INTO undo VALUES(?1,?2,?3)", args, 3) &&
               insert(s, "DELETE FROM utxo WHERE k=?1 AND v=?2", args + 1, 2) &&
               sqlite3_changes(s->db) == 1 &&
               insert(s, "DELETE FROM addr_utxo WHERE k=?1", args + 3, 1);
    return insert(s, "INSERT INTO undo VALUES(?1,?2,NULL)", args, 2) &&
           insert(s, "INSERT INTO utxo VALUES(?1,?2)", args + 1, 2) &&
           insert(s, "INSERT INTO addr_utxo VALUES(?1)", args + 3, 1);
}

int xsl_store_invalid_header(XslStore *s, const XslHash id)
{
    const Bytes key = {id, 32};
    sqlite3_stmt *q = query(s, "SELECT 1 FROM invalid_header WHERE id=?1", &key, 1);
    if (!q) return -1;
    int step = sqlite3_step(q);
    sqlite3_finalize(q);
    return step == SQLITE_ROW ? 1 : step == SQLITE_DONE ? 0 : -1;
}

static XslStoreStatus header_eligible(XslStore *s, const XslIndexedHeader *h)
{
    int own = xsl_store_invalid_header(s, h->id);
    int parent = xsl_store_invalid_header(s, h->header.prev_hash);
    if (own < 0 || parent < 0) return XSL_STORE_IO;
    return own || parent ? XSL_STORE_INVALID_HEADER : XSL_STORE_OK;
}

static XslStoreStatus exclude_header(XslStore *s, const XslHash id)
{
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslIndexedHeader h;
    /* An already accepted body or genesis must not be displaced by a
     * concurrent retry or manually invalidated. */
    int known = header_by_id(s, id, &h, ACTIVE_HEADERS);
    if (known == 0) known = header_by_id(s, id, &h, SIDE_HEADERS);
    if (known < 0) return finish(s, XSL_STORE_IO);
    if (known > 0) return finish(s, XSL_STORE_FORMAT);
    int root = header_by_id(s, id, &h, PENDING_HEADERS);
    if (root < 0) return finish(s, XSL_STORE_IO);
    int affected = 0;
    if (root) {
        XslHash old;
        int indexed = xsl_store_best_hash_at(s, h.height, old);
        if (indexed < 0) return finish(s, XSL_STORE_IO);
        affected = indexed && memcmp(id, old, 32) == 0;
    }
    const Bytes key = {id, 32};
    const char *classify =
        "WITH RECURSIVE doomed(id) AS (SELECT ?1 UNION"
        " SELECT p.id FROM pending_header p JOIN doomed d ON substr(p.header,2,32)=d.id)"
        " INSERT OR IGNORE INTO invalid_header SELECT id FROM doomed";
    const char *remove =
        "WITH RECURSIVE doomed(id) AS (SELECT ?1 UNION"
        " SELECT p.id FROM pending_header p JOIN doomed d ON substr(p.header,2,32)=d.id)"
        " DELETE FROM pending_header WHERE id IN(SELECT id FROM doomed)";
    if (!insert(s, classify, &key, 1) || !insert(s, remove, &key, 1))
        return finish(s, XSL_STORE_IO);
    if (affected) {
        XslIndexedHeader best;
        /* Rust orders fallback by work, body validation, active tip, height,
         * then hash. This ranking is not normal equal-work tip selection. */
        int found = header_get(s,
            "WITH all_eligible(h,id,header,body) AS ("
            " SELECT h,id,header,1 FROM active UNION ALL SELECT h,id,header,1 FROM side"
            " UNION ALL SELECT h,id,header,0 FROM pending_header),"
            " tip(id) AS (SELECT id FROM active ORDER BY h DESC LIMIT 1)"
            " SELECT h,id,header,body FROM all_eligible ORDER BY substr(header,86,32) DESC,"
            " body DESC,(id=(SELECT id FROM tip)) DESC,h DESC,id DESC LIMIT 1",
            NULL, 0, &best, NULL);
        if (found != 1 || !set_best(s, &best)) return finish(s, XSL_STORE_IO);
    }
    return finish(s, XSL_STORE_OK);
}

static XslStoreStatus finish_body(XslStore *s, const XslHash id, XslStoreStatus status,
                                  int conclusive_failure)
{
    status = finish(s, status);
    if (status == XSL_STORE_BODY && conclusive_failure) {
        XslStoreStatus marked = exclude_header(s, id);
        if (marked != XSL_STORE_OK) return marked;
    }
    return status;
}

static XslStoreStatus stage_extend(XslStore *s, const XslIndexedHeader *h,
                                 const uint8_t *data, size_t len, XslVerifySignature verify,
                                 void *sig_ctx, XslBlockStatus *body_status, int *conclusive)
{
    XslIndexedHeader tip;
    if (!xsl_store_tip(s, &tip)) return XSL_STORE_IO;
    if (tip.height == UINT64_MAX || h->height != tip.height + 1 ||
        memcmp(h->header.prev_hash, tip.id, 32) != 0)
        return XSL_STORE_STALE;
    XslHash id;
    xsl_header_id(&h->header, id);
    if (memcmp(id, h->id, 32) != 0 || memcmp(h->chain_work, tip.chain_work, 32) < 0)
        return XSL_STORE_FORMAT;

    s->lookup_failed = 0;
    XslBlockDelta *delta = NULL;
    XslBlockStatus status = xsl_validate_block_body_checked(s->network, data, len, h->id, h->height,
                               xsl_store_utxo, s, verify, sig_ctx, &delta, conclusive);
    if (status != XSL_BLOCK_OK) {
        if (s->lookup_failed) return XSL_STORE_IO;
        if (body_status) *body_status = status;
        return XSL_STORE_BODY;
    }
    uint8_t height[HEIGHT];
    encode_be(height, HEIGHT, h->height);
    size_t spent_count, created_count;
    const XslUtxo *spent = xsl_block_spent(delta, &spent_count);
    const XslUtxo *created = xsl_block_created(delta, &created_count);
    const Bytes id_arg = {h->id, 32};
    int ok = block_insert(s, h, data, len, 0) &&
             insert(s, "DELETE FROM side WHERE id=?1", &id_arg, 1);
    int indexed;
    if (ok) ok = txindex_setting(s, &indexed) && (!indexed || index_block(s, h->height, data, len));
    for (size_t i = 0; ok && i < spent_count; ++i) ok = apply_coin(s, height, spent + i, 1);
    for (size_t i = 0; ok && i < created_count; ++i) {
        ok = apply_coin(s, height, created + i, 0);
        if (ok) {
            const Bytes address = {created[i].output.address_hash, XSL_HASH_SIZE};
            ok = insert(s, "INSERT OR IGNORE INTO seen_addr(hash) VALUES(?1)", &address, 1);
        }
    }
    xsl_block_delta_free(delta);
    return ok && write_active_tip(s, h) ? XSL_STORE_OK : XSL_STORE_IO;
}

static XslStoreStatus stage_disconnect(XslStore *s, const XslHash expected)
{
    XslIndexedHeader tip, parent;
    if (!xsl_store_tip(s, &tip)) return XSL_STORE_IO;
    if (!tip.height || memcmp(tip.id, expected, 32) != 0)
        return XSL_STORE_STALE;
    uint64_t below;
    if (!xsl_store_pruned_below(s, &below)) return XSL_STORE_IO;
    if (tip.height < below) return XSL_STORE_PRUNED;
    if (header_by_id(s, tip.header.prev_hash, &parent, ACTIVE_HEADERS) != 1 || parent.height != tip.height - 1)
        return XSL_STORE_FORMAT;
    uint8_t h[HEIGHT];
    encode_be(h, HEIGHT, tip.height);
    const Bytes height = {h, HEIGHT};
    sqlite3_stmt *q = query(s, "SELECT count(*) FROM undo WHERE h=?1 AND v IS NULL", &height, 1);
    int n = q && sqlite3_step(q) == SQLITE_ROW ? sqlite3_column_int(q, 0) : -1;
    sqlite3_finalize(q);
    if (n < 0) return XSL_STORE_IO;
    /* A zero-output block is impossible, so no creation entries is corruption. */
    if (n == 0) return XSL_STORE_FORMAT;
    int indexed;
    int ok = txindex_setting(s, &indexed) &&
             insert(s, "INSERT INTO side SELECT h,id,header,body FROM active WHERE h=?1", &height, 1) &&
             sqlite3_changes(s->db) == 1 &&
             (!indexed || insert(s, "DELETE FROM tx_index WHERE substr(loc,1,8)=?1", &height, 1)) &&
             insert(s, "DELETE FROM addr_utxo WHERE substr(k,33,16) IN"
                       " (SELECT k FROM undo WHERE h=?1 AND v IS NULL)", &height, 1) &&
             insert(s, "DELETE FROM utxo WHERE k IN(SELECT k FROM undo WHERE h=?1 AND v IS NULL)",
                    &height, 1) && sqlite3_changes(s->db) == n &&
             insert(s, "INSERT INTO utxo SELECT k,v FROM undo WHERE h=?1 AND v IS NOT NULL", &height, 1) &&
             insert(s, "INSERT OR IGNORE INTO addr_utxo"
                       " SELECT CAST(substr(v,35,32)||k AS BLOB) FROM undo"
                       " WHERE h=?1 AND v IS NOT NULL", &height, 1) &&
             insert(s, "DELETE FROM active WHERE h=?1", &height, 1) && sqlite3_changes(s->db) == 1 &&
             write_active_tip(s, &parent);
    return ok ? XSL_STORE_OK : XSL_STORE_IO;
}

XslStoreStatus xsl_store_add_header(XslStore *s, const XslIndexedHeader *h, int *became_best)
{
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslStoreStatus eligible = header_eligible(s, h);
    if (eligible != XSL_STORE_OK) return finish(s, eligible);
    XslIndexedHeader parent, best;
    int existing = any_header(s, h->id, &parent);
    if (existing < 0) return finish(s, XSL_STORE_IO);
    if (existing > 0) return finish(s, XSL_STORE_DUPLICATE);
    int found = any_header(s, h->header.prev_hash, &parent);
    if (found < 0) return finish(s, XSL_STORE_IO);
    if (!found) return finish(s, XSL_STORE_STALE);
    XslHash id;
    xsl_header_id(&h->header, id);
    if (memcmp(id, h->id, 32) || parent.height == UINT64_MAX || h->height != parent.height + 1 ||
        memcmp(h->chain_work, parent.chain_work, 32) < 0)
        return finish(s, XSL_STORE_FORMAT);
    if (!xsl_store_best_header(s, &best, NULL)) return finish(s, XSL_STORE_IO);
    uint8_t key[HEIGHT], data[STORED_HEADER];
    encode_be(key, HEIGHT, h->height);
    xsl_header_encode(&h->header, data);
    memcpy(data + XSL_HEADER_SIZE, h->chain_work, 32);
    const Bytes args[] = {{key, HEIGHT}, {h->id, 32}, {data, STORED_HEADER}};
    int wins = memcmp(h->chain_work, best.chain_work, 32) > 0;
    int ok = insert(s, "INSERT INTO pending_header VALUES(?1,?2,?3)", args, 3) &&
             (!wins || set_best(s, h));
    XslStoreStatus result = finish(s, ok ? XSL_STORE_OK : XSL_STORE_IO);
    if (result == XSL_STORE_OK && became_best) *became_best = wins;
    return result;
}

static XslStoreStatus promote_body(XslStore *s, const XslIndexedHeader *h,
                                   XslStoreStatus status, int advance)
{
    if (status != XSL_STORE_OK) return status;
    XslIndexedHeader best;
    int body;
    if (!xsl_store_best_header(s, &best, &body)) return XSL_STORE_IO;
    int cmp = memcmp(h->chain_work, best.chain_work, 32);
    const Bytes arg = {h->id, 32};
    if (!insert(s, "DELETE FROM pending_header WHERE id=?1", &arg, 1) ||
        ((cmp > 0 || (cmp == 0 && !body)) && !set_best(s, h)) ||
        (advance && !prune_retained(s, h->height, 0)))
        return XSL_STORE_IO;
    return XSL_STORE_OK;
}

static XslStoreStatus connect_block(XslStore *s, const XslIndexedHeader *h,
                                    const uint8_t *data, size_t len, XslVerifySignature verify,
                                    void *ctx, XslBlockStatus *body_status, int require_synced)
{
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslStoreStatus eligible = header_eligible(s, h);
    if (eligible != XSL_STORE_OK) return finish(s, eligible);
    XslIndexedHeader tip;
    if (!xsl_store_tip(s, &tip)) return finish(s, XSL_STORE_IO);
    if (require_synced) {
        XslIndexedHeader best;
        if (!xsl_store_best_header(s, &best, NULL)) return finish(s, XSL_STORE_IO);
        if (memcmp(tip.id, best.id, XSL_HASH_SIZE) != 0) return finish(s, XSL_STORE_STALE);
    }
    if (memcmp(h->chain_work, tip.chain_work, 32) <= 0) return finish(s, XSL_STORE_STALE);
    int conclusive = 0;
    XslStoreStatus status = stage_extend(s, h, data, len, verify, ctx, body_status, &conclusive);
    return finish_body(s, h->id, promote_body(s, h, status, 1), conclusive);
}

XslStoreStatus xsl_store_connect(XslStore *s, const XslIndexedHeader *h,
                                 const uint8_t *data, size_t len, XslVerifySignature verify,
                                 void *ctx, XslBlockStatus *body_status)
{
    return connect_block(s, h, data, len, verify, ctx, body_status, 0);
}

XslStoreStatus xsl_store_connect_mined(XslStore *s, const XslIndexedHeader *h,
                                      const uint8_t *data, size_t len, XslVerifySignature verify,
                                      void *ctx, XslBlockStatus *body_status)
{
    return connect_block(s, h, data, len, verify, ctx, body_status, 1);
}

XslStoreStatus xsl_store_disconnect(XslStore *s, const XslHash expected)
{
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    return finish(s, stage_disconnect(s, expected));
}

/* A savepoint lets us use the same UTXO view and undo primitive to validate a
 * losing branch without ever making it visible. Only side header ids are kept
 * in memory; replay uses one fixed-size body buffer. */
typedef struct {
    XslHash *ids;
    size_t len, cap;
    uint64_t fork_height;
} Branch;

static XslStoreStatus branch_from(XslStore *s, const XslIndexedHeader *candidate, Branch *path)
{
    XslHash next;
    memcpy(next, candidate->header.prev_hash, 32);
    uint64_t height = candidate->height;
    while (height) {
        XslIndexedHeader h;
        int found = header_by_id(s, next, &h, ACTIVE_HEADERS);
        if (found < 0) return XSL_STORE_IO;
        if (found) {
            if (h.height != height - 1) return XSL_STORE_FORMAT;
            path->fork_height = h.height;
            return XSL_STORE_OK;
        }
        found = header_by_id(s, next, &h, SIDE_HEADERS);
        if (found < 0) return XSL_STORE_IO;
        if (!found) return XSL_STORE_STALE;
        if (h.height != height - 1 || h.height == 0) return XSL_STORE_FORMAT;
        if (path->len == path->cap) {
            if (path->cap > SIZE_MAX / sizeof *path->ids / 2) return XSL_STORE_IO;
            size_t cap = path->cap ? path->cap * 2 : 8;
            void *new_ids = realloc(path->ids, cap * sizeof *path->ids);
            if (!new_ids) return XSL_STORE_IO;
            path->ids = new_ids;
            path->cap = cap;
        }
        memcpy(path->ids[path->len++], h.id, 32);
        memcpy(next, h.header.prev_hash, 32);
        height = h.height;
    }
    return XSL_STORE_FORMAT;
}

static XslStoreStatus replay_side(XslStore *s, const XslHash id, uint8_t *data,
                                  XslVerifySignature verify, void *ctx, XslBlockStatus *why)
{
    XslIndexedHeader h;
    if (header_by_id(s, id, &h, SIDE_HEADERS) != 1) return XSL_STORE_FORMAT;
    const Bytes arg = {id, 32};
    sqlite3_stmt *q = query(s, "SELECT body FROM side WHERE id=?1", &arg, 1);
    if (!q) return XSL_STORE_IO;
    int present = sqlite3_step(q) == SQLITE_ROW;
    int len = present ? sqlite3_column_bytes(q, 0) : 0;
    int ok = len > 0 && len <= XSL_MAX_BLOCK_BYTES && blob(q, 0, data, len);
    sqlite3_finalize(q);
    if (!ok) return XSL_STORE_FORMAT;
    return stage_extend(s, &h, data, (size_t)len, verify, ctx, why, NULL);
}

XslStoreStatus xsl_store_submit_tracked(XslStore *s, const XslIndexedHeader *h,
                                const uint8_t *data, size_t len, XslVerifySignature verify,
                                void *ctx, XslBlockStatus *body_status, int *became_tip,
                                XslDisconnectedBranch *disconnected, XslPrunedReorg *pruned)
{
    if (disconnected) *disconnected = (XslDisconnectedBranch){0};
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslStoreStatus eligible = header_eligible(s, h);
    if (eligible != XSL_STORE_OK) return finish(s, eligible);
    XslIndexedHeader tip, known;
    if (!xsl_store_tip(s, &tip)) return finish(s, XSL_STORE_IO);
    int found = header_by_id(s, h->id, &known, ACTIVE_HEADERS);
    if (found == 0) found = header_by_id(s, h->id, &known, SIDE_HEADERS);
    if (found < 0) return finish(s, XSL_STORE_IO);
    if (found > 0) return finish(s, XSL_STORE_DUPLICATE);
    int conclusive = 0;
    int wins = memcmp(h->chain_work, tip.chain_work, 32) > 0;
    if (wins && memcmp(h->header.prev_hash, tip.id, 32) == 0) {
        XslStoreStatus status = stage_extend(s, h, data, len, verify, ctx, body_status, &conclusive);
        status = finish_body(s, h->id, promote_body(s, h, status, 1), conclusive);
        if (status == XSL_STORE_OK && became_tip) *became_tip = 1;
        return status;
    }
    XslIndexedHeader previous = tip;
    Branch branch = {0};
    XslStoreStatus status = branch_from(s, h, &branch);
    if (status != XSL_STORE_OK) { free(branch.ids); return finish(s, status); }
    uint64_t below;
    if (!xsl_store_pruned_below(s, &below)) { free(branch.ids); return finish(s, XSL_STORE_IO); }
    if (tip.height > branch.fork_height && branch.fork_height + 1 < below) {
        if (pruned) *pruned = (XslPrunedReorg){branch.fork_height, below};
        free(branch.ids);
        return finish(s, XSL_STORE_PRUNED);
    }
    uint8_t *buffer = branch.len ? malloc(XSL_MAX_BLOCK_BYTES) : NULL;
    if ((branch.len && !buffer) || !exec_sql(s, "SAVEPOINT candidate")) {
        status = XSL_STORE_IO;
        goto done;
    }
    while (tip.height > branch.fork_height) {
        status = stage_disconnect(s, tip.id);
        if (status != XSL_STORE_OK) goto done;
        if (!xsl_store_tip(s, &tip)) { status = XSL_STORE_IO; goto done; }
    }
    for (size_t i = branch.len; i > 0; --i) {
        status = replay_side(s, branch.ids[i - 1], buffer, verify, ctx, body_status);
        if (status != XSL_STORE_OK) goto done;
    }
    status = stage_extend(s, h, data, len, verify, ctx, body_status, &conclusive);
    if (status == XSL_STORE_OK) {
        if ((!wins && !exec_sql(s, "ROLLBACK TO candidate")) ||
            !exec_sql(s, "RELEASE candidate") ||
            (!wins && !block_insert(s, h, data, len, 1)))
            status = XSL_STORE_IO;
    }
done:
    free(buffer);
    free(branch.ids);
    if (status == XSL_STORE_PRUNED && pruned)
        *pruned = (XslPrunedReorg){branch.fork_height, below};
    status = finish_body(s, h->id, promote_body(s, h, status, wins), conclusive);
    if (status == XSL_STORE_OK && wins && disconnected && previous.height > branch.fork_height)
        *disconnected = (XslDisconnectedBranch){previous, branch.fork_height};
    if (status == XSL_STORE_OK && became_tip) *became_tip = wins;
    return status;
}

XslStoreStatus xsl_store_submit(XslStore *s, const XslIndexedHeader *h, const uint8_t *data,
                                size_t len, XslVerifySignature verify, void *ctx,
                                XslBlockStatus *body_status, int *became_tip)
{
    return xsl_store_submit_tracked(s, h, data, len, verify, ctx, body_status, became_tip, NULL, NULL);
}
