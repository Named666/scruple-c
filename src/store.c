#include "store.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

struct XslStore { sqlite3 *db; XslNetwork network; int lookup_failed; };

enum { HEIGHT = 8, KEY = 16, VALUE = 74, STORED_HEADER = 117 };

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

static int exec_sql(XslStore *s, const char *sql)
{
    return sqlite3_exec(s->db, sql, NULL, NULL, NULL) == SQLITE_OK;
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

static int header_get(XslStore *s, const char *sql, const Bytes *args, int count,
                      XslIndexedHeader *out)
{
    sqlite3_stmt *q = query(s, sql, args, count);
    if (!q) return -1;
    XslIndexedHeader h;
    uint8_t height[HEIGHT], data[STORED_HEADER];
    int result = -1, step = sqlite3_step(q);
    if (step == SQLITE_DONE) result = 0;
    if (step == SQLITE_ROW && blob(q, 0, height, HEIGHT) && blob(q, 1, h.id, 32) &&
        blob(q, 2, data, STORED_HEADER) &&
        xsl_header_decode(data, XSL_HEADER_SIZE, &h.header) == XSL_WIRE_OK) {
        XslHash id;
        xsl_header_id(&h.header, id);
        if (memcmp(h.id, id, 32) == 0) {
            h.height = decode_be(height, HEIGHT);
            memcpy(h.chain_work, data + XSL_HEADER_SIZE, 32);
            *out = h;
            result = 1;
        }
    }
    sqlite3_finalize(q);
    return result;
}

int xsl_store_header(void *ctx, const XslHash id, XslIndexedHeader *out)
{
    const Bytes key = {id, 32};
    return header_get(ctx, "SELECT h,id,header FROM active WHERE id=?1", &key, 1, out) == 1;
}

int xsl_store_tip(XslStore *s, XslIndexedHeader *out)
{
    return header_get(s, "SELECT h,id,header FROM active ORDER BY h DESC LIMIT 1", NULL, 0, out) == 1;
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

static int active_insert(XslStore *s, const XslIndexedHeader *h, const uint8_t *body, size_t n)
{
    uint8_t height[HEIGHT], data[STORED_HEADER];
    encode_be(height, HEIGHT, h->height);
    xsl_header_encode(&h->header, data);
    memcpy(data + XSL_HEADER_SIZE, h->chain_work, 32);
    const Bytes args[] = {{ height, HEIGHT }, { h->id, 32 },
                          { data, STORED_HEADER }, { body, (int)n }};
    return insert(s, "INSERT INTO active VALUES(?1,?2,?3,?4)", args, 4);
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
            "PRAGMA user_version=1") || !active_insert(s, &gen, body, sizeof body))
            goto fail;
    } else if (version != 1) {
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
    if (memcmp(stored, body, sizeof body) != 0 || !xsl_store_header(s, gen.id, &loaded) ||
        loaded.height != 0 || memcmp(loaded.chain_work, gen.chain_work, 32) != 0) {
        status = XSL_STORE_FORMAT;
        goto fail;
    }
    status = finish(s, XSL_STORE_OK);
    if (status == XSL_STORE_OK) { *out = s; return status; }
fail:
    if (s->db) finish(s, status);
    xsl_store_close(s);
    return status;
}

void xsl_store_close(XslStore *s)
{
    if (s) { sqlite3_close(s->db); free(s); }
}

static int apply_coin(XslStore *s, const uint8_t height[HEIGHT], const XslUtxo *u, int spent)
{
    uint8_t key[KEY], data[VALUE];
    encode_key(key, &u->point);
    encode_value(data, u);
    const Bytes args[] = {{height, HEIGHT}, {key, KEY}, {data, VALUE}};
    if (spent)
        return insert(s, "INSERT INTO undo VALUES(?1,?2,?3)", args, 3) &&
               insert(s, "DELETE FROM utxo WHERE k=?1 AND v=?2", args + 1, 2) &&
               sqlite3_changes(s->db) == 1;
    return insert(s, "INSERT INTO undo VALUES(?1,?2,NULL)", args, 2) &&
           insert(s, "INSERT INTO utxo VALUES(?1,?2)", args + 1, 2);
}

XslStoreStatus xsl_store_connect(XslStore *s, const XslIndexedHeader *h,
                                 const uint8_t *data, size_t len, XslVerifySignature verify,
                                 void *sig_ctx, XslBlockStatus *body_status)
{
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslIndexedHeader tip;
    if (!xsl_store_tip(s, &tip)) return finish(s, XSL_STORE_IO);
    if (tip.height == UINT64_MAX || h->height != tip.height + 1 ||
        memcmp(h->header.prev_hash, tip.id, 32) != 0)
        return finish(s, XSL_STORE_STALE);
    XslHash id;
    xsl_header_id(&h->header, id);
    if (memcmp(id, h->id, 32) != 0 || memcmp(h->chain_work, tip.chain_work, 32) <= 0)
        return finish(s, XSL_STORE_FORMAT);

    s->lookup_failed = 0;
    XslBlockDelta *delta = NULL;
    XslBlockStatus status = xsl_validate_block_body(s->network, data, len, h->id, h->height,
                                                    xsl_store_utxo, s, verify, sig_ctx, &delta);
    if (status != XSL_BLOCK_OK) {
        if (s->lookup_failed) return finish(s, XSL_STORE_IO);
        if (body_status) *body_status = status;
        return finish(s, XSL_STORE_BODY);
    }
    uint8_t height[HEIGHT];
    encode_be(height, HEIGHT, h->height);
    size_t spent_count, created_count;
    const XslUtxo *spent = xsl_block_spent(delta, &spent_count);
    const XslUtxo *created = xsl_block_created(delta, &created_count);
    int ok = active_insert(s, h, data, len);
    for (size_t i = 0; ok && i < spent_count; ++i) ok = apply_coin(s, height, spent + i, 1);
    for (size_t i = 0; ok && i < created_count; ++i) ok = apply_coin(s, height, created + i, 0);
    xsl_block_delta_free(delta);
    return finish(s, ok ? XSL_STORE_OK : XSL_STORE_IO);
}

XslStoreStatus xsl_store_disconnect(XslStore *s, const XslHash expected)
{
    if (!exec_sql(s, "BEGIN IMMEDIATE")) return XSL_STORE_IO;
    XslIndexedHeader tip, parent;
    if (!xsl_store_tip(s, &tip)) return finish(s, XSL_STORE_IO);
    if (!tip.height || memcmp(tip.id, expected, 32) != 0)
        return finish(s, XSL_STORE_STALE);
    if (!xsl_store_header(s, tip.header.prev_hash, &parent) || parent.height != tip.height - 1)
        return finish(s, XSL_STORE_FORMAT);
    uint8_t h[HEIGHT];
    encode_be(h, HEIGHT, tip.height);
    const Bytes height = {h, HEIGHT};
    sqlite3_stmt *q = query(s, "SELECT count(*) FROM undo WHERE h=?1 AND v IS NULL", &height, 1);
    int n = q && sqlite3_step(q) == SQLITE_ROW ? sqlite3_column_int(q, 0) : -1;
    sqlite3_finalize(q);
    if (n < 0) return finish(s, XSL_STORE_IO);
    /* A zero-output block is impossible, so no creation entries is corruption. */
    if (n == 0) return finish(s, XSL_STORE_FORMAT);
    int ok = insert(s, "DELETE FROM utxo WHERE k IN(SELECT k FROM undo WHERE h=?1 AND v IS NULL)",
                    &height, 1) && sqlite3_changes(s->db) == n &&
             insert(s, "INSERT INTO utxo SELECT k,v FROM undo WHERE h=?1 AND v IS NOT NULL", &height, 1) &&
             insert(s, "DELETE FROM active WHERE h=?1", &height, 1) && sqlite3_changes(s->db) == 1;
    return finish(s, ok ? XSL_STORE_OK : XSL_STORE_IO);
}
