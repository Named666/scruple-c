#include "rpc_json.h"
#include "json_view.h"
#include <stdint.h>
#include <string.h>

typedef struct { const unsigned char *p, *end; } Json;
enum { DEPTH_MAX = 64 };
enum Type { OBJECT, ARRAY, STRING, NUMBER, BOOLEAN, NULL_VALUE };

static void ws(Json *j)
{
    while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r'))
        ++j->p;
}

static int take(Json *j, unsigned char byte)
{
    if (j->p == j->end || *j->p != byte) return 0;
    ++j->p;
    return 1;
}

static int digit(Json *j)
{
    return j->p < j->end && *j->p >= '0' && *j->p <= '9';
}

static int literal(Json *j, const char *s)
{
    size_t n = strlen(s);
    if ((size_t)(j->end - j->p) < n || memcmp(j->p, s, n)) return 0;
    j->p += n;
    return 1;
}

static int hex4(Json *j, uint32_t *out)
{
    uint32_t n = 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (j->p == j->end) return 0;
        unsigned char c = *j->p++;
        if (c >= '0' && c <= '9') n = 16*n + c-'0';
        else if (c >= 'a' && c <= 'f') n = 16*n + 10 + c-'a';
        else if (c >= 'A' && c <= 'F') n = 16*n + 10 + c-'A';
        else return 0;
    }
    *out = n;
    return 1;
}

/* Match ASCII identifiers after unescaping, while validating arbitrary
 * UTF-8 JSON strings without allocating or copying them. */
static int read_string(Json *j, char *out, size_t capacity, size_t *size, int utf8)
{
    if (!take(j, '"')) return 0;
    size_t written = 0;
    while (j->p < j->end) {
        uint32_t c = *j->p++;
        if (c == '"') {
            if (size) *size = written;
            if (capacity) out[written < capacity ? written : capacity - 1] = 0;
            return 1;
        }
        if (c < 0x20) return 0;
        if (c == '\\') {
            if (j->p == j->end) return 0;
            c = *j->p++;
            if (c == 'u') {
                if (!hex4(j, &c)) return 0;
                if (c >= 0xd800 && c <= 0xdbff) {
                    uint32_t lo;
                    if (!literal(j, "\\u") || !hex4(j, &lo) || lo < 0xdc00 || lo > 0xdfff)
                        return 0;
                    c = 0x10000 + ((c - 0xd800) << 10) + lo - 0xdc00;
                } else if (c >= 0xdc00 && c <= 0xdfff) return 0;
            } else if (!strchr("\"\\/bfnrt", (int)c) || !c) return 0;
            else if (c == 'b') c = '\b';
            else if (c == 'f') c = '\f';
            else if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 't') c = '\t';
        } else if (c >= 0x80) {
            unsigned n = c >= 0xc2 && c <= 0xdf ? 1 : c >= 0xe0 && c <= 0xef ? 2 :
                         c >= 0xf0 && c <= 0xf4 ? 3 : 0;
            if (!n || (size_t)(j->end - j->p) < n ||
                (c == 0xe0 && *j->p < 0xa0) || (c == 0xed && *j->p >= 0xa0) ||
                (c == 0xf0 && *j->p < 0x90) || (c == 0xf4 && *j->p >= 0x90))
                return 0;
            c &= (1u << (6 - n)) - 1u;
            while (n--) {
                unsigned char next = *j->p++;
                if ((next & 0xc0) != 0x80) return 0;
                c = (c << 6) | (next & 0x3f);
            }
        }
        if (!utf8) {
            if (written + 1 < capacity) out[written] = c && c < 128 ? (char)c : '\1';
            ++written;
        } else {
            unsigned n = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
            if (written + n < capacity) {
                if (n == 1) out[written] = (char)c;
                else {
                    out[written] = (char)((0xffu << (8 - n)) | (c >> (6 * (n - 1))));
                    for (unsigned k = 1; k < n; ++k)
                        out[written + k] = (char)(0x80 | ((c >> (6 * (n - k - 1))) & 0x3f));
                }
            }
            written += n;
        }
    }
    return 0;
}

static int string_with_size(Json *j, char *out, size_t capacity, size_t *size)
{
    return read_string(j, out, capacity, size, 0);
}

int xsl_json_utf8(XslJsonView view, char *out, size_t capacity, size_t *size)
{
    if (!view.start || (capacity && !out)) return 0;
    Json j = {view.start, view.end};
    size_t len;
    if (!read_string(&j, out, capacity, &len, 1) || j.p != j.end) return 0;
    if (size) *size = len;
    return !out || len < capacity;
}

static int string(Json *j, char *out, size_t capacity)
{
    return string_with_size(j, out, capacity, NULL);
}

static int number(Json *j)
{
    (void)take(j, '-');
    if (!take(j, '0')) {
        if (!digit(j)) return 0;
        do { ++j->p; } while (digit(j));
    }
    if (take(j, '.')) {
        if (!digit(j)) return 0;
        do { ++j->p; } while (digit(j));
    }
    if (take(j, 'e') || take(j, 'E')) {
        if (!take(j, '+')) (void)take(j, '-');
        if (!digit(j)) return 0;
        do { ++j->p; } while (digit(j));
    }
    return 1;
}

static int value(Json *j, unsigned depth, enum Type *type)
{
    if (!depth) return 0;
    ws(j);
    if (j->p == j->end) return 0;
    unsigned char ch = *j->p;
    switch (ch) {
    case '{': case '[': {
        int obj = ch == '{';
        unsigned char end = obj ? '}' : ']';
        *type = obj ? OBJECT : ARRAY;
        ++j->p;
        ws(j);
        if (take(j, end)) return 1;
        do {
            ws(j);
            if (obj) {
                if (!string(j, NULL, 0)) return 0;
                ws(j);
                if (!take(j, ':')) return 0;
            }
            enum Type unused;
            if (!value(j, depth - 1, &unused)) return 0;
            ws(j);
        } while (take(j, ','));
        return take(j, end);
    }
    case '"': *type = STRING; return string(j, NULL, 0);
    case 't': *type = BOOLEAN; return literal(j, "true");
    case 'f': *type = BOOLEAN; return literal(j, "false");
    case 'n': *type = NULL_VALUE; return literal(j, "null");
    default: *type = NUMBER; return number(j);
    }
}

static int uint64_value(const unsigned char *p, const unsigned char *end, uint64_t *out)
{
    uint64_t v = 0;
    if (p == end) return 0;
    for (; p < end; ++p) {
        if (*p < '0' || *p > '9') return 0;
        unsigned d = *p - '0';
        if (v > (UINT64_MAX - d) / 10) return 0;
        v = 10*v + d;
    }
    *out = v;
    return 1;
}

static XslRpcField unsigned_field(enum Type type, const unsigned char *start,
                                   const unsigned char *end, uint64_t *out)
{
    if (type == NULL_VALUE) return XSL_RPC_ABSENT;
    return type == NUMBER && uint64_value(start, end, out) ?
           XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
}

/* Deserialize the option object once. Field types are checked by the selected
 * method, so info still accepts arbitrary object-valued params like Rust. */
static int params_object(Json *j, XslRpcParams *params)
{
    if (!take(j, '{')) return 0;
    ws(j);
    if (take(j, '}')) return 1;
    do {
        ws(j);
        char key[32];
        size_t key_len;
        if (!string_with_size(j, key, sizeof key, &key_len)) return 0;
        if (key_len >= sizeof key || strlen(key) != key_len) key[0] = 0;
        ws(j);
        if (!take(j, ':')) return 0;
        ws(j);
        const unsigned char *start = j->p;
        enum Type type;
        if (!value(j, DEPTH_MAX - 2, &type)) return 0;
        if (!strcmp(key, "height")) {
            params->height_type = unsigned_field(type, start, j->p, &params->height);
        } else if (!strcmp(key, "from_height")) {
            params->from_height_type = unsigned_field(type, start, j->p, &params->from_height);
        } else if (!strcmp(key, "count")) {
            params->count_type = unsigned_field(type, start, j->p, &params->count);
        } else if (!strcmp(key, "hash")) {
            params->hash_type = type == NULL_VALUE ? XSL_RPC_ABSENT :
                                type == STRING ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            if (type == STRING) {
                Json str = {start, j->p};
                if (!string_with_size(&str, params->hash, sizeof params->hash, &params->hash_len))
                    return 0;
            }
        } else if (!strcmp(key, "txid")) {
            params->txid_type = type == STRING ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            if (type == STRING) {
                Json str = {start, j->p};
                if (!string_with_size(&str, params->txid, sizeof params->txid, &params->txid_len))
                    return 0;
            }
        } else if (!strcmp(key, "bump_hex")) {
            params->bump_hex = type == STRING ? (XslRpcText){start, j->p} : (XslRpcText){0};
        } else if (!strcmp(key, "tx_hex")) {
            params->tx_hex = type == STRING ? (XslRpcText){start, j->p} : (XslRpcText){0};
        } else if (!strcmp(key, "blocks")) {
            params->blocks_type = unsigned_field(type, start, j->p, &params->blocks);
        } else if (!strcmp(key, "threads")) {
            params->threads_type = unsigned_field(type, start, j->p, &params->threads);
        } else if (!strcmp(key, "full_mem")) {
            params->full_mem_type = type == NULL_VALUE ? XSL_RPC_ABSENT :
                                    type == BOOLEAN ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            params->full_mem = type == BOOLEAN && *start == 't';
        } else if (!strcmp(key, "include_mempool")) {
            params->include_mempool_type = type == NULL_VALUE ? XSL_RPC_ABSENT :
                                           type == BOOLEAN ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            params->include_mempool = type == BOOLEAN && *start == 't';
        } else if (!strcmp(key, "limit")) {
            params->limit_type = unsigned_field(type, start, j->p, &params->limit);
        } else if (!strcmp(key, "offset")) {
            params->offset_type = unsigned_field(type, start, j->p, &params->offset);
        } else if (!strcmp(key, "addr_hashes")) {
            params->addr_hashes_type = type == NULL_VALUE ? XSL_RPC_ABSENT :
                                       type == ARRAY ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            params->addr_hashes = (XslRpcText){start, j->p};
        } else if (!strcmp(key, "peer")) {
            params->peer_present = 1;
            params->peer = type == STRING ? (XslRpcText){start, j->p} : (XslRpcText){0};
        } else if (!strcmp(key, "address")) {
            params->address = type == STRING ? (XslRpcText){start, j->p} : (XslRpcText){0};
        } else if (!strcmp(key, "block_hex")) {
            params->block_hex = type == STRING ? (XslRpcText){start, j->p} : (XslRpcText){0};
        } else if (!strcmp(key, "fast_fluff")) {
            params->fast_fluff_type = type == NULL_VALUE ? XSL_RPC_ABSENT :
                                     type == BOOLEAN ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            params->fast_fluff = type == BOOLEAN && *start == 't';
        } else if (!strcmp(key, "verbose")) {
            params->verbose_type = type == NULL_VALUE ? XSL_RPC_ABSENT :
                                   type == BOOLEAN ? XSL_RPC_VALID : XSL_RPC_WRONG_TYPE;
            params->verbose = type == BOOLEAN && *start == 't';
        }
        ws(j);
    } while (take(j, ','));
    return take(j, '}');
}

int xsl_rpc_json_string_array(const XslRpcText *array, XslRpcText *out, size_t cap, size_t *total)
{
    Json j = {array->start, array->end};
    *total = 0;
    if (!take(&j, '[')) return 0;
    ws(&j);
    if (take(&j, ']')) return j.p == j.end;
    do {
        ws(&j);
        const unsigned char *start = j.p;
        enum Type type;
        if (!value(&j, DEPTH_MAX - 3, &type)) return 0;
        if (*total < cap)
            out[*total] = type == STRING ? (XslRpcText){start, j.p} : (XslRpcText){0};
        ++*total;
        ws(&j);
    } while (take(&j, ','));
    return take(&j, ']') && j.p == j.end;
}

int xsl_rpc_json_text(const XslRpcText *text, char *out, size_t cap, size_t *len)
{
    if (!text->start) return 0;
    Json str = {text->start, text->end};
    return string_with_size(&str, out, cap, len);
}

XslRpcJson xsl_rpc_json_request(const unsigned char *bytes, size_t size, XslRpcParams *params)
{
    Json j = {bytes, bytes + size};
    *params = (XslRpcParams){0};
    ws(&j);
    if (!take(&j, '{')) return XSL_RPC_JSON_INVALID;
    int method_seen = 0, params_seen = 0, params_ok = 1, nonempty = 0;
    char method[32];
    do {
        char key[10];
        ws(&j);
        if (!string(&j, key, sizeof key)) return XSL_RPC_JSON_INVALID;
        ws(&j);
        if (!take(&j, ':')) return XSL_RPC_JSON_INVALID;
        ws(&j);
        if (!strcmp(key, "method")) {
            if (method_seen++ || !string(&j, method, sizeof method)) return XSL_RPC_JSON_INVALID;
        } else if (!strcmp(key, "params")) {
            if (params_seen++) return XSL_RPC_JSON_INVALID;
            if (j.p < j.end && *j.p == '{') {
                Json peek = j;
                ++peek.p;
                ws(&peek);
                nonempty = peek.p < peek.end && *peek.p != '}';
                if (!params_object(&j, params)) return XSL_RPC_JSON_INVALID;
            } else {
                enum Type type;
                if (!value(&j, DEPTH_MAX - 1, &type)) return XSL_RPC_JSON_INVALID;
                params_ok = type == NULL_VALUE;
            }
        } else {
            enum Type unused;
            if (!value(&j, DEPTH_MAX - 1, &unused)) return XSL_RPC_JSON_INVALID;
        }
        ws(&j);
    } while (take(&j, ','));
    if (!take(&j, '}') || !method_seen) return XSL_RPC_JSON_INVALID;
    ws(&j);
    if (j.p != j.end) return XSL_RPC_JSON_INVALID;
    if (!params_ok) return XSL_RPC_JSON_PARAMS;
    if (!strcmp(method, "info")) return XSL_RPC_JSON_INFO;
    if (!strcmp(method, "utxo_analytics"))
        return nonempty ? XSL_RPC_JSON_PARAMS : XSL_RPC_JSON_UTXO_ANALYTICS;
    if (!strcmp(method, "miner_dominance"))
        return nonempty ? XSL_RPC_JSON_PARAMS : XSL_RPC_JSON_MINER_DOMINANCE;
    if (!strcmp(method, "get_block")) return XSL_RPC_JSON_GET_BLOCK;
    if (!strcmp(method, "get_tx")) return XSL_RPC_JSON_GET_TX;
    if (!strcmp(method, "submit_tx")) return XSL_RPC_JSON_SUBMIT_TX;
    if (!strcmp(method, "get_headers")) return XSL_RPC_JSON_GET_HEADERS;
    if (!strcmp(method, "mempool")) return XSL_RPC_JSON_MEMPOOL;
    if (!strcmp(method, "submit_block")) return XSL_RPC_JSON_SUBMIT_BLOCK;
    if (!strcmp(method, "get_block_template")) return XSL_RPC_JSON_GET_BLOCK_TEMPLATE;
    if (!strcmp(method, "seen_addresses")) return XSL_RPC_JSON_SEEN_ADDRESSES;
    if (!strcmp(method, "utxos")) return XSL_RPC_JSON_UTXOS;
    if (!strcmp(method, "address_history")) return XSL_RPC_JSON_ADDRESS_HISTORY;
    if (!strcmp(method, "mine")) return XSL_RPC_JSON_MINE;
    if (!strcmp(method, "bump_tx")) return XSL_RPC_JSON_BUMP_TX;
    if (!strcmp(method, "add_peer")) return XSL_RPC_JSON_ADD_PEER;
    if (!strcmp(method, "peers")) return XSL_RPC_JSON_PEERS;
    if (!strcmp(method, "ban_list")) return XSL_RPC_JSON_BAN_LIST;
    if (!strcmp(method, "dsproofs")) return XSL_RPC_JSON_DSPROOFS;
    return XSL_RPC_JSON_UNKNOWN;
}

int xsl_json_object(const unsigned char *bytes, size_t size, XslJsonView *out)
{
    Json j = {bytes, bytes + size};
    ws(&j);
    const unsigned char *start = j.p;
    enum Type type;
    if (!value(&j, DEPTH_MAX, &type) || type != OBJECT) return 0;
    *out = (XslJsonView){start, j.p};
    ws(&j);
    return j.p == j.end;
}

int xsl_json_fields(XslJsonView object, const char *const names[],
                    XslJsonView fields[], size_t count)
{
    memset(fields, 0, count * sizeof *fields);
    if (!object.start) return 0;
    Json j = {object.start, object.end};
    if (!take(&j, '{')) return 0;
    ws(&j);
    if (take(&j, '}')) return j.p == j.end;
    do {
        char key[96];
        size_t n;
        ws(&j);
        if (!string_with_size(&j, key, sizeof key, &n)) return 0;
        ws(&j);
        if (!take(&j, ':')) return 0;
        ws(&j);
        const unsigned char *start = j.p;
        enum Type type;
        if (!value(&j, DEPTH_MAX, &type)) return 0;
        if (n < sizeof key) {
            for (size_t i = 0; i < count; ++i) {
                if (strlen(names[i]) != n || memcmp(key, names[i], n)) continue;
                if (fields[i].start) return 0;
                fields[i] = (XslJsonView){start, j.p};
            }
        }
        ws(&j);
    } while (take(&j, ','));
    return take(&j, '}') && j.p == j.end;
}

int xsl_json_array(XslJsonView v, XslJsonArray *out)
{
    if (!v.start || *v.start != '[' || v.end[-1] != ']') return 0;
    *out = (XslJsonArray){v.start + 1, v.end - 1};
    return 1;
}

int xsl_json_next(XslJsonArray *a, XslJsonView *out)
{
    Json j = {a->p, a->end};
    ws(&j);
    if (j.p == j.end) return 0;
    const unsigned char *start = j.p;
    enum Type type;
    if (!value(&j, DEPTH_MAX, &type)) return -1;
    *out = (XslJsonView){start, j.p};
    ws(&j);
    if (j.p != j.end && !take(&j, ',')) return -1;
    a->p = j.p;
    return 1;
}

int xsl_json_members(XslJsonView v, XslJsonMembers *out)
{
    if (!v.start || v.end - v.start < 2 || *v.start != '{' || v.end[-1] != '}') return 0;
    *out = (XslJsonMembers){v.start + 1, v.end - 1};
    return 1;
}

int xsl_json_member_next(XslJsonMembers *it, XslJsonView *key, XslJsonView *member)
{
    Json j = {it->p, it->end};
    ws(&j);
    if (j.p == j.end) return 0;
    const unsigned char *start = j.p;
    if (!string_with_size(&j, NULL, 0, NULL)) return -1;
    *key = (XslJsonView){start, j.p};
    ws(&j);
    if (!take(&j, ':')) return -1;
    ws(&j);
    start = j.p;
    enum Type type;
    if (!value(&j, DEPTH_MAX, &type)) return -1;
    *member = (XslJsonView){start, j.p};
    ws(&j);
    if (j.p != j.end && !take(&j, ',')) return -1;
    it->p = j.p;
    return 1;
}

int xsl_json_uint(XslJsonView v, uint64_t *out)
{
    return v.start && uint64_value(v.start, v.end, out);
}

int xsl_json_bool(XslJsonView v, int *out)
{
    if (!v.start) return 0;
    if (v.end - v.start == 4 && !memcmp(v.start, "true", 4)) *out = 1;
    else if (v.end - v.start == 5 && !memcmp(v.start, "false", 5)) *out = 0;
    else return 0;
    return 1;
}

int xsl_json_null(XslJsonView v)
{
    return !v.start || (v.end - v.start == 4 && !memcmp(v.start, "null", 4));
}
