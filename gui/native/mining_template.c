#include "mining_template.h"
#include "address.h"
#include "difficulty.h"
#include "wire_internal.h"

#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

typedef struct {
    uint64_t height;
    uint32_t next;
    XslHash tip;
} Anchor;

static int nibble(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int unhex(const char *text, uint8_t *out, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i) {
        int hi = nibble((unsigned char)text[i * 2]), lo = nibble((unsigned char)text[i * 2 + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)(hi * 16 + lo);
    }
    return 1;
}

static int fixed_hex(XslJsonView view, uint8_t *out, size_t bytes)
{
    char text[2 * XSL_HEADER_SIZE + 1];
    size_t length;
    return bytes <= XSL_HEADER_SIZE && xsl_json_utf8(view, text, sizeof text, &length) &&
           length == bytes * 2 && unhex(text, out, bytes);
}

static int compact(XslJsonView v, uint32_t *bits)
{
    char text[11];
    uint8_t b[4];
    size_t length;
    if (!xsl_json_utf8(v, text, sizeof text, &length) || length != 10 ||
        text[0] != '0' || text[1] != 'x' || !unhex(text + 2, b, sizeof b)) return 0;
    *bits = (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
    XslHash target;
    return xsl_target_from_bits(*bits, target);
}

static ScrupleTemplateStatus inspect_anchor(const XslRpcPin *pin, const XslHash genesis, Anchor *out)
{
    XslRpcAnswer answer;
    if (xsl_rpc_pinned_read(pin, XSL_RPC_READ_INFO, 0, NULL, 0, &answer) != XSL_RPC_CALL_OK)
        return SCRUPLE_TEMPLATE_RPC;
    const char *const keys[] = {"network", "genesis_hash", "height", "tip_hash",
                                "next_target_bits", "connected_peers", "header_height"};
    XslJsonView f[COUNT(keys)];
    XslHash id;
    char network[16];
    size_t length;
    uint64_t peers, headers;
    ScrupleTemplateStatus s = SCRUPLE_TEMPLATE_NOT_PRIVATE_DEVNET;
    if (xsl_json_fields(answer.result, keys, f, COUNT(keys)) &&
        xsl_json_utf8(f[0], network, sizeof network, &length) && length == 6 &&
        !memcmp(network, "devnet", 6) && fixed_hex(f[1], id, sizeof id) &&
        !memcmp(id, genesis, sizeof id) && xsl_json_uint(f[5], &peers) && peers == 0) {
        s = xsl_json_uint(f[2], &out->height) && out->height < UINT64_MAX &&
            fixed_hex(f[3], out->tip, sizeof out->tip) && compact(f[4], &out->next) &&
            xsl_json_uint(f[6], &headers) && headers == out->height &&
            (out->height || !memcmp(out->tip, genesis, sizeof out->tip)) ?
            SCRUPLE_TEMPLATE_OK : SCRUPLE_TEMPLATE_INVALID;
    }
    xsl_rpc_answer_free(&answer);
    return s;
}

static int epoch_seed(const XslRpcPin *pin, uint64_t height, XslHash out)
{
    XslRpcAnswer reply;
    if (xsl_rpc_pinned_read(pin, XSL_RPC_READ_BLOCK_HEIGHT, height, NULL, 0, &reply) != XSL_RPC_CALL_OK)
        return 0;
    const char *const keys[] = {"height", "hash"};
    XslJsonView f[COUNT(keys)];
    uint64_t observed;
    int ok = xsl_json_fields(reply.result, keys, f, COUNT(keys)) &&
             xsl_json_uint(f[0], &observed) && observed == height && fixed_hex(f[1], out, XSL_HASH_SIZE);
    xsl_rpc_answer_free(&reply);
    return ok;
}

typedef struct { XslHash hash; uint64_t height; uint8_t version; int consumed, valid; } Payout;

static void check_payout(void *opaque, const uint8_t *tx, size_t prefix, size_t len)
{
    (void)prefix;
    Payout *payout = opaque;
    if (payout->consumed) return;
    payout->consumed = 1;
    XslTxWire shape;
    if (xsl_tx_inspect(tx, len, &shape) != XSL_WIRE_OK || !shape.is_coinbase ||
        shape.height != payout->height || shape.output_count != 1) return;
    XslOutput outputs[XSL_MAX_TX_IO];
    XslTxFields fields = {.outputs = outputs};
    if (xsl_read_tx_fields(tx, len, &fields, &shape) == XSL_WIRE_OK)
        payout->valid = outputs[0].amount >= XSL_BLOCK_SUBSIDY &&
                        outputs[0].version == payout->version &&
                        !memcmp(outputs[0].address, payout->hash, XSL_HASH_SIZE);
}

static int decode_block(XslJsonView v, ScrupleMiningTemplate *t)
{
    size_t chars;
    if (!xsl_json_utf8(v, NULL, 0, &chars) || chars % 2 ||
        chars <= XSL_HEADER_SIZE * 2 || chars > 2 * XSL_MAX_BLOCK_BYTES) return 0;
    char *text = malloc(chars + 1);
    size_t len;
    t->size = chars / 2;
    t->bytes = malloc(t->size);
    int ok = text && t->bytes && xsl_json_utf8(v, text, chars + 1, &len) &&
             len == chars && unhex(text, t->bytes, t->size);
    free(text);
    return ok;
}

static int verify_template(XslJsonView view, const Anchor *anchor, const XslHash seed,
                           Payout *payout, ScrupleMiningTemplate *t)
{
    const char *const keys[] = {"height", "prev_hash", "merkle_root", "timestamp",
        "target_bits", "target_bits_u32", "seed_hash", "tx_count", "header_hex", "block_hex"};
    XslJsonView f[COUNT(keys)];
    XslHash prev, merkle, id;
    uint8_t encoded_header[XSL_HEADER_SIZE];
    uint32_t bits;
    uint64_t timestamp, stated_bits, count;
    XslBlockWire decoded;
    if (!xsl_json_fields(view, keys, f, COUNT(keys)) ||
        !xsl_json_uint(f[0], &t->height) || t->height != payout->height ||
        !fixed_hex(f[1], prev, sizeof prev) || memcmp(prev, anchor->tip, sizeof prev) ||
        !fixed_hex(f[2], merkle, sizeof merkle) || !xsl_json_uint(f[3], &timestamp) ||
        !compact(f[4], &bits) || bits != anchor->next ||
        !xsl_json_uint(f[5], &stated_bits) || stated_bits != bits ||
        !fixed_hex(f[6], t->seed, sizeof t->seed) || memcmp(t->seed, seed, sizeof t->seed) ||
        !xsl_json_uint(f[7], &count) || !fixed_hex(f[8], encoded_header, sizeof encoded_header) ||
        !decode_block(f[9], t) || memcmp(t->bytes, encoded_header, sizeof encoded_header) ||
        xsl_scan_block(t->bytes, t->size, &decoded, check_payout, payout) != XSL_WIRE_OK ||
        !payout->valid || decoded.tx_count != count || decoded.header.timestamp != timestamp ||
        decoded.header.target_bits != bits || memcmp(decoded.header.merkle_root, merkle, sizeof merkle) ||
        memcmp(decoded.header.prev_hash, prev, sizeof prev)) return 0;
    xsl_header_id(&decoded.header, id);
    return xsl_check_block_body_commitment(t->bytes, t->size, id) == XSL_BLOCK_OK;
}

void scruple_mining_template_free(ScrupleMiningTemplate *t)
{
    if (t) { free(t->bytes); *t = (ScrupleMiningTemplate){0}; }
}

ScrupleTemplateStatus scruple_mining_template(const XslRpcPin *pin, const char *address,
                                              ScrupleMiningTemplate *out)
{
    if (!out) return SCRUPLE_TEMPLATE_INVALID;
    *out = (ScrupleMiningTemplate){0};
    uint8_t genesis_bytes[XSL_GENESIS_SIZE];
    XslHeader gh;
    XslHash genesis, seed;
    if (!xsl_genesis(XSL_DEVNET, genesis_bytes, seed) ||
        xsl_header_decode(genesis_bytes, XSL_HEADER_SIZE, &gh) != XSL_WIRE_OK)
        return SCRUPLE_TEMPLATE_INVALID;
    xsl_header_id(&gh, genesis);
    Payout payout = {0};
    int net;
    char canonical[XSL_ADDRESS_TEXT_MAX];
    if (!address || !xsl_address_parse(address, &net, &payout.version, payout.hash) ||
        net != XSL_DEVNET ||
        !xsl_address_format_bech32m(XSL_DEVNET, payout.version, payout.hash, canonical, sizeof canonical))
        return SCRUPLE_TEMPLATE_PAYOUT;

    Anchor anchor, fresh;
    ScrupleTemplateStatus s = inspect_anchor(pin, genesis, &anchor);
    if (s != SCRUPLE_TEMPLATE_OK) return s;
    payout.height = anchor.height + 1;
    uint64_t seed_height = xsl_epoch_seed_height(payout.height);
    if (seed_height && !epoch_seed(pin, seed_height, seed)) return SCRUPLE_TEMPLATE_RPC;
    XslRpcAnswer answer;
    if (xsl_rpc_pinned_devnet_template(pin, canonical, &answer) != XSL_RPC_CALL_OK)
        return SCRUPLE_TEMPLATE_RPC;
    int valid = verify_template(answer.result, &anchor, seed, &payout, out);
    xsl_rpc_answer_free(&answer);
    s = inspect_anchor(pin, genesis, &fresh);
    if (s == SCRUPLE_TEMPLATE_OK) {
        if (fresh.height != anchor.height || fresh.next != anchor.next ||
            memcmp(fresh.tip, anchor.tip, XSL_HASH_SIZE)) s = SCRUPLE_TEMPLATE_CHANGED;
        else if (!valid) s = SCRUPLE_TEMPLATE_INVALID;
    }
    if (s != SCRUPLE_TEMPLATE_OK) scruple_mining_template_free(out);
    return s;
}

static int same_active_block(const XslRpcPin *pin, const uint8_t *solved, size_t size,
                             uint64_t height, const XslHash id)
{
    XslRpcAnswer answer;
    if (xsl_rpc_pinned_read(pin, XSL_RPC_READ_BLOCK_HEIGHT, height, NULL, 0, &answer) != XSL_RPC_CALL_OK)
        return 0;
    const char *const keys[] = {"height", "hash", "raw_hex"};
    XslJsonView f[COUNT(keys)];
    ScrupleMiningTemplate read = {0};
    uint64_t observed;
    XslHash hash;
    int ok = xsl_json_fields(answer.result, keys, f, COUNT(keys)) &&
             xsl_json_uint(f[0], &observed) && observed == height &&
             fixed_hex(f[1], hash, sizeof hash) && !memcmp(hash, id, sizeof hash) &&
             decode_block(f[2], &read) && size == read.size && !memcmp(solved, read.bytes, size);
    scruple_mining_template_free(&read);
    xsl_rpc_answer_free(&answer);
    return ok;
}

ScrupleMineCommitStatus scruple_mining_commit(const XslRpcPin *pin, const ScrupleMiningTemplate *job,
    const uint8_t *solved, size_t size, const ScrupleMineGate *gate, XslHash active_id)
{
    enum { NONCE_OFFSET = XSL_HEADER_SIZE - 8 };
    if (!pin || !active_id || !job || !job->bytes || !job->height || !solved ||
        size != job->size || size <= XSL_HEADER_SIZE || size > XSL_MAX_BLOCK_BYTES ||
        memcmp(job->bytes, solved, NONCE_OFFSET) ||
        memcmp(job->bytes + XSL_HEADER_SIZE, solved + XSL_HEADER_SIZE, size - XSL_HEADER_SIZE))
        return SCRUPLE_MINE_BAD_RESULT;
    if (gate && (!gate->cancelled || !gate->begin_submit)) return SCRUPLE_MINE_BAD_RESULT;
    if (gate && gate->cancelled(gate->context)) return SCRUPLE_MINE_CANCELLED;
    uint8_t genesis_bytes[XSL_GENESIS_SIZE];
    XslHeader gh, header;
    XslHash genesis, seed, id;
    if (!xsl_genesis(XSL_DEVNET, genesis_bytes, seed) ||
        xsl_header_decode(genesis_bytes, XSL_HEADER_SIZE, &gh) != XSL_WIRE_OK ||
        xsl_header_decode(solved, XSL_HEADER_SIZE, &header) != XSL_WIRE_OK)
        return SCRUPLE_MINE_BAD_RESULT;
    xsl_header_id(&header, id);
    if (xsl_check_block_body_commitment(solved, size, id) != XSL_BLOCK_OK)
        return SCRUPLE_MINE_BAD_RESULT;

    xsl_header_id(&gh, genesis);
    Anchor a;
    if (inspect_anchor(pin, genesis, &a) != SCRUPLE_TEMPLATE_OK ||
        a.height != job->height - 1 || a.next != header.target_bits ||
        memcmp(a.tip, header.prev_hash, XSL_HASH_SIZE)) return SCRUPLE_MINE_STALE;
    if (gate && !gate->begin_submit(gate->context)) return SCRUPLE_MINE_CANCELLED;

    XslRpcAnswer answer;
    XslRpcCallResult sent = xsl_rpc_pinned_devnet_submit_block(pin, solved, size, &answer);
    if (sent == XSL_RPC_CALL_REJECTED) return SCRUPLE_MINE_REJECTED;
    if (sent != XSL_RPC_CALL_OK) return SCRUPLE_MINE_UNCERTAIN;
    const char *const names[] = {"height", "hash", "became_tip"};
    XslJsonView field[COUNT(names)];
    uint64_t height;
    XslHash echoed;
    int active;
    int exact = xsl_json_fields(answer.result, names, field, COUNT(names)) &&
                xsl_json_uint(field[0], &height) && height == job->height &&
                fixed_hex(field[1], echoed, sizeof echoed) && !memcmp(echoed, id, sizeof echoed) &&
                xsl_json_bool(field[2], &active);
    xsl_rpc_answer_free(&answer);
    if (!exact) return SCRUPLE_MINE_UNCERTAIN;
    if (!active) return SCRUPLE_MINE_NOT_ACTIVE;
    if (!same_active_block(pin, solved, size, job->height, id)) return SCRUPLE_MINE_UNCERTAIN;
    memcpy(active_id, id, sizeof id);
    return SCRUPLE_MINE_ACTIVE;
}
