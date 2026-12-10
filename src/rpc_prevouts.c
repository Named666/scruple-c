#include "rpc_prevouts.h"
#include "wire_internal.h"

#include <stdlib.h>
#include <string.h>

typedef struct { const uint8_t *bytes; size_t len; } TxSlice;

struct XslRpcPrevouts {
    XslStore *store;
    XslIndexedHeader block;
    uint8_t *body;
    TxSlice slices[XSL_MAX_BLOCK_TX];
    size_t count;
    uint64_t cached_height;
    uint32_t cached_tx;
    XslOutput outputs[XSL_MAX_TX_IO];
    size_t output_count;
    int cached, has_tx;
};

XslRpcPrevouts *xsl_rpc_prevouts_open(XslStore *store, const XslIndexedHeader *block)
{
    XslRpcPrevouts *view = calloc(1, sizeof *view);
    if (view) {
        view->store = store;
        view->block = *block;
    }
    return view;
}

void xsl_rpc_prevouts_close(XslRpcPrevouts *view)
{
    if (!view) return;
    free(view->body);
    free(view);
}

static int ancestor(XslRpcPrevouts *view, uint64_t height, XslHash id)
{
    if (height >= view->block.height) return 0;
    XslIndexedHeader at = view->block;
    while (at.height > height) {
        XslHash active_id;
        int active = xsl_store_active_hash_at(view->store, at.height, active_id);
        if (active < 0) return -1;
        if (active && !memcmp(active_id, at.id, XSL_HASH_SIZE))
            return xsl_store_active_hash_at(view->store, height, id);
        XslIndexedHeader prev;
        if (!xsl_store_header(view->store, at.header.prev_hash, &prev)) return 0;
        if (prev.height != at.height - 1) return -1;
        at = prev;
    }
    memcpy(id, at.id, XSL_HASH_SIZE);
    return 1;
}

static void remember_tx(void *context, const uint8_t *bytes, size_t body_len, size_t len)
{
    (void)body_len;
    XslRpcPrevouts *view = context;
    if (view->count < XSL_MAX_BLOCK_TX) view->slices[view->count++] = (TxSlice){bytes, len};
}

static int load_ancestor(XslRpcPrevouts *view, uint64_t height)
{
    if (view->cached && height == view->cached_height) return view->count != 0;
    view->cached = 0;
    view->has_tx = 0;
    view->count = 0;
    XslHash id;
    int status = ancestor(view, height, id);
    if (status < 0) return -1;
    if (status) {
        if (!view->body) view->body = malloc(XSL_MAX_BLOCK_BYTES);
        if (!view->body) return -1;
        size_t length;
        status = xsl_store_block(view->store, id, view->body, XSL_MAX_BLOCK_BYTES, &length);
        if (status < 0) return -1;
        if (status) {
            XslBlockWire summary;
            if (xsl_scan_block(view->body, length, &summary, remember_tx, view) != XSL_WIRE_OK)
                return -1;
        }
    }
    view->cached_height = height;
    view->cached = 1;
    return status;
}

int xsl_rpc_prevout(XslRpcPrevouts *view, const XslOutPoint *point, XslOutput *out)
{
    int result = xsl_store_spent_prevout(view->store, view->block.id, point, out);
    if (result != 0) return result;
    result = load_ancestor(view, point->height);
    if (result <= 0) return result;
    if (point->tx_index >= view->count) return 0;
    if (!view->has_tx || point->tx_index != view->cached_tx) {
        TxSlice source = view->slices[point->tx_index];
        XslTxFields fields = {.outputs = view->outputs};
        XslTxWire summary;
        if (xsl_read_tx_fields(source.bytes, source.len, &fields, &summary) != XSL_WIRE_OK)
            return -1;
        view->cached_tx = point->tx_index;
        view->has_tx = 1;
        view->output_count = summary.output_count;
    }
    if (point->out_index >= view->output_count) return 0;
    *out = view->outputs[point->out_index];
    return 1;
}
