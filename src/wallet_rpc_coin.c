#include "wallet_rpc_coin.h"
#include "wallet_document.h"

#define COUNT(a) (sizeof(a) / sizeof *(a))

int xsl_wallet_rpc_point_order(const XslOutPoint *a, const XslOutPoint *b)
{
    if (a->height != b->height) return a->height < b->height ? -1 : 1;
    if (a->tx_index != b->tx_index) return a->tx_index < b->tx_index ? -1 : 1;
    return (a->out_index > b->out_index) - (a->out_index < b->out_index);
}

int xsl_wallet_rpc_point(XslJsonView row, XslOutPoint *p)
{
    static const char *const names[] = {"height", "tx_index", "out_index"};
    XslJsonView f[COUNT(names)];
    return xsl_json_fields(row, names, f, COUNT(f)) && xsl_json_uint(f[0], &p->height)
        && xsl_wallet_u32(f[1], &p->tx_index) && xsl_wallet_u32(f[2], &p->out_index);
}

static int json_hash(XslJsonView value, uint8_t *out)
{
    XslJsonArray array;
    XslJsonView elem;
    if (!xsl_json_array(value, &array)) return 0;
    for (size_t i = 0; i < 32; ++i) {
        uint64_t b;
        if (xsl_json_next(&array, &elem) != 1 || !xsl_json_uint(elem, &b) || b > UINT8_MAX)
            return 0;
        out[i] = (uint8_t)b;
    }
    return xsl_json_next(&array, &elem) == 0;
}

int xsl_wallet_rpc_coin(XslJsonView row, XslWalletRpcCoin *c)
{
    static const char *const names[] = {"outpoint", "utxo", "mature"};
    static const char *const utxo_names[] = {"output", "txid", "is_coinbase"};
    static const char *const output_names[] = {"amount", "addr_hash", "addr_version"};
    XslJsonView f[COUNT(names)], u[COUNT(utxo_names)], o[COUNT(output_names)];
    uint64_t version;
    if (!xsl_json_fields(row, names, f, COUNT(f)) || !xsl_wallet_rpc_point(f[0], &c->point) ||
        !xsl_json_fields(f[1], utxo_names, u, COUNT(u)) ||
        !xsl_json_fields(u[0], output_names, o, COUNT(o)) || !xsl_json_uint(o[0], &c->amount) ||
        !xsl_json_bool(f[2], &c->mature) || !json_hash(o[1], c->hash) ||
        !json_hash(u[1], c->txid) || !xsl_json_bool(u[2], &c->coinbase) ||
        !xsl_json_uint(o[2], &version) || (version != 1 && version != 2)) return 0;
    c->version = (uint8_t)version;
    return 1;
}
