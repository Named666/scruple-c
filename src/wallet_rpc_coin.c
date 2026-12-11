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

int xsl_wallet_rpc_coin(XslJsonView row, XslWalletRpcCoin *c)
{
    static const char *const names[] = {"outpoint", "utxo", "mature"};
    static const char *const utxo_names[] = {"output"};
    static const char *const output_names[] = {"amount", "addr_hash"};
    XslJsonView f[COUNT(names)], u[1], o[2], elem;
    XslJsonArray hash;
    if (!xsl_json_fields(row, names, f, COUNT(f)) || !xsl_wallet_rpc_point(f[0], &c->point) ||
        !xsl_json_fields(f[1], utxo_names, u, 1) ||
        !xsl_json_fields(u[0], output_names, o, 2) || !xsl_json_uint(o[0], &c->amount) ||
        !xsl_json_bool(f[2], &c->mature) || !xsl_json_array(o[1], &hash)) return 0;
    for (size_t i = 0; i < sizeof c->hash; ++i) {
        uint64_t b;
        if (xsl_json_next(&hash, &elem) != 1 || !xsl_json_uint(elem, &b) || b > UINT8_MAX)
            return 0;
        c->hash[i] = (uint8_t)b;
    }
    return xsl_json_next(&hash, &elem) == 0;
}
