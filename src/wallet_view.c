#include "wallet_document.h"

#include <inttypes.h>
#include <string.h>

#define COUNT(a) (sizeof (a) / sizeof *(a))

static int pending_count(XslJsonView v, size_t *n)
{
    static const char *const names[] = {"height", "tx_index", "out_index"};
    XslJsonArray it;
    XslJsonView row, f[COUNT(names)];
    *n = 0;
    if (!v.start) return 1;
    if (!xsl_json_array(v, &it)) return 0;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        uint64_t height;
        uint32_t tx, out;
        if (!xsl_json_fields(row, names, f, COUNT(f)) ||
            !xsl_json_uint(f[0], &height) || !xsl_wallet_u32(f[1], &tx) || !xsl_wallet_u32(f[2], &out))
            return 0;
        ++*n;
    }
    return next == 0;
}

typedef struct {
    char id[65];
    const char *direction;
    uint64_t amount, fee;
    int confirmed, has_status;
} RecentTx;

static int recent_history(XslJsonView view, RecentTx recent[static 10], size_t *count)
{
    static const char *const names[] = {
        "txid_hex", "direction", "recipient_address", "amount", "fee", "timestamp", "confirmed"
    };
    XslJsonArray it;
    XslJsonView row, f[COUNT(names)];
    *count = 0;
    if (!view.start) return 1;
    if (!xsl_json_array(view, &it)) return 0;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        RecentTx *t = &recent[*count % 10];
        char direction[12];
        uint64_t timestamp;
        if (!xsl_json_fields(row, names, f, COUNT(f)) ||
            !xsl_wallet_text(f[0], t->id, sizeof t->id) ||
            !xsl_wallet_unhex(t->id, strlen(t->id), NULL) ||
            !xsl_wallet_text(f[1], direction, sizeof direction) ||
            !xsl_rpc_json_text(&f[2], NULL, 0, NULL) ||
            !xsl_json_uint(f[3], &t->amount) || !xsl_json_uint(f[4], &t->fee) ||
            !xsl_json_uint(f[5], &timestamp) || !xsl_json_bool(f[6], &t->confirmed))
            return 0;
        if (!strcmp(direction, "sent")) t->direction = "Sent";
        else if (!strcmp(direction, "received")) t->direction = "Received";
        else if (!strcmp(direction, "mined")) t->direction = "Mined";
        else return 0;
        ++*count;
    }
    return next == 0;
}

static int recent_statuses(XslJsonView map, RecentTx recent[static 10],
                           size_t count, char statuses[static 10][128])
{
    if (!map.start || !count) return 1;
    const char *names[10];
    size_t n = count < 10 ? count : 10;
    for (size_t i = 0; i < n; ++i) names[i] = recent[i].id;
    XslJsonView f[10];
    if (!xsl_json_fields(map, names, f, n)) return 0;
    for (size_t i = 0; i < n; ++i) {
        if (!f[i].start) continue;
        if (!xsl_wallet_text(f[i], statuses[i], 128)) return 0;
        recent[i].has_status = 1;
        /* Never forward control codes supplied by a file to a terminal. */
        for (const char *c = statuses[i]; *c; ++c)
            if ((unsigned char)*c < 32 || (unsigned char)*c > 126) return 0;
    }
    return 1;
}

static void print_history(FILE *out, const RecentTx recent[static 10], size_t count,
                          char statuses[static 10][128])
{
    const uint64_t unit = 100000000;
    if (count) fputs("Recent local transactions:\n", out);
    for (size_t i = 0; i < count && i < 10; ++i) {
        size_t slot = (count - i - 1) % 10;
        const RecentTx *t = &recent[slot];
        const char *status = t->has_status ? statuses[slot] : t->confirmed ? "confirmed" : "pending";
        fprintf(out, "  %.16s..  %s  ℈%" PRIu64 ".%08" PRIu64
                     " XSL  fee=℈%" PRIu64 ".%08" PRIu64 "  [%s]\n",
                t->id, t->direction, t->amount / unit, t->amount % unit,
                t->fee / unit, t->fee % unit, status);
    }
}

static int print_key(FILE *out, const XslWalletPublicKey *key, size_t pos, int network)
{
    char addr[XSL_ADDRESS_TEXT_MAX];
    if (key->indexed)
        fprintf(out, "  [%" PRIu32 "] (%s)", key->index, key->index % 2 ? "change" : "receive");
    else fprintf(out, "  [legacy-%zu]", pos);
    if (network >= 0) {
        if (!xsl_address_format_bech32m((XslNetwork)network, 1, key->hash, addr, sizeof addr))
            return 0;
        return fprintf(out, " %s  (legacy: %s)\n", addr, key->address) >= 0;
    }
    return fprintf(out, " %s\n", key->address) >= 0;
}

static XslWalletViewResult inspect_payload(XslJsonView root, const char *path,
                                          int list, uint32_t index, int network,
                                          int encrypted, FILE *out, size_t *count)
{
    static const char *const names[] = {
        "master_seed_hex", "mnemonic_entropy_hex", "keys", "pending_spent",
        "tx_history", "tx_statuses"
    };
    XslJsonView f[COUNT(names)], row;
    XslJsonArray keys;
    size_t pending, history;
    RecentTx recent[10] = {0};
    char statuses[10][128] = {{0}};
    if (!xsl_json_fields(root, names, f, COUNT(f)) || !xsl_wallet_read_hd(f[0], f[1], NULL) ||
        !xsl_json_array(f[2], &keys) || !pending_count(f[3], &pending) ||
        !recent_history(f[4], recent, &history) ||
        !recent_statuses(f[5], recent, history, statuses))
        return XSL_WALLET_VIEW_INVALID;
    XslJsonArray it = keys;
    XslWalletPublicKey key = {0}, position = {0}, matched = {0};
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        if (!xsl_wallet_read_key(row, &key, 1)) return XSL_WALLET_VIEW_INVALID;
        if (*count == index) position = key;
        if (!matched.pubkey[0] && key.indexed && key.index == index) matched = key;
        ++*count;
    }
    if (next < 0) return XSL_WALLET_VIEW_INVALID;
    if (!list) {
        const char *pubkey = matched.pubkey[0] ? matched.pubkey : position.pubkey;
        if (!*pubkey) return XSL_WALLET_VIEW_NO_KEY;
        return fprintf(out, "%s\n", pubkey) < 0 ? XSL_WALLET_VIEW_IO : XSL_WALLET_VIEW_OK;
    }
    fprintf(out, "Wallet: %s (type=%s, encrypted=%s, keys=%zu, pending_outgoing_utxos=%zu)\n",
            path, xsl_json_null(f[0]) ? "legacy" : "HD", encrypted ? "true" : "false",
            *count, pending);
    if (!*count) fputs("  (no addresses)\n", out);
    for (size_t i = 0; xsl_json_next(&keys, &row) > 0; ++i)
        if (!xsl_wallet_read_key(row, &key, 0) || !print_key(out, &key, i, network))
            return XSL_WALLET_VIEW_IO;
    print_history(out, recent, history, statuses);
    return ferror(out) ? XSL_WALLET_VIEW_IO : XSL_WALLET_VIEW_OK;
}

XslWalletViewResult xsl_wallet_view(const char *path, int list, uint32_t index,
                                   int network, XslWalletPassphrase pass, void *ctx,
                                   FILE *out, size_t *count)
{
    XslWalletDocument doc;
    *count = 0;
    XslWalletViewResult result = xsl_wallet_document_load(path, 0, pass, ctx, &doc);
    if (result != XSL_WALLET_VIEW_OK) return result;
    result = inspect_payload(doc.payload, path, list, index, network, doc.encrypted, out, count);
    xsl_wallet_document_wipe(&doc);
    return result;
}
