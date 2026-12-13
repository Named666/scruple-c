#include "utxo_analytics.h"

#include <string.h>

static uint64_t saturating_sum(uint64_t a, uint64_t b)
{
    return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

static int descending(uint64_t a, uint64_t b) { return (a < b) - (a > b); }

static int rank(const XslFundedAddress *a, const XslFundedAddress *b)
{
    int cmp = descending(a->grains, b->grains);
    if (!cmp) cmp = descending(a->utxos, b->utxos);
    if (!cmp) cmp = descending(a->coinbase_utxos, b->coinbase_utxos);
    if (!cmp) cmp = (a->version > b->version) - (a->version < b->version);
    return cmp ? cmp : memcmp(a->hash, b->hash, sizeof a->hash);
}

static int solo(const XslFundedAddress *a)
{
    return a->utxos == 1 && a->coinbase_utxos == 1;
}

static void add_nonleader(XslUtxoAnalytics *s, const XslFundedAddress *a)
{
    if (!solo(a)) return;
    s->non_top5_solo_addresses = saturating_sum(s->non_top5_solo_addresses, 1);
    s->non_top5_solo_grains = saturating_sum(s->non_top5_solo_grains, a->grains);
}

static void add_address(XslUtxoAnalytics *s, const XslFundedAddress *a)
{
    if (!a->utxos) return;
    s->unique_funded_addresses = saturating_sum(s->unique_funded_addresses, 1);
    if (solo(a)) s->single_coin_addresses = saturating_sum(s->single_coin_addresses, 1);
    size_t at = 0;
    while (at < s->rich_count && rank(s->rich + at, a) < 0) ++at;
    /* Track outside-of-top-five directly. Subtracting from a saturated total
     * would give a different answer than Rust's sum over the remaining rows. */
    if (at >= XSL_SUPPLY_LEADER_LIMIT) add_nonleader(s, a);
    else if (s->rich_count >= XSL_SUPPLY_LEADER_LIMIT)
        add_nonleader(s, s->rich + XSL_SUPPLY_LEADER_LIMIT - 1);
    if (at == XSL_RICH_LIST_LIMIT) return;
    if (s->rich_count < XSL_RICH_LIST_LIMIT) ++s->rich_count;
    if (at + 1 < s->rich_count)
        memmove(s->rich + at + 1, s->rich + at, (s->rich_count - at - 1) * sizeof *s->rich);
    s->rich[at] = *a;
}

int xsl_utxo_analytics_add(XslUtxoAnalyticsScan *scan, const XslUtxo *u)
{
    if (!scan || scan->failed) return 0;
    if (!u || u->output.address_version < 1 || u->output.address_version > 2 ||
        (u->coinbase != 0 && u->coinbase != 1)) {
        scan->failed = 1;
        return 0;
    }
    const int order = scan->started ? memcmp(u->output.address_hash, scan->current_hash, XSL_HASH_SIZE) : 1;
    if (order < 0) {
        scan->failed = 1;
        return 0;
    }
    if (order > 0) {
        add_address(&scan->partial, scan->versions);
        add_address(&scan->partial, scan->versions + 1);
        memset(scan->versions, 0, sizeof scan->versions);
        memcpy(scan->current_hash, u->output.address_hash, XSL_HASH_SIZE);
        scan->started = 1;
    }
    XslFundedAddress *a = scan->versions + u->output.address_version - 1;
    if (!a->utxos) {
        a->version = u->output.address_version;
        memcpy(a->hash, scan->current_hash, XSL_HASH_SIZE);
    }
    a->grains = saturating_sum(a->grains, u->output.amount);
    a->utxos = saturating_sum(a->utxos, 1);
    a->coinbase_utxos = saturating_sum(a->coinbase_utxos, (uint64_t)u->coinbase);
    scan->partial.total_supply_grains = saturating_sum(scan->partial.total_supply_grains, u->output.amount);
    return 1;
}

int xsl_utxo_analytics_finish(const XslUtxoAnalyticsScan *scan, XslUtxoAnalytics *out)
{
    if (!scan || !out || scan->failed) return 0;
    XslUtxoAnalytics result = scan->partial;
    add_address(&result, scan->versions);
    add_address(&result, scan->versions + 1);
    *out = result;
    return 1;
}
