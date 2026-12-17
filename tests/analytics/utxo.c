#include "utxo_analytics.h"

#include <assert.h>
#include <stdio.h>

static void add(XslUtxoAnalyticsScan *scan, unsigned hash, unsigned version, uint64_t amount,
                int coinbase)
{
    const XslUtxo row = {.output = {.amount = amount, .address_version = version,
                                  .address_hash = {hash}}, .coinbase = coinbase};
    assert(xsl_utxo_analytics_add(scan, &row));
}

int main(void)
{
    XslUtxoAnalyticsScan s = {0};
    XslUtxoAnalytics r;
    assert(xsl_utxo_analytics_finish(&s, &r));
    assert(!r.rich_count && !r.unique_funded_addresses && !r.total_supply_grains);
    for (unsigned i = 0; i < 26; ++i) add(&s, i, 1, i + 1, 1);
    assert(xsl_utxo_analytics_finish(&s, &r));
    assert(r.total_supply_grains == 351 && r.unique_funded_addresses == 26 &&
           r.single_coin_addresses == 26 && r.non_top5_solo_addresses == 21 &&
           r.non_top5_solo_grains == 231 && r.rich_count == 20);
    for (unsigned j = 0; j < 20; ++j) assert(r.rich[j].hash[0] == 25 - j);

    s = (XslUtxoAnalyticsScan){0};
    add(&s, 1, 2, 10, 1);
    add(&s, 1, 1, 10, 1);
    add(&s, 2, 1, 10, 0);
    add(&s, 3, 1, 5, 1);
    add(&s, 3, 1, 5, 0);
    add(&s, 4, 1, 5, 1);
    add(&s, 4, 1, 5, 1);
    assert(xsl_utxo_analytics_finish(&s, &r));
    assert(r.rich_count == 5 && r.total_supply_grains == 50 && r.single_coin_addresses == 2);
    assert(r.rich[0].hash[0] == 4 && r.rich[0].coinbase_utxos == 2);
    assert(r.rich[1].hash[0] == 3 && r.rich[1].utxos == 2);
    assert(r.rich[2].hash[0] == 1 && r.rich[2].version == 1);
    assert(r.rich[3].hash[0] == 1 && r.rich[3].version == 2);
    assert(r.rich[4].hash[0] == 2);

    s = (XslUtxoAnalyticsScan){0};
    for (unsigned i = 0; i < 5; ++i) add(&s, i, 1, UINT64_MAX, 1);
    add(&s, 6, 1, 9, 1);
    assert(xsl_utxo_analytics_finish(&s, &r));
    assert(r.total_supply_grains == UINT64_MAX && r.non_top5_solo_grains == 9);
    const XslUtxo invalid = {.output = {.address_version = 1, .address_hash = {4}}};
    assert(!xsl_utxo_analytics_add(&s, &invalid));
    assert(!xsl_utxo_analytics_finish(&s, &r));
    assert(r.non_top5_solo_grains == 9 && r.rich_count == 6);
    puts("UTXO analytics: empty, bounded ranking, version ties, saturation and scan failure passed.");
    return 0;
}
