#ifndef XSL_UTXO_ANALYTICS_H
#define XSL_UTXO_ANALYTICS_H

#include "block.h"

enum { XSL_RICH_LIST_LIMIT = 20, XSL_SUPPLY_LEADER_LIMIT = 5 };

typedef struct {
    uint8_t version;
    XslHash hash;
    uint64_t grains, utxos, coinbase_utxos;
} XslFundedAddress;

typedef struct {
    uint64_t total_supply_grains, unique_funded_addresses, single_coin_addresses;
    uint64_t non_top5_solo_addresses, non_top5_solo_grains;
    size_t rich_count;
    XslFundedAddress rich[XSL_RICH_LIST_LIMIT];
} XslUtxoAnalytics;

typedef struct {
    XslUtxoAnalytics partial;
    XslFundedAddress versions[2];
    XslHash current_hash;
    int started, failed;
} XslUtxoAnalyticsScan;

/* Initialize to zero. Supply one active-tip snapshot in ascending raw
 * address-hash order (BLOB order); rows of both address versions may be
 * intermixed for one hash. Constant memory. An error invalidates the scan.
 * This reducer does not open the store, read the network, or trust a tip. */
int xsl_utxo_analytics_add(XslUtxoAnalyticsScan *, const XslUtxo *);
/* Finish without modifying the scan. Output remains untouched on failure. */
int xsl_utxo_analytics_finish(const XslUtxoAnalyticsScan *, XslUtxoAnalytics *);

#endif
