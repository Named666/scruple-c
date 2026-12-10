#include "header_index.h"
#include "network_internal.h"

#include <string.h>

enum { MAX_HISTORY = 61, MEDIAN_WINDOW = 11, FUTURE_SECONDS = 1200 };

int xsl_genesis_entry(XslNetwork network, XslIndexedHeader *out)
{
    uint8_t block[XSL_GENESIS_SIZE];
    XslHash unused_seed;
    XslIndexedHeader genesis = {0};
    if (!xsl_genesis(network, block, unused_seed) ||
        xsl_header_decode(block, XSL_HEADER_SIZE, &genesis.header) != XSL_WIRE_OK) return 0;
    xsl_header_id(&genesis.header, genesis.id);
    genesis.chain_work[XSL_HASH_SIZE - 1] = 1;
    *out = genesis;
    return 1;
}

static int find(XslHeaderLookup lookup, void *view, const XslHash id, XslIndexedHeader *out)
{
    return lookup(view, id, out) && memcmp(id, out->id, XSL_HASH_SIZE) == 0;
}

static uint64_t median(const XslHeader *history, size_t n)
{
    uint64_t times[MEDIAN_WINDOW];
    for (size_t i = 0; i < n; ++i) {
        uint64_t t = history[i].timestamp;
        size_t j = i;
        while (j && times[j - 1] > t) {
            times[j] = times[j - 1];
            --j;
        }
        times[j] = t;
    }
    return times[n / 2];
}

XslHeaderStatus xsl_check_header_context(XslNetwork network, const XslHeader *header,
                                         uint64_t now, XslHeaderLookup lookup, void *view,
                                         XslHeaderContext *out)
{
    if (!xsl_network_params(network)) return XSL_HEADER_NETWORK;
    if (header->version != 1) return XSL_HEADER_VERSION;
    XslIndexedHeader ancestor;
    if (!find(lookup, view, header->prev_hash, &ancestor)) return XSL_HEADER_PARENT;
    if (ancestor.height == UINT64_MAX) return XSL_HEADER_HISTORY;
    XslHeaderContext candidate;
    candidate.entry.header = *header;
    candidate.entry.height = ancestor.height + 1;
    memcpy(candidate.entry.chain_work, ancestor.chain_work, XSL_HASH_SIZE);

    uint64_t seed_height = xsl_epoch_seed_height(candidate.entry.height);
    size_t count = candidate.entry.height < MAX_HISTORY ?
                   (size_t)candidate.entry.height : MAX_HISTORY;
    XslHeader recent[MAX_HISTORY];
    XslHash next;
    for (size_t i = 0; ; ++i) {
        if (i < count) recent[count - 1 - i] = ancestor.header;
        if (seed_height && ancestor.height == seed_height)
            memcpy(candidate.seed, ancestor.id, XSL_HASH_SIZE);
        if (i + 1 >= count && (!seed_height || ancestor.height <= seed_height)) break;
        if (!ancestor.height) return XSL_HEADER_HISTORY;
        uint64_t previous_height = ancestor.height - 1;
        memcpy(next, ancestor.header.prev_hash, sizeof next);
        if (!find(lookup, view, next, &ancestor) || ancestor.height != previous_height)
            return XSL_HEADER_HISTORY;
    }

    size_t m = count < MEDIAN_WINDOW ? count : MEDIAN_WINDOW;
    uint64_t mtp = median(recent + count - m, m);
    if (header->timestamp <= mtp ||
        (header->timestamp > now && header->timestamp - now > FUTURE_SECONDS))
        return XSL_HEADER_TIME;
    if (header->target_bits != xsl_next_target(network, recent, count))
        return XSL_HEADER_BITS;
    if (!seed_height) {
        uint8_t genesis[XSL_GENESIS_SIZE];
        if (!xsl_genesis(network, genesis, candidate.seed)) return XSL_HEADER_NETWORK;
    }
    XslHash work;
    if (!xsl_work_from_bits(header->target_bits, work)) return XSL_HEADER_BITS;
    xsl_add_chain_work(candidate.entry.chain_work, work, candidate.entry.chain_work);
    xsl_header_id(header, candidate.entry.id);
    *out = candidate;
    return XSL_HEADER_OK;
}
