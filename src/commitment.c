#include "commitment.h"
#include "wire_internal.h"
#include "network_internal.h"
#include "blake3.h"

#include <string.h>

static void hash(const char *domain, const uint8_t *bytes, size_t len, XslHash out)
{
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, domain, strlen(domain));
    blake3_hasher_update(&h, bytes, len);
    blake3_hasher_finalize(&h, out, XSL_HASH_SIZE);
}

void xsl_address_hash_sqisign(const uint8_t *public_key, XslHash out)
{
    hash("scruple-addr-v1", public_key, XSL_SQISIGN_KEY_BYTES, out);
}

int xsl_address_hash_multisig(uint8_t threshold, size_t key_count, const uint8_t *keys, XslHash out)
{
    if (!keys || !out || !threshold || threshold > key_count || key_count > XSL_MAX_MULTISIG_KEYS)
        return 0;
    for (size_t i = 1; i < key_count; ++i) {
        if (memcmp(keys + (i - 1) * XSL_SQISIGN_KEY_BYTES, keys + i * XSL_SQISIGN_KEY_BYTES,
                   XSL_SQISIGN_KEY_BYTES) >= 0) return 0;
    }
    uint8_t body[2 + XSL_MAX_MULTISIG_KEYS * XSL_SQISIGN_KEY_BYTES];
    body[0] = threshold;
    body[1] = (uint8_t)key_count;
    size_t n = key_count * XSL_SQISIGN_KEY_BYTES;
    memcpy(body + 2, keys, n);
    hash("scruple-addr-v2", body, n + 2, out);
    return 1;
}

void xsl_wire_auth_hash(const XslWireAuth *auth, XslHash out)
{
    if (auth->version == 1) {
        xsl_address_hash_sqisign(auth->keys, out);
    } else {
        /* The immediately preceding wire bytes are threshold and key count. */
        hash("scruple-addr-v2", auth->keys - 2,
             2 + auth->key_count * XSL_SQISIGN_KEY_BYTES, out);
    }
}

void xsl_wire_txid(const uint8_t *data, size_t body_len, XslHash out)
{
    hash("scruple-txid-v1", data, body_len, out);
}

static void ids(const uint8_t *data, size_t body_len, size_t len, XslTxIds *out)
{
    xsl_wire_txid(data, body_len, out->txid);
    hash("scruple-wtxid-v1", data, len, out->wtxid);
}

void xsl_rbf_shrink_sighash(const XslHash old_txid, const XslHash new_txid, XslHash out)
{
    uint8_t ids[2 * XSL_HASH_SIZE];
    memcpy(ids, old_txid, XSL_HASH_SIZE);
    memcpy(ids + XSL_HASH_SIZE, new_txid, XSL_HASH_SIZE);
    hash("scruple-rbf-shrink-v1", ids, sizeof ids, out);
}

void xsl_header_id(const XslHeader *header, XslHash out)
{
    uint8_t bytes[XSL_HEADER_SIZE];
    xsl_header_encode(header, bytes);
    hash("scruple-header-v1", bytes, sizeof bytes, out);
}

XslWireStatus xsl_tx_ids(const uint8_t *data, size_t len, XslTxIds *out)
{
    XslTxWire tx;
    XslWireStatus status = xsl_tx_inspect(data, len, &tx);
    if (status == XSL_WIRE_OK) ids(data, tx.body_len, len, out);
    return status;
}

XslWireStatus xsl_spend_sighash(const uint8_t *data, size_t len,
                                const XslSpentOutput *spent, size_t count, XslHash out)
{
    XslTxWire tx;
    XslWireStatus status = xsl_tx_inspect(data, len, &tx);
    if (status != XSL_WIRE_OK) return status;
    if (tx.is_coinbase || tx.input_count != count) return XSL_WIRE_BOUNDS;

    xsl_wire_spend_sighash(data, tx.body_len, spent, count, out);
    return XSL_WIRE_OK;
}

void xsl_wire_spend_sighash(const uint8_t *data, size_t body_len,
                            const XslSpentOutput *spent, size_t count, XslHash out)
{
    XslHash txid;
    blake3_hasher h;
    static const char domain[] = "scruple-sighash-v1";
    xsl_wire_txid(data, body_len, txid);
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, domain, sizeof domain - 1);
    blake3_hasher_update(&h, txid, sizeof txid);
    for (size_t i = 0; i < count; ++i) {
        uint8_t amount[XSL_VARINT_MAX];
        size_t n = xsl_varint_encode(spent[i].amount, amount);
        blake3_hasher_update(&h, spent[i].creating_txid, XSL_HASH_SIZE);
        blake3_hasher_update(&h, &spent[i].address_version, 1);
        blake3_hasher_update(&h, spent[i].address_hash, XSL_HASH_SIZE);
        blake3_hasher_update(&h, amount, n);
    }
    blake3_hasher_finalize(&h, out, XSL_HASH_SIZE);
}

typedef struct {
    /* A slot exists for each set bit in the leaf count, lowest height first.
     * 15 slots suffice for the maximum decoded count (10,000). */
    size_t count;
    unsigned equal_levels;
    XslHash slot[15];
} Merkle;

static void parent(const XslHash left, const XslHash right, XslHash out)
{
    uint8_t pair[2 * XSL_HASH_SIZE];
    memcpy(pair, left, XSL_HASH_SIZE);
    memcpy(pair + XSL_HASH_SIZE, right, XSL_HASH_SIZE);
    hash("scruple-merkle-node", pair, sizeof pair, out);
}

static void append(Merkle *tree, const XslHash id)
{
    XslHash leaf;
    size_t height = 0;
    hash("scruple-merkle-leaf", id, XSL_HASH_SIZE, leaf);
    for (size_t n = tree->count++; (n & 1u) != 0; n >>= 1, ++height) {
        if (memcmp(tree->slot[height], leaf, XSL_HASH_SIZE) == 0)
            tree->equal_levels |= 1u << height;
        parent(tree->slot[height], leaf, leaf);
    }
    memcpy(tree->slot[height], leaf, XSL_HASH_SIZE);
}

static int root(const Merkle *tree, XslHash out)
{
    size_t n = tree->count;
    size_t height = 0;
    if (!n) {
        memset(out, 0, XSL_HASH_SIZE);
        return 0;
    }
    unsigned equal = tree->equal_levels;
    while ((n & 1u) == 0) {
        ++height;
        n >>= 1;
    }
    memcpy(out, tree->slot[height], XSL_HASH_SIZE);
    /* Promote the incomplete right branch to each occupied left height. */
    for (size_t left = height + 1; (n >>= 1) != 0; ++left) {
        if ((n & 1u) == 0) continue;
        while (height < left) {
            parent(out, out, out);
            ++height;
        }
        if (memcmp(tree->slot[left], out, XSL_HASH_SIZE) == 0) equal |= 1u << left;
        parent(tree->slot[left], out, out);
        ++height;
    }
    /* Final root pairs and synthetic odd-leaf padding are not counted as a
     * duplicate pair. Match the reference's row-length > 2 rule. */
    for (unsigned level = 0; equal && tree->count > ((size_t)2 << level); ++level)
        if ((equal >> level) & 1u) return 1;
    return 0;
}

typedef struct { Merkle tx, witness; } BlockTrees;

static void visit_tx(void *context, const uint8_t *data, size_t body_len, size_t len)
{
    BlockTrees *trees = context;
    XslTxIds digest;
    ids(data, body_len, len, &digest);
    append(&trees->tx, digest.txid);
    append(&trees->witness, digest.wtxid);
}

XslWireStatus xsl_block_summary_checked(const uint8_t *data, size_t len, XslBlockWire *block,
                                        XslHash out, int *ambiguous)
{
    BlockTrees trees = {0};
    XslWireStatus status = xsl_scan_block(data, len, block, visit_tx, &trees);
    if (status == XSL_WIRE_OK) {
        uint8_t roots[2 * XSL_HASH_SIZE];
        int tx_ambiguous = root(&trees.tx, roots);
        int witness_ambiguous = root(&trees.witness, roots + XSL_HASH_SIZE);
        if (ambiguous) *ambiguous = tx_ambiguous || witness_ambiguous;
        hash("scruple-block-root-v1", roots, sizeof roots, out);
    }
    return status;
}

XslWireStatus xsl_block_summary(const uint8_t *data, size_t len, XslBlockWire *block, XslHash out)
{
    return xsl_block_summary_checked(data, len, block, out, NULL);
}

XslWireStatus xsl_block_root(const uint8_t *data, size_t len, XslHash out)
{
    XslBlockWire block;
    return xsl_block_summary(data, len, &block, out);
}

const XslNetworkParams *xsl_network_params(XslNetwork network)
{
    static const XslNetworkParams values[] = {
        {"scruple-mainnet-genesis-v1", 1796421600, 0x1e0fffff, 0x1f7fffff, 24},
        {"scruple-testnet-genesis-v1", 1796256000, 0x1f0fffff, 0x207fffff, 6},
        {"scruple-devnet-genesis-v1", 1796256000, 0x200fffff, 0x207fffff, 2}
    };
    return (unsigned)network <= XSL_DEVNET ? &values[network] : NULL;
}

int xsl_genesis(XslNetwork network, uint8_t block[static XSL_GENESIS_SIZE], XslHash seed)
{
    const XslNetworkParams *params = xsl_network_params(network);
    if (!params) return 0;
    uint8_t message[sizeof "scruple-mainnet-genesis-v1" - 1 + 8] = {0};
    uint8_t amount[XSL_VARINT_MAX];
    XslHeader h = {0};
    uint8_t *tx = block + XSL_HEADER_SIZE + 1;
    size_t label_len = strlen(params->label);
    h.version = 1;
    h.timestamp = params->genesis_time;
    h.target_bits = params->initial_bits;
    xsl_header_encode(&h, block);
    memcpy(message, params->label, label_len);
    memcpy(message + label_len, block + XSL_HEADER_TIMESTAMP_OFFSET, 8);
    hash("scruple-genesis-v1", message, label_len + 8, h.prev_hash);
    hash("scruple-rx-genesis", message, label_len + 8, seed);
    block[XSL_HEADER_SIZE] = 1;
    tx[0] = 1; tx[1] = 0; tx[2] = 1; tx[3] = 1;
    memcpy(tx + 4, h.prev_hash, XSL_HASH_SIZE);
    size_t amount_len = xsl_varint_encode(100000000, amount);
    memcpy(tx + 4 + XSL_HASH_SIZE, amount, amount_len);
    if (xsl_block_root(block, XSL_GENESIS_SIZE, h.merkle_root) != XSL_WIRE_OK) return 0;
    xsl_header_encode(&h, block);
    return 1;
}
