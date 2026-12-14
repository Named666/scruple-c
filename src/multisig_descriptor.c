#include "multisig_descriptor.h"
#include "blake3.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int compare_keys(const void *a, const void *b)
{
    return memcmp(a, b, XSL_SQISIGN_KEY_BYTES);
}

int xsl_multisig_descriptor(uint8_t threshold, size_t count, const uint8_t *keys,
                            XslMultisigDescriptor *out)
{
    if (!out || !keys || !threshold || threshold > count || count > XSL_MAX_MULTISIG_KEYS) return 0;
    XslMultisigDescriptor result = {.threshold = threshold, .key_count = (uint8_t)count};
    memcpy(result.keys, keys, count * XSL_SQISIGN_KEY_BYTES);
    qsort(result.keys, count, sizeof result.keys[0], compare_keys);
    for (size_t i = 1; i < count; ++i)
        if (!compare_keys(result.keys[i - 1], result.keys[i])) return 0;
    *out = result;
    return 1;
}

static uint32_t read_be32(const uint8_t *in)
{
    return (uint32_t)in[0] << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | in[3];
}

int xsl_multisig_identity(XslNetwork net, const XslMultisigDescriptor *desc, XslMultisigIdentity *out)
{
    if (!desc || !out) return 0;
    uint8_t network;
    switch (net) {
    case XSL_MAINNET: network = 0; break;
    case XSL_TESTNET: network = 1; break;
    case XSL_DEVNET: network = 2; break;
    default: return 0;
    }
    XslMultisigIdentity result = {0};
    if (!xsl_address_hash_multisig(desc->threshold, desc->key_count, (const uint8_t *)&desc->keys, result.hash) ||
        !xsl_address_format_bech32m(net, 2, result.hash, result.address, sizeof result.address)) return 0;
    uint8_t fields[] = {network, desc->threshold, desc->key_count};
    uint8_t digest[8];
    static const char domain[] = "scruple-ms-fingerprint-v1";
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, domain, sizeof domain - 1);
    blake3_hasher_update(&h, fields, sizeof fields);
    blake3_hasher_update(&h, result.hash, sizeof result.hash);
    blake3_hasher_finalize(&h, digest, sizeof digest);
    if (snprintf(result.security_code, sizeof result.security_code, "%04" PRIu32 "-%04" PRIu32,
                 read_be32(digest) % UINT32_C(10000), read_be32(digest + 4) % UINT32_C(10000)) != 9) return 0;
    result.auth_bytes = 4 + desc->key_count * (size_t)XSL_SQISIGN_KEY_BYTES +
                        desc->threshold * (size_t)(1 + XSL_SQISIGN_SIG_BYTES);
    *out = result;
    return 1;
}
