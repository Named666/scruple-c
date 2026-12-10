#include "address.h"

#include <string.h>
#include <ctype.h>

static const char *const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const uint32_t generators[5] = {
    0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
};
static const uint32_t bech32m_constant = 0x2bc830a3u;

static const char *network_hrp(XslNetwork net)
{
    switch (net) {
    case XSL_MAINNET: return "xsl";
    case XSL_TESTNET: return "txsl";
    case XSL_DEVNET: return "dxsl";
    default: return NULL;
    }
}

static int supported_version(uint8_t version)
{
    return version == 1 || version == 2;
}

static uint32_t polymod_step(uint32_t pre)
{
    const uint32_t top = pre >> 25;
    uint32_t value = (pre & 0x1ffffffu) << 5;
    for (unsigned i = 0; i < 5; ++i)
        if ((top >> i) & 1u) value ^= generators[i];
    return value;
}

static uint32_t hrp_polymod(const char *hrp)
{
    uint32_t chk = 1;
    const size_t len = strlen(hrp);
    for (size_t i = 0; i < len; ++i) chk = polymod_step(chk) ^ ((unsigned char)hrp[i] >> 5);
    chk = polymod_step(chk);
    for (size_t i = 0; i < len; ++i) chk = polymod_step(chk) ^ ((unsigned char)hrp[i] & 31u);
    return chk;
}

static size_t convert_bits(const uint8_t *input, size_t input_len,
                           unsigned from, unsigned to, int pad,
                           uint8_t *output, size_t output_cap)
{
    uint32_t acc = 0;
    unsigned bits = 0;
    const uint32_t maxv = (1u << to) - 1u;
    const uint32_t max_acc = (1u << (from + to - 1u)) - 1u;
    size_t out = 0;
    for (size_t i = 0; i < input_len; ++i) {
        if ((input[i] >> from) != 0) return 0;
        acc = ((acc << from) | input[i]) & max_acc;
        bits += from;
        while (bits >= to) {
            bits -= to;
            if (out >= output_cap) return 0;
            output[out++] = (uint8_t)((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits && out >= output_cap) return 0;
        if (bits) output[out++] = (uint8_t)((acc << (to - bits)) & maxv);
    } else if (bits >= from || ((acc << (to - bits)) & maxv) != 0) {
        return 0;
    }
    return out;
}

static int charset_value(unsigned char c)
{
    for (int i = 0; i < 32; ++i)
        if ((unsigned char)charset[i] == c) return i;
    return -1;
}

int xsl_address_format_bech32m(XslNetwork network, uint8_t version,
                               const uint8_t hash[static 32],
                               char *output, size_t capacity)
{
    const char *hrp = network_hrp(network);
    if (!hrp || !supported_version(version) || !output) return 0;
    uint8_t data[53], values[59];
    data[0] = version;
    size_t n = convert_bits(hash, 32, 8, 5, 1, data + 1, sizeof data - 1);
    if (n != 52) return 0;
    memcpy(values, data, 53);
    uint32_t chk = hrp_polymod(hrp);
    for (size_t i = 0; i < 53; ++i) chk = polymod_step(chk) ^ data[i];
    for (unsigned i = 0; i < 6; ++i) chk = polymod_step(chk);
    chk ^= bech32m_constant;
    for (unsigned i = 0; i < 6; ++i)
        values[53 + i] = (uint8_t)((chk >> (5u * (5u - i))) & 31u);
    const size_t hrp_len = strlen(hrp);
    const size_t needed = hrp_len + 1 + sizeof values + 1;
    if (capacity < needed) return 0;
    memcpy(output, hrp, hrp_len);
    output[hrp_len] = '1';
    for (size_t i = 0; i < sizeof values; ++i)
        output[hrp_len + 1 + i] = charset[values[i]];
    output[needed - 1] = '\0';
    return 1;
}

int xsl_address_format_legacy(uint8_t version, const uint8_t hash[static 32],
                              char *output, size_t capacity)
{
    static const char hex[] = "0123456789abcdef";
    if (!supported_version(version) || !output || capacity < 72) return 0;
    output[0] = 'x'; output[1] = 's'; output[2] = 'l';
    output[3] = (char)('0' + version); output[4] = ':';
    for (size_t i = 0; i < 32; ++i) {
        output[5 + 2 * i] = hex[hash[i] >> 4];
        output[6 + 2 * i] = hex[hash[i] & 15];
    }
    output[69] = '\0';
    return 1;
}

static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_legacy(const char *s, uint8_t *version, uint8_t hash[32])
{
    if (strlen(s) != 69 || memcmp(s, "xsl", 3) != 0 || s[4] != ':' ||
        (s[3] != '1' && s[3] != '2')) return 0;
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_value((unsigned char)s[5 + 2 * i]);
        int lo = hex_value((unsigned char)s[6 + 2 * i]);
        if (hi < 0 || lo < 0) return 0;
        hash[i] = (uint8_t)((hi << 4) | lo);
    }
    *version = (uint8_t)(s[3] - '0');
    return 1;
}

int xsl_address_parse(const char *address, int *network_out, uint8_t *version_out,
                      uint8_t hash_out[static 32])
{
    if (!address || !network_out || !version_out) return 0;
    while (*address && isspace((unsigned char)*address)) ++address;
    size_t length = strlen(address);
    while (length && isspace((unsigned char)address[length - 1])) --length;
    if (length > 90 || length == 0) return 0;
    char trimmed[91];
    memcpy(trimmed, address, length);
    trimmed[length] = '\0';
    address = trimmed;
    if (strchr(address, ':')) {
        uint8_t v;
        if (!parse_legacy(address, &v, hash_out)) return 0;
        *network_out = -1;
        *version_out = v;
        return 1;
    }
    int has_lower = 0, has_upper = 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)address[i];
        if (c < 33 || c > 126) return 0;
        if (c >= 'a' && c <= 'z') has_lower = 1;
        if (c >= 'A' && c <= 'Z') has_upper = 1;
    }
    if (has_lower && has_upper) return 0;
    char lower[91];
    for (size_t i = 0; i <= length; ++i) {
        unsigned char c = (unsigned char)address[i];
        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : (char)c;
    }
    const char *sep = strrchr(lower, '1');
    if (!sep || sep == lower) return 0;
    const size_t hrp_len = (size_t)(sep - lower);
    char hrp[5];
    if (hrp_len >= sizeof hrp) return 0;
    memcpy(hrp, lower, hrp_len); hrp[hrp_len] = '\0';
    int network;
    if (!strcmp(hrp, "xsl")) network = XSL_MAINNET;
    else if (!strcmp(hrp, "txsl")) network = XSL_TESTNET;
    else if (!strcmp(hrp, "dxsl")) network = XSL_DEVNET;
    else return 0;
    const char *payload = sep + 1;
    size_t payload_len = length - hrp_len - 1;
    if (payload_len < 7 || payload_len > 59) return 0;
    uint8_t values[90];
    for (size_t i = 0; i < payload_len; ++i) {
        int v = charset_value((unsigned char)payload[i]);
        if (v < 0) return 0;
        values[i] = (uint8_t)v;
    }
    uint32_t chk = hrp_polymod(hrp);
    for (size_t i = 0; i < payload_len; ++i) chk = polymod_step(chk) ^ values[i];
    if (chk != bech32m_constant) return 0;
    const size_t data_len = payload_len - 6;
    if (data_len < 1 || !supported_version(values[0])) return 0;
    uint8_t decoded[40];
    size_t decoded_len = convert_bits(values + 1, data_len - 1, 5, 8, 0,
                                      decoded, sizeof decoded);
    if (decoded_len != 32) return 0;
    memcpy(hash_out, decoded, 32);
    *network_out = network;
    *version_out = values[0];
    return 1;
}
