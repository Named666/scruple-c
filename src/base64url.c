#include "base64url.h"

static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int sextet(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    return c == '-' ? 62 : c == '_' ? 63 : -1;
}

int xsl_base64url_decode(const char *text, size_t n, uint8_t *out, size_t cap, size_t *written)
{
    if (!written || (!text && n) || n % 4 == 1) return 0;
    const size_t tail = n % 4, size = (n / 4) * 3 + (tail ? tail - 1 : 0);
    if (out && cap < size) return 0;
    for (size_t i = 0; i < n; ++i)
        if (sextet((unsigned char)text[i]) < 0) return 0;
    if ((tail == 2 && (sextet((unsigned char)text[n-1]) & 15)) ||
        (tail == 3 && (sextet((unsigned char)text[n-1]) & 3))) return 0;
    if (out) {
        uint32_t bits = 0;
        unsigned available = 0;
        for (size_t i = 0, j = 0; i < n; ++i) {
            bits = (bits << 6) | (unsigned)sextet((unsigned char)text[i]);
            available += 6;
            if (available >= 8) {
                available -= 8;
                out[j++] = (uint8_t)(bits >> available);
            }
        }
    }
    *written = size;
    return 1;
}

int xsl_base64url_encode(const uint8_t *bytes, size_t n, char *out, size_t cap, size_t *written)
{
    const size_t tail = n % 3, extra = tail ? tail + 1 : 0;
    if (!written || (!bytes && n) || n / 3 > (SIZE_MAX - 1 - extra) / 4) return 0;
    const size_t size = (n / 3) * 4 + extra;
    if (out && cap <= size) return 0;
    if (out) {
        uint32_t bits = 0;
        unsigned available = 0;
        size_t j = 0;
        for (size_t i = 0; i < n; ++i) {
            bits = (bits << 8) | bytes[i];
            available += 8;
            while (available >= 6) {
                available -= 6;
                out[j++] = alphabet[(bits >> available) & 63];
            }
        }
        if (available) out[j++] = alphabet[(bits << (6 - available)) & 63];
        out[j] = '\0';
    }
    *written = size;
    return 1;
}
