#include "wallet_byoe.h"
#include "wallet_crypto.h"
#include "utf8proc.h"

#include <math.h>
#include <stdlib.h>

static int whitespace(int32_t cp)
{
    return (cp >= 9 && cp <= 13) || cp == 0x20 || cp == 0x85 ||
        cp == 0xa0 || cp == 0x1680 || (cp >= 0x2000 && cp <= 0x200a) ||
        cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000;
}

static int compare32(const void *p, const void *q)
{
    uint32_t a = *(const uint32_t *)p, b = *(const uint32_t *)q;
    return (a > b) - (a < b);
}

static int compare64(const void *p, const void *q)
{
    uint64_t a = *(const uint64_t *)p, b = *(const uint64_t *)q;
    return (a > b) - (a < b);
}

static int pure_text_ready(uint32_t *chars, size_t n)
{
    if (!n) return 0;
    uint64_t pairs[SCRUPLE_BYOE_MAX_BYTES];
    for (size_t i = 1; i < n; ++i) pairs[i - 1] = ((uint64_t)chars[i - 1] << 32) | chars[i];
    qsort(pairs, n - 1, sizeof *pairs, compare64);
    size_t effective = n > 1 ? 2 : 1;
    for (size_t i = 1; i + 1 < n; ++i) if (pairs[i] != pairs[i - 1]) ++effective;
    xsl_wallet_crypto_wipe(pairs, (n - 1) * sizeof *pairs);

    qsort(chars, n, sizeof *chars, compare32);
    double shannon = 0.0;
    for (size_t offset = 0; offset < n;) {
        size_t next = offset + 1;
        while (next < n && chars[next] == chars[offset]) ++next;
        double frequency = (double)(next - offset) / (double)n;
        shannon -= frequency * log2(frequency);
        offset = next;
    }
    return shannon * (double)effective >= 256.0;
}

XslWalletEntropyStatus scruple_wallet_byoe(ScrupleByoeSource source, const char *text,
    int mix_os_rng, uint8_t output[static XSL_WALLET_ENTROPY_BYTES])
{
    if (!text) return XSL_WALLET_ENTROPY_INVALID;
    size_t bytes = 0;
    while (bytes <= SCRUPLE_BYOE_MAX_BYTES && text[bytes]) ++bytes;
    if (!bytes || bytes > SCRUPLE_BYOE_MAX_BYTES) return XSL_WALLET_ENTROPY_INVALID;

    XslWalletEntropyStatus result = XSL_WALLET_ENTROPY_INVALID;
    uint8_t entropy[XSL_WALLET_ENTROPY_BYTES];
    uint32_t chars[SCRUPLE_BYOE_MAX_BYTES];
    char hex[67] = {0};
    size_t count = 0, length = 0;
    const uint8_t *raw = (const uint8_t *)text;
    for (size_t offset = 0; offset < bytes;) {
        int32_t cp;
        utf8proc_ssize_t width = utf8proc_iterate(raw + offset, (utf8proc_ssize_t)(bytes - offset), &cp);
        if (width <= 0) goto done;
        if (source == SCRUPLE_BYOE_HEX && !whitespace(cp)) {
            if (cp > 127 || length >= sizeof hex - 1) goto done;
            hex[length++] = (char)cp;
        }
        if (source == SCRUPLE_BYOE_TEXT && !mix_os_rng) chars[count++] = (uint32_t)cp;
        offset += (size_t)width;
    }

    switch (source) {
    case SCRUPLE_BYOE_DICE: result = xsl_wallet_entropy_dice(text, mix_os_rng, entropy); break;
    case SCRUPLE_BYOE_COINS: result = xsl_wallet_entropy_coins(text, mix_os_rng, entropy); break;
    case SCRUPLE_BYOE_HEX: result = xsl_wallet_entropy_hex(hex, mix_os_rng, entropy); break;
    case SCRUPLE_BYOE_TEXT:
        if (!mix_os_rng && (bytes < 32 || !pure_text_ready(chars, count)))
            result = XSL_WALLET_ENTROPY_TOO_SHORT;
        else result = xsl_wallet_entropy_text(text, mix_os_rng, entropy);
        break;
    }
    if (result == XSL_WALLET_ENTROPY_OK)
        for (size_t i = 0; i < sizeof entropy; ++i) output[i] = entropy[i];
done:
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    xsl_wallet_crypto_wipe(chars, count * sizeof *chars);
    xsl_wallet_crypto_wipe(hex, sizeof hex);
    return result;
}
