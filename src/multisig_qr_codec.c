#include "multisig_qr_internal.h"
#include "blake3.h"

#include <string.h>

int xsl_msqr_take(XslMsQrReader *r, void *dest, size_t n)
{
    if (n > r->left) return 0;
    memcpy(dest, r->p, n);
    r->p += n;
    r->left -= n;
    return 1;
}

int xsl_msqr_get_string(XslMsQrReader *r, char *out, size_t cap)
{
    uint8_t n;
    if (!xsl_msqr_take(r, &n, 1) || n >= cap || !xsl_msqr_take(r, out, n) || memchr(out, 0, n)) return 0;
    out[n] = 0;
    return 1;
}

size_t xsl_msqr_length(const char *text, size_t cap)
{
    const char *end = memchr(text, 0, cap);
    return end ? (size_t)(end - text) : cap;
}

int xsl_msqr_label(const char label[static XSL_MSQR_LABEL + 1])
{
    const unsigned char *p = (const unsigned char *)label;
    size_t n = xsl_msqr_length(label, XSL_MSQR_LABEL + 1);
    if (n > XSL_MSQR_LABEL) return 0;
    for (size_t i = 0; i < n;) {
        const unsigned a = p[i++];
        if (a < 0x20 || a == 0x7f) return 0;
        if (a < 0x80) continue;
        size_t more;
        if (a >= 0xc2 && a <= 0xdf) more = 1;
        else if (a >= 0xe0 && a <= 0xef) more = 2;
        else if (a >= 0xf0 && a <= 0xf4) more = 3;
        else return 0;
        if (n - i < more) return 0;
        const unsigned b = p[i];
        if ((a == 0xe0 && b < 0xa0) || (a == 0xed && b >= 0xa0) ||
            (a == 0xf0 && b < 0x90) || (a == 0xf4 && b >= 0x90)) return 0;
        while (more--) if ((p[i++] & 0xc0) != 0x80) return 0;
    }
    return 1;
}

void xsl_msqr_tag(uint8_t dst[static XSL_MSQR_TAG], uint8_t kind, const uint8_t *data, size_t n)
{
    static const char domain[] = "scruple-ms-qr-v1";
    blake3_hasher hash;
    blake3_hasher_init(&hash);
    blake3_hasher_update(&hash, domain, sizeof domain - 1);
    blake3_hasher_update(&hash, &kind, 1);
    blake3_hasher_update(&hash, data, n);
    blake3_hasher_finalize(&hash, dst, XSL_MSQR_TAG);
}

uint8_t *xsl_msqr_put_string(uint8_t *out, const char *text)
{
    size_t n = strlen(text); /* bounded by valid() */
    *out++ = (uint8_t)n;
    memcpy(out, text, n);
    return out + n;
}

int xsl_msqr_prefix(const char *text, uint8_t kind)
{
    const uint8_t prefix[] = {'x','s','l','m','s','1',':',kind,':'};
    for (size_t i = 0; i < XSL_MSQR_PREFIX; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        if (c != (unsigned char)prefix[i]) return 0;
    }
    return 1;
}
