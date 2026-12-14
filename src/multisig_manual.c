#include "multisig_manual.h"
#include "sqisign.h"

#include <string.h>

typedef struct { const unsigned char *data; size_t len; } Span;

/* Rust trim() recognizes Unicode White_Space; accept only those exact
 * UTF-8 sequences here. Interior bytes must still be hexadecimal. */
static size_t space(const unsigned char *p, size_t n)
{
    if (!n) return 0;
    if (*p == 32 || (*p >= 9 && *p <= 13)) return 1;
    if (n >= 2 && p[0] == 0xc2 && (p[1] == 0x85 || p[1] == 0xa0)) return 2;
    if (n < 3) return 0;
    if ((p[0] == 0xe1 && p[1] == 0x9a && p[2] == 0x80) ||
        (p[0] == 0xe2 && p[1] == 0x80 &&
          ((p[2] >= 0x80 && p[2] <= 0x8a) || p[2] == 0xa8 || p[2] == 0xa9 || p[2] == 0xaf)) ||
        (p[0] == 0xe2 && p[1] == 0x81 && p[2] == 0x9f) ||
        (p[0] == 0xe3 && p[1] == 0x80 && p[2] == 0x80)) return 3;
    return 0;
}

static Span trim(Span s)
{
    size_t next, from = 0, end = 0;
    while ((next = space(s.data + from, s.len - from))) from += next;
    for (size_t i = from; i < s.len;) {
        next = space(s.data + i, s.len - i);
        if (next) i += next;
        else end = ++i;
    }
    return (Span){s.data + from, end > from ? end - from : 0};
}

static int hex(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

XslMultisigManualStatus xsl_multisig_derive_manual(XslNetwork network, uint8_t threshold,
                                                 const char *text, size_t len,
                                                 XslMultisigIdentity *out)
{
    if (!text || !out || len > XSL_MULTISIG_TEXT_MAX || memchr(text, 0, len))
        return XSL_MULTISIG_MANUAL_INVALID;
    Span lines[XSL_MAX_MULTISIG_KEYS];
    size_t count = 0;
    const unsigned char *bytes = (const unsigned char *)text;
    while (len) {
        const unsigned char *lf = memchr(bytes, '\n', len);
        size_t line = lf ? (size_t)(lf - bytes) : len;
        Span key = trim((Span){bytes, line});
        if (key.len && key.data[0] != '#') {
            if (count == XSL_MAX_MULTISIG_KEYS) return XSL_MULTISIG_MANUAL_TOO_MANY;
            lines[count++] = key;
        }
        size_t skip = line + (lf != NULL);
        bytes += skip;
        len -= skip;
    }
    if (!count) return XSL_MULTISIG_MANUAL_EMPTY;
    uint8_t keys[XSL_MAX_MULTISIG_KEYS * XSL_SQISIGN_KEY_BYTES];
    for (size_t i = 0; i < count; ++i) {
        if (lines[i].len != 2 * XSL_SQISIGN_KEY_BYTES) return XSL_MULTISIG_MANUAL_HEX;
        for (size_t j = 0; j < XSL_SQISIGN_KEY_BYTES; ++j) {
            int hi = hex(lines[i].data[2*j]), lo = hex(lines[i].data[2*j+1]);
            if (hi < 0 || lo < 0) return XSL_MULTISIG_MANUAL_HEX;
            keys[i * XSL_SQISIGN_KEY_BYTES + j] = (uint8_t)(hi * 16 + lo);
        }
    }
    XslMultisigDescriptor descriptor;
    if (!xsl_multisig_descriptor(threshold, count, keys, &descriptor)) return XSL_MULTISIG_MANUAL_POLICY;
    for (size_t i = 0; i < descriptor.key_count; ++i)
        if (!xsl_sqi_validate_public_curve(descriptor.keys[i])) return XSL_MULTISIG_MANUAL_CURVE;
    return xsl_multisig_identity(network, &descriptor, out) ?
           XSL_MULTISIG_MANUAL_OK : XSL_MULTISIG_MANUAL_INVALID;
}
