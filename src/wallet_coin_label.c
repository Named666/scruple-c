#include "wallet_coin_label.h"
#include "wallet_write_internal.h"
#include "utf8proc.h"

#include <inttypes.h>
#include <string.h>

static int whitespace(utf8proc_int32_t c)
{
    return (c >= 9 && c <= 13) || c == 0x20 || c == 0x85 || c == 0xa0 ||
           c == 0x1680 || (c >= 0x2000 && c <= 0x200a) ||
           c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000;
}

enum { LABEL_INPUT_LIMIT = 4096 };

static int trimmed(const char *draft, size_t *first, size_t *last)
{
    size_t n = 0;
    while (n <= LABEL_INPUT_LIMIT && draft[n]) ++n;
    if (n > LABEL_INPUT_LIMIT) return 0;
    *first = n;
    *last = n;
    for (size_t i = 0; i < n;) {
        utf8proc_int32_t c;
        utf8proc_ssize_t width = utf8proc_iterate((const unsigned char *)draft + i,
                                                 (utf8proc_ssize_t)(n - i), &c);
        if (width < 1) return 0;
        size_t next = i + (size_t)width;
        if (!whitespace(c)) {
            if (*first == n) *first = i;
            *last = next;
        }
        i = next;
    }
    return *last - *first < XSL_WALLET_COIN_LABEL_BYTES;
}

static size_t encode(char *out, const unsigned char *p, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    char *w = out;
    *w++ = '"';
    for (size_t i = 0; i < size; ++i) {
        const unsigned char c = p[i];
        if (c < 0x20) {
            memcpy(w, "\\u00", 4);
            w += 4;
            *w++ = hex[c >> 4];
            *w++ = hex[c & 15];
        } else {
            if (c == '"' || c == '\\') *w++ = '\\';
            *w++ = (char)c;
        }
    }
    *w++ = '"';
    return (size_t)(w - out);
}

XslCoinEdit xsl_wallet_edit_coin_label(XslJsonView payload, const XslOutPoint *point,
    const char *observed, const char *draft, XslWalletBytes *out)
{
    static const char *const fields[] = {"labels"};
    XslJsonView labels[1];
    size_t first, last;
    if (!point || !observed || !draft || !out ||
        !trimmed(draft, &first, &last) || !xsl_json_fields(payload, fields, labels, 1))
        return XSL_COIN_EDIT_INVALID;
    size_t n = last - first;
    char name[48];
    int width = snprintf(name, sizeof name, "%" PRIu64 ":%" PRIu32 ":%" PRIu32,
                         point->height, point->tx_index, point->out_index);
    if (width < 0 || (size_t)width >= sizeof name) return XSL_COIN_EDIT_INVALID;
    XslJsonView prior = {0}, key, value, target = {0}, existing = {0};
    int following = 0;
    if (labels[0].start) {
        XslJsonMembers members;
        if (!xsl_json_members(labels[0], &members)) return XSL_COIN_EDIT_INVALID;
        int next;
        while ((next = xsl_json_member_next(&members, &key, &value)) > 0) {
            char decoded[sizeof name];
            size_t len;
            if (!xsl_json_utf8(key, NULL, 0, &len)) return XSL_COIN_EDIT_INVALID;
            if (len == (size_t)width && xsl_json_utf8(key, decoded, sizeof decoded, &len) &&
                !memcmp(decoded, name, len)) {
                if (existing.start) return XSL_COIN_EDIT_INVALID;
                existing = value;
                target = (XslJsonView){prior.start ? prior.end : key.start, value.end};
                following = !prior.start;
            } else if (following) {
                target.end = key.start;
                following = 0;
            }
            prior = value;
        }
        if (next < 0) return XSL_COIN_EDIT_INVALID;
    }
    char checked[XSL_WALLET_COIN_LABEL_BYTES] = {0};
    size_t checked_size = 0;
    if (existing.start && (!xsl_json_utf8(existing, checked, sizeof checked, &checked_size) ||
                           memchr(checked, 0, checked_size))) return XSL_COIN_EDIT_INVALID;
    if (strcmp(checked, observed)) return XSL_COIN_EDIT_STALE;
    if ((!existing.start && !n) || (n && checked_size == n && !memcmp(checked, draft + first, n)))
        return XSL_COIN_EDIT_UNCHANGED;

    char inserted[6 * XSL_WALLET_COIN_LABEL_BYTES + 80];
    size_t used = 0;
    if (n && !existing.start) {
        if (!labels[0].start) {
            XslJsonMembers m;
            if (!xsl_json_members(payload, &m)) return XSL_COIN_EDIT_INVALID;
            int has_field = xsl_json_member_next(&m, &key, &value);
            if (has_field < 0) return XSL_COIN_EDIT_INVALID;
            if (has_field) inserted[used++] = ',';
            memcpy(inserted + used, "\"labels\":{", 10);
            used += 10;
        } else if (prior.start) inserted[used++] = ',';
        inserted[used++] = '"';
        memcpy(inserted + used, name, (size_t)width);
        used += (size_t)width;
        inserted[used++] = '"';
        inserted[used++] = ':';
        target = xsl_wallet_span(labels[0].start ? labels[0].end - 1 : payload.end - 1, 0);
    } else if (n) target = existing;
    if (n) {
        used += encode(inserted + used, (const unsigned char *)draft + first, n);
        if (!labels[0].start) inserted[used++] = '}';
    }
    XslWalletEdit edit = {target, xsl_wallet_span(inserted, used)};
    XslWalletBytes result = {0};
    if (!xsl_wallet_edit(payload, &edit, 1, &result)) return XSL_COIN_EDIT_RESOURCES;
    *out = result;
    return XSL_COIN_EDIT_CHANGED;
}
