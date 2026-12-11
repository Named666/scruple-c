#include "wallet_write_internal.h"

#include <stdlib.h>
#include <string.h>

XslJsonView xsl_wallet_span(const void *ptr, size_t n)
{
    const unsigned char *start = ptr;
    return (XslJsonView){start, start + n};
}

int xsl_wallet_edit(XslJsonView source, XslWalletEdit *edits, size_t count, XslWalletBytes *out)
{
    /* A handful of disjoint value replacements; unchanged bytes are copied once. */
    for (size_t i = 1; i < count; ++i) {
        XslWalletEdit key = edits[i];
        size_t j = i;
        while (j && edits[j-1].target.start > key.target.start) {
            edits[j] = edits[j-1];
            --j;
        }
        edits[j] = key;
    }

    size_t size = (size_t)(source.end - source.start);
    const unsigned char *from = source.start;
    for (size_t i = 0; i < count; ++i) {
        XslWalletEdit e = edits[i];
        if (e.target.start < from || e.target.end < e.target.start ||
            e.target.end > source.end) return 0;
        from = e.target.end;
        size -= (size_t)(e.target.end - e.target.start);
        size_t n = (size_t)(e.value.end - e.value.start);
        if (size > XSL_WALLET_FILE_MAX || n > XSL_WALLET_FILE_MAX - size) return 0;
        size += n;
    }
    out->data = malloc(size ? size : 1);
    if (!out->data) return 0;
    out->size = size;
    unsigned char *to = out->data;
    from = source.start;
    for (size_t i = 0; i < count; ++i) {
        XslWalletEdit e = edits[i];
        size_t n = (size_t)(e.target.start - from);
        memcpy(to, from, n);
        to += n;
        n = (size_t)(e.value.end - e.value.start);
        memcpy(to, e.value.start, n);
        to += n;
        from = e.target.end;
    }
    memcpy(to, from, (size_t)(source.end - from));
    return 1;
}

int xsl_wallet_edit_envelope(const XslWalletDocument *doc, XslWalletBytes payload,
                            XslWalletBytes *out)
{
    XslJsonView inner = xsl_wallet_span(payload.data, payload.size);
    if (!doc->wrapped) return xsl_wallet_make_envelope(inner, NULL, out);
    XslJsonView source = xsl_wallet_span(doc->file.data, doc->file.size);
    if (!doc->encrypted) {
        XslWalletEdit edit = {doc->payload, inner};
        return xsl_wallet_edit(source, &edit, 1, out);
    }
    XslWalletBytes fresh = {0};
    if (!xsl_wallet_make_envelope(inner, doc->passphrase, &fresh)) return 0;
    XslJsonView envelope, f[XSL_WALLET_FIELDS];
    int ok = xsl_json_object(fresh.data, fresh.size, &envelope) && xsl_wallet_envelope_fields(envelope, f);
    XslWalletEdit edits[6];
    for (size_t i = 0; ok && i < 6; ++i) {
        size_t j = XSL_WALLET_FIELD_COST_M + i;
        if (!f[j].start || !doc->fields[j].start) ok = 0;
        else edits[i] = (XslWalletEdit){doc->fields[j], f[j]};
    }
    if (ok) ok = xsl_wallet_edit(source, edits, 6, out);
    xsl_wallet_bytes_wipe(fresh);
    return ok;
}

