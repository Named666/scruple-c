#include "wallet_append.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_lock.h"
#include "wallet_write_internal.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t hi, receive, change;
    uint32_t max_even, max_odd;
    int has_even, has_odd;
    uint32_t count;
} Indices;

static uint32_t max(uint32_t a, uint32_t b) { return a > b ? a : b; }

static int normalize(Indices *i, int hd)
{
    if (!hd) {
        if (i->has_even || i->has_odd) {
            uint32_t last = max(i->max_even, i->max_odd);
            if (last == UINT32_MAX) return 0;
            i->hi = max(i->hi, last + 1);
        }
        return 1;
    }
    /* Older HD JSON only stored the joint cursor. Port the Rust normalization
     * before deriving, including checked arithmetic and separated even/odd cursors. */
    if (!i->change && (!i->receive || i->count)) {
        if ((i->has_even && i->max_even > UINT32_MAX - 2) ||
            (i->has_odd && i->max_odd > UINT32_MAX - 2) ||
            i->hi == UINT32_MAX) return 0;
        i->receive = max(i->has_even ? i->max_even + 2 : 0, i->hi + (i->hi % 2));
        i->change = max(i->has_odd ? i->max_odd + 2 : 1, i->hi + !(i->hi % 2));
    } else {
        if (i->receive == UINT32_MAX) return 0;
        i->receive += i->receive % 2;
        i->change += !(i->change % 2);
        if (!i->receive && i->has_even) {
            if (i->max_even > UINT32_MAX - 2) return 0;
            i->receive = i->max_even + 2;
        }
    }
    return i->receive <= UINT32_MAX - 2;
}

static int optional_u32(XslJsonView v, uint32_t *out)
{
    if (!v.start) { *out = 0; return 1; }
    return xsl_wallet_u32(v, out);
}

static int read_indices(XslJsonView fields[static 6], Indices *i)
{
    XslJsonArray keys;
    XslJsonView row;
    if (!optional_u32(fields[3], &i->hi) || !optional_u32(fields[4], &i->receive) ||
        !optional_u32(fields[5], &i->change) || !xsl_json_array(fields[2], &keys)) return 0;
    int next;
    XslWalletPublicKey key = {0};
    while ((next = xsl_json_next(&keys, &row)) > 0) {
        if (!xsl_wallet_read_key(row, &key, 1)) return 0;
        if (key.indexed && key.index % 2) {
            i->has_odd = 1;
            i->max_odd = max(i->max_odd, key.index);
        } else if (key.indexed) {
            i->has_even = 1;
            i->max_even = max(i->max_even, key.index);
        }
        ++i->count;
    }
    return next == 0;
}

static int reuse_key(XslJsonView array, uint32_t index, char *address)
{
    XslJsonArray keys;
    if (!xsl_json_array(array, &keys)) return 0;
    XslJsonView row;
    XslWalletPublicKey key = {0};
    while (xsl_json_next(&keys, &row) > 0) {
        if (!xsl_wallet_read_key(row, &key, 0)) return 0;
        if (key.indexed && key.index == index) {
            strcpy(address, key.address);
            return 1;
        }
    }
    return 0;
}

static int updated_payload(XslJsonView payload, XslWalletBytes *out, XslWalletReceive *receive)
{
    static const char *const names[] = {
        "master_seed_hex", "mnemonic_entropy_hex", "keys",
        "next_index", "next_receive_index", "next_change_index"
    };
    XslJsonView f[6];
    if (!xsl_json_fields(payload, names, f, 6)) return 0;
    int hd = !xsl_json_null(f[0]);
    Indices i = {0};
    if (!read_indices(f, &i) || !normalize(&i, hd)) return 0;

    unsigned char seed[64] = {0};
    char record[XSL_WALLET_RECORD_MAX + 1], numbers[3][16], missing[128];
    int ok = 0;
    if (!xsl_wallet_read_hd(f[0], f[1], seed)) goto done;
    receive->index = hd ? i.receive : i.count;
    XslWalletEdit edits[5];
    size_t count = 0;
    if (!hd || !reuse_key(f[2], i.receive, receive->address)) {
        size_t skip = i.count != 0;
        record[0] = ',';
        size_t n = xsl_wallet_make_record(hd ? seed : NULL, i.receive, record + skip,
                                           sizeof record - skip, receive->address);
        if (!n) goto done;
        edits[count++] = (XslWalletEdit){xsl_wallet_span(f[2].end - 1, 0), xsl_wallet_span(record, n + skip)};
    }
    if (hd) {
        i.receive += 2;
        i.hi = max(i.receive, i.change);
    }
    uint32_t counters[] = {i.hi, i.receive, i.change};
    size_t n_missing = 0;
    for (size_t j = 0; j < 3; ++j) {
        int n = snprintf(numbers[j], sizeof numbers[j], "%" PRIu32, counters[j]);
        if (n < 0 || (size_t)n >= sizeof numbers[j]) goto done;
        if (f[j + 3].start)
            edits[count++] = (XslWalletEdit){f[j + 3], xsl_wallet_span(numbers[j], (size_t)n)};
        else {
            int m = snprintf(missing + n_missing, sizeof missing - n_missing,
                             ",\"%s\":%s", names[j + 3], numbers[j]);
            if (m < 0 || (size_t)m >= sizeof missing - n_missing) goto done;
            n_missing += (size_t)m;
        }
    }
    if (n_missing)
        edits[count++] = (XslWalletEdit){xsl_wallet_span(payload.end - 1, 0), xsl_wallet_span(missing, n_missing)};
    ok = xsl_wallet_edit(payload, edits, count, out);
done:
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    xsl_wallet_crypto_wipe(record, sizeof record);
    return ok;
}

XslWalletAppendResult xsl_wallet_append_receive(const char *path, XslWalletPassphrase pass,
                                                void *ctx, XslWalletReceive *out)
{
    XslWalletLock lock;
    XslWalletLockStatus locked = xsl_wallet_lock_acquire(path, &lock);
    if (locked != XSL_WALLET_LOCK_OK)
        return locked == XSL_WALLET_LOCK_BUSY ? XSL_WALLET_APPEND_BUSY : XSL_WALLET_APPEND_IO;
    XslWalletDocument doc;
    XslWalletViewResult read = xsl_wallet_document_load(path, 1, pass, ctx, &doc);
    XslWalletAppendResult result = XSL_WALLET_APPEND_IO;
    XslWalletBytes payload = {0}, file = {0};
    XslWalletReceive next = {0};
    if (read == XSL_WALLET_VIEW_AUTH) result = XSL_WALLET_APPEND_AUTH;
    else if (read == XSL_WALLET_VIEW_INVALID) result = XSL_WALLET_APPEND_INVALID;
    else if (read == XSL_WALLET_VIEW_OK) {
        if (!updated_payload(doc.payload, &payload, &next)) result = XSL_WALLET_APPEND_INVALID;
        else if (xsl_wallet_edit_envelope(&doc, payload, &file) &&
                 xsl_wallet_file_replace_private_0600(path, file.data, file.size, &doc.identity) ==
                     XSL_WALLET_FILE_OK) {
            *out = next;
            result = XSL_WALLET_APPEND_OK;
        }
    }
    xsl_wallet_bytes_wipe(payload);
    xsl_wallet_bytes_wipe(file);
    xsl_wallet_document_wipe(&doc);
    xsl_wallet_lock_release(&lock);
    return result;
}
