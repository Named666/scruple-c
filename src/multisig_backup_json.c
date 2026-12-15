#include "multisig_backup_json.h"
#include "base64url.h"
#include "multisig_qr_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include "json_view.h"
#include "sqisign.h"

#include <stdlib.h>
#include <string.h>

typedef struct { const unsigned char *p; size_t n; } Span;

static size_t rust_space(const unsigned char *p, size_t n)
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

static Span trim(const void *p, size_t n)
{
    Span text = {p, n};
    size_t step, from = 0, end = 0;
    while ((step = rust_space(text.p + from, n - from))) from += step;
    for (size_t i = from; i < n;) {
        step = rust_space(text.p + i, n - i);
        if (step) i += step;
        else end = ++i;
    }
    return (Span){text.p + from, end > from ? end - from : 0};
}

static unsigned char ascii_lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

static int equals(Span value, const char *literal, int fold)
{
    if (value.n != strlen(literal)) return 0;
    for (size_t i = 0; i < value.n; ++i)
        if ((fold ? ascii_lower(value.p[i]) : value.p[i]) != (unsigned char)literal[i]) return 0;
    return 1;
}

static int hex(unsigned char c, int fold)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (fold) c = ascii_lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static int unhex(Span s, uint8_t *out, size_t n, int fold)
{
    if (s.n != 2*n) return 0;
    for (size_t i = 0; i < n; ++i) {
        int hi = hex(s.p[2*i], fold), lo = hex(s.p[2*i+1], fold);
        if (hi < 0 || lo < 0) return 0;
        out[i] = (uint8_t)(16 * hi + lo);
    }
    return 1;
}

/* Return owned string storage after JSON decoding. The entire document is
 * already bounded; decoded strings never exceed their encoded token length. */
static char *decode(XslJsonView v, size_t *n)
{
    size_t z;
    if (!v.start || !xsl_json_utf8(v, NULL, 0, &z) || z >= XSL_BACKUP_JSON_MAX) return NULL;
    char *s = malloc(z + 1);
    if (!s) return NULL;
    if (!xsl_json_utf8(v, s, z + 1, n)) { free(s); return NULL; }
    return s;
}

static int required_string(XslJsonView v)
{
    size_t n;
    return v.start && xsl_json_utf8(v, NULL, 0, &n);
}

static int string_equals(XslJsonView v, const char *expected, int trim_fold)
{
    if (!expected) return 0;
    size_t n;
    char *s = decode(v, &n);
    if (!s) return 0;
    int good = equals(trim_fold ? trim(s, n) : (Span){(const unsigned char *)s,n},
                      expected, trim_fold);
    free(s);
    return good;
}

static int hex_field(XslJsonView v, uint8_t *out, size_t len, int trimmed_fold)
{
    size_t n;
    char *s = decode(v, &n);
    if (!s) return 0;
    int good = unhex(trimmed_fold ? trim(s,n) : (Span){(const unsigned char *)s,n}, out, len, trimmed_fold);
    free(s);
    return good;
}

static int optional_pool(XslJsonView v, const uint8_t **out, uint32_t *count)
{
    if (!v.start || xsl_json_null(v)) return 1;
    size_t n, bytes = 0;
    char *s = decode(v, &n);
    if (!s) return 0;
    Span tr = trim(s, n);
    int good = xsl_base64url_decode((const char *)tr.p, tr.n, NULL, 0, &bytes) &&
               bytes % XSL_SQISIGN_KEY_BYTES == 0 &&
               bytes / XSL_SQISIGN_KEY_BYTES <= XSL_VAULT_MAX_POOL;
    uint8_t *keys = NULL;
    if (good && bytes) {
        keys = malloc(bytes);
        good = keys && xsl_base64url_decode((const char *)tr.p, tr.n, keys, bytes, &bytes);
    }
    free(s);
    if (!good) { free(keys); return 0; }
    *out = keys;
    *count = (uint32_t)(bytes / XSL_SQISIGN_KEY_BYTES);
    return 1;
}

static const char *const cosigner_names[] = {
    "label", "role", "pubkey_hex", "pubkey_pool_b64", "backup_reserve_b64"
};
static const char *const vault_fields[] = {
    "id", "name", "threshold", "cosigners", "created_at", "account",
    "next_receive_index", "next_change_index"
};

static int cosigner(XslJsonView v, XslMultisigPublicPool *p)
{
    static const char *const roles[] = {"desktop","phone","offline_backup","other"};
    XslJsonView f[5];
    uint8_t key[XSL_SQISIGN_KEY_BYTES];
    if (!xsl_json_fields(v, cosigner_names, f, 5) || !required_string(f[0]) ||
        !hex_field(f[2], key, sizeof key, 1)) return 0;
    int role_ok = 0;
    for (size_t i = 0; i < sizeof roles / sizeof *roles; ++i)
        if (string_equals(f[1], roles[i], 0)) { role_ok = 1; break; }
    if (!role_ok || !optional_pool(f[3], &p->active, &p->active_count) ||
        !optional_pool(f[4], &p->reserve, &p->reserve_count)) return 0;
    if (p->active_count) return !memcmp(p->active, key, sizeof key);
    uint8_t *first = malloc(sizeof key);
    if (!first) return 0;
    memcpy(first, key, sizeof key);
    p->active = first;
    p->active_count = 1;
    return 1;
}

static int optional_u32(XslJsonView v, uint64_t *out)
{
    return !v.start || (xsl_json_uint(v, out) && *out <= UINT32_MAX);
}

typedef struct {
    XslMultisigPublicPool pools[XSL_MAX_MULTISIG_KEYS];
    XslMultisigPublicVault vault;
    XslMultisigCursors cursors;
    XslJsonView name;
    XslHash id;
} DecodedVault;

static void release_pools(DecodedVault *d)
{
    for (size_t i = 0; i < XSL_MAX_MULTISIG_KEYS; ++i) {
        free((void *)d->pools[i].active);
        free((void *)d->pools[i].reserve);
    }
}

/* On failure d may own a partial decode; callers always release it. */
static XslBackupCheck decode_vault(XslJsonView value, DecodedVault *d,
    int (*cancelled)(void *), void *context)
{
    XslJsonArray list;
    XslJsonView f[8], member;
    uint64_t threshold, account = 0, receive = 0, change = 1, unused;
    if (!xsl_json_fields(value, vault_fields, f, 8) || !hex_field(f[0], d->id, sizeof d->id, 0) ||
        !required_string(f[1]) || !xsl_json_uint(f[2], &threshold) || !threshold ||
        threshold > XSL_MAX_MULTISIG_KEYS || !xsl_json_array(f[3], &list) ||
        !xsl_json_uint(f[4], &unused) || !optional_u32(f[5], &account) ||
        !optional_u32(f[6], &receive) || !optional_u32(f[7], &change)) return XSL_BACKUP_INVALID;
    size_t count = 0;
    int next;
    while ((next = xsl_json_next(&list, &member)) > 0) {
        if (cancelled && cancelled(context)) return XSL_BACKUP_CANCELLED;
        if (count == XSL_MAX_MULTISIG_KEYS || !cosigner(member, &d->pools[count])) return XSL_BACKUP_INVALID;
        ++count;
    }
    if (next < 0 || count < threshold) return XSL_BACKUP_INVALID;
    d->vault = (XslMultisigPublicVault){(uint8_t)threshold, (uint32_t)account, count, d->pools};
    d->cursors = (XslMultisigCursors){(uint32_t)receive, (uint32_t)change};
    d->name = f[1];
    return XSL_BACKUP_OK;
}

static const char *network_name(XslNetwork network)
{
    return network == XSL_MAINNET ? "mainnet" :
           network == XSL_TESTNET ? "testnet" : network == XSL_DEVNET ? "devnet" : NULL;
}

static XslBackupCheck verify(const unsigned char *json, size_t n,
    XslNetwork expected, int (*cancelled)(void *), void *context, XslBackupPreview *out,
    XslJsonView *verified_vault)
{
    static const char *const cfg[] = {"format","network","vault","security_code","checksum_hex"};
    const char *net = network_name(expected);
    XslJsonView root, c[5];
    XslHash checksum;
    if (!json || !out || !net || n > XSL_BACKUP_JSON_MAX) return XSL_BACKUP_INVALID;
    if (cancelled && cancelled(context)) return XSL_BACKUP_CANCELLED;
    if (!xsl_json_object(json, n, &root) || !xsl_json_fields(root, cfg, c, 5) ||
        !string_equals(c[0], "scruple-vault-config-v1", 0) || !string_equals(c[1], net, 1) ||
        !hex_field(c[4], checksum, sizeof checksum, 1)) return XSL_BACKUP_INVALID;
    size_t code_len;
    char *code = decode(c[3], &code_len);
    if (!code) return XSL_BACKUP_INVALID;
    Span normalized = trim(code, code_len);
    char trimmed_code[XSL_VAULT_SECURITY_CODE_CAP];
    if (normalized.n != sizeof trimmed_code - 1 || memchr(normalized.p, 0, normalized.n)) {
        free(code);
        return XSL_BACKUP_CODE;
    }
    memcpy(trimmed_code, normalized.p, normalized.n);
    trimmed_code[normalized.n] = '\0';
    free(code);
    DecodedVault decoded = {0};
    XslBackupCheck result = decode_vault(c[2], &decoded, cancelled, context);
    if (result == XSL_BACKUP_OK) {
        const XslMultisigPublicVault *v = &decoded.vault;
        XslBackupPreview preview = {.network = expected, .account = v->account,
            .threshold = v->threshold, .cosigner_count = (uint8_t)v->count,
            .active_count = decoded.pools[0].active_count};
        result = xsl_multisig_backup_check(expected, v, decoded.id, trimmed_code, checksum,
                                          cancelled, context, &preview.identity);
        if (result == XSL_BACKUP_OK) {
            *out = preview;
            if (verified_vault) *verified_vault = c[2];
        }
    }
    release_pools(&decoded);
    return result;
}

XslBackupCheck xsl_multisig_backup_preview(const unsigned char *json, size_t n,
    XslNetwork expected, int (*cancelled)(void *), void *context, XslBackupPreview *out)
{
    return verify(json, n, expected, cancelled, context, out, NULL);
}

static int selected_curves(const XslMultisigPublicVault *vault, uint32_t index)
{
    XslMultisigDescriptor desc;
    if (!xsl_multisig_pool_descriptor(vault, index, &desc)) return 0;
    for (size_t i = 0; i < desc.key_count; ++i)
        if (!xsl_sqi_validate_public_curve(desc.keys[i])) return 0;
    return 1;
}

static int public_name(XslJsonView v, char out[static XSL_SAVED_VAULT_NAME_CAP])
{
    size_t n;
    char *text = decode(v, &n);
    if (!text) return 0;
    size_t size = n < XSL_SAVED_VAULT_NAME_CAP ? n : XSL_SAVED_VAULT_NAME_CAP - 1;
    while (size && size < n && ((unsigned char)text[size] & 0xc0u) == 0x80u) --size;
    for (size_t i = 0; i < size; ++i) {
        unsigned char c = (unsigned char)text[i];
        out[i] = (c < 32 || c == 127) ? ' ' : text[i];
    }
    out[size] = 0;
    free(text);
    return 1;
}

int xsl_multisig_saved_vault_summary(XslJsonView vault, XslNetwork network, XslSavedVault *out)
{
    if (!out) return 0;
    DecodedVault d = {0};
    int ok = decode_vault(vault, &d, NULL, NULL) == XSL_BACKUP_OK;
    if (ok) {
        XslHash unused;
        XslMultisigDescriptor base;
        XslSavedVault result = {.cursors = d.cursors,
            .policy = {.network = network, .account = d.vault.account,
                       .threshold = d.vault.threshold, .cosigner_count = (uint8_t)d.vault.count,
                       .active_count = d.pools[0].active_count}};
        ok = xsl_multisig_pool_checksum(network, &d.vault, d.id, unused) &&
             xsl_multisig_pool_descriptor(&d.vault, 0, &base) &&
             xsl_multisig_identity(network, &base, &result.policy.identity) &&
             xsl_multisig_saved_receive(network, &d.vault, d.cursors, &result.receive) &&
             selected_curves(&d.vault, 0) &&
             (!result.receive.index || selected_curves(&d.vault, result.receive.index)) &&
             public_name(d.name, result.name);
        if (ok) *out = result;
    }
    release_pools(&d);
    return ok;
}

int xsl_multisig_saved_vault_receive(XslJsonView vault, XslNetwork network,
    XslMultisigSeenQuery query, void *context, XslMultisigReceive *out, int *legacy)
{
    if (!out || !legacy) return 0;
    DecodedVault d = {0};
    XslHash validated;
    XslMultisigReceive address;
    const int ok = decode_vault(vault, &d, NULL, NULL) == XSL_BACKUP_OK &&
        xsl_multisig_pool_checksum(network, &d.vault, d.id, validated) &&
        xsl_multisig_next_unused_batch(network, &d.vault, d.cursors, 0, query, context, &address) &&
        selected_curves(&d.vault, address.index);
    if (ok) {
        *out = address;
        *legacy = d.pools[0].active_count == 1;
    }
    release_pools(&d);
    return ok;
}

static void copy_owner_slot(const DecodedVault *d, const XslMultisigDescriptor *desc,
    uint32_t index, XslSavedVaultOwnerSlot *out)
{
    *out = (XslSavedVaultOwnerSlot){.account = d->vault.account, .index = index,
        .active_count = d->pools[0].active_count, .descriptor = *desc};
    for (size_t j = 0; j < d->vault.count; ++j) {
        memcpy(out->primary[j], d->pools[j].active, XSL_SQISIGN_KEY_BYTES);
        memcpy(out->at_slot[j], d->pools[j].active + (size_t)index * XSL_SQISIGN_KEY_BYTES,
            XSL_SQISIGN_KEY_BYTES);
    }
}

static int owner_shape(const XslCosignApproval *owner, const XslMultisigDescriptor *desc)
{
    if (owner->threshold != desc->threshold || owner->key_count != desc->key_count ||
        owner->valid_key_mask >> desc->key_count) return 0;
    unsigned verified = 0;
    for (unsigned bit = 0; bit < desc->key_count; ++bit)
        verified += (owner->valid_key_mask >> bit) & 1u;
    return verified == owner->valid;
}

XslSavedVaultMatchStatus xsl_multisig_saved_vault_review(XslJsonView saved, XslNetwork network,
    const XslCosignApproval *owners, size_t owner_count, const XslOutput *outputs, size_t output_count,
    int (*cancelled)(void *), void *context, XslSavedVaultVisitOwner visit, void *visit_context,
    XslSavedVaultOutputMatch *out)
{
    if (!owners || !owner_count || owner_count > XSL_MAX_TX_IO || !outputs ||
        !output_count || output_count > XSL_COSIGN_OUTPUTS || !out) return XSL_VAULT_MATCH_INVALID;
    if (cancelled && cancelled(context)) return XSL_VAULT_MATCH_CANCELLED;
    DecodedVault d = {0};
    XslBackupCheck decoded = decode_vault(saved,&d,cancelled,context);
    XslSavedVaultMatchStatus status = decoded == XSL_BACKUP_CANCELLED ?
        XSL_VAULT_MATCH_CANCELLED : XSL_VAULT_MATCH_INVALID;
    XslHash validated;
    if (decoded != XSL_BACKUP_OK || !xsl_multisig_pool_checksum(network,&d.vault,d.id,validated)) goto done;
    XslSavedVaultOutputMatch result = {0};
    int input_match = 0;
    for (uint32_t index = 0; index < d.pools[0].active_count; ++index) {
        if (cancelled && cancelled(context)) { status = XSL_VAULT_MATCH_CANCELLED; goto done; }
        XslMultisigDescriptor desc;
        XslHash hash;
        if (!xsl_multisig_pool_descriptor(&d.vault,index,&desc) ||
            !xsl_address_hash_multisig(desc.threshold,desc.key_count,(const uint8_t *)desc.keys,hash))
            goto done;
        int match = 0;
        size_t owner_index = owner_count;
        if (visit || !input_match)
            for (size_t i = 0; i < owner_count; ++i)
                if (owners[i].version == 2 && !memcmp(owners[i].address,hash,sizeof hash)) {
                    input_match = match = 1;
                    owner_index = i;
                    break;
                }
        for (size_t i = 0; i < output_count; ++i)
            if (outputs[i].version == 2 && !memcmp(outputs[i].address,hash,sizeof hash))
                result.returns_to_vault[i] = match = 1;
        if (match && !selected_curves(&d.vault,index)) goto done;
        if (visit && owner_index < owner_count) {
            if (!owner_shape(&owners[owner_index], &desc)) goto done;
            XslSavedVaultOwnerSlot slot;
            copy_owner_slot(&d, &desc, index, &slot);
            visit(visit_context, owner_index, &slot);
        }
    }
    if (cancelled && cancelled(context)) { status = XSL_VAULT_MATCH_CANCELLED; goto done; }
    if (!input_match) { status = XSL_VAULT_MATCH_UNRELATED; goto done; }
    uint64_t sum = 0;
    for (size_t i = 0; i < output_count; ++i) {
        if (!outputs[i].amount || (outputs[i].version != 1 && outputs[i].version != 2) ||
            UINT64_MAX - sum < outputs[i].amount) goto done;
        sum += outputs[i].amount;
        if (result.returns_to_vault[i]) result.vault_total += outputs[i].amount;
    }
    result.external_total = sum - result.vault_total;
    *out = result;
    status = XSL_VAULT_MATCH_OK;
done:
    release_pools(&d);
    return status;
}

XslSavedVaultMatchStatus xsl_multisig_saved_vault_match_outputs(XslJsonView saved, XslNetwork network,
    const XslCosignApproval *owners, size_t owner_count, const XslOutput *outputs, size_t output_count,
    int (*cancelled)(void *), void *context, XslSavedVaultOutputMatch *out)
{
    return xsl_multisig_saved_vault_review(saved, network, owners, owner_count, outputs, output_count,
        cancelled, context, NULL, NULL, out);
}

XslSavedVaultMatchStatus xsl_multisig_saved_vault_owner_slot(XslJsonView saved, XslNetwork network,
    const XslCosignApproval *owner, int (*cancelled)(void *), void *context,
    XslSavedVaultOwnerSlot *out)
{
    if (!owner || !out) return XSL_VAULT_MATCH_INVALID;
    if (owner->version != 2) return XSL_VAULT_MATCH_UNRELATED;
    if (cancelled && cancelled(context)) return XSL_VAULT_MATCH_CANCELLED;
    DecodedVault d = {0};
    XslBackupCheck decoded = decode_vault(saved, &d, cancelled, context);
    XslSavedVaultMatchStatus status = decoded == XSL_BACKUP_CANCELLED ?
        XSL_VAULT_MATCH_CANCELLED : XSL_VAULT_MATCH_INVALID;
    XslHash validated;
    if (decoded != XSL_BACKUP_OK || !xsl_multisig_pool_checksum(network, &d.vault, d.id, validated))
        goto done;
    for (uint32_t i = 0; i < d.pools[0].active_count; ++i) {
        if (cancelled && cancelled(context)) { status = XSL_VAULT_MATCH_CANCELLED; goto done; }
        XslHash hash;
        XslMultisigDescriptor desc;
        if (!xsl_multisig_pool_descriptor(&d.vault, i, &desc) ||
            !xsl_address_hash_multisig(desc.threshold, desc.key_count, (const uint8_t *)desc.keys, hash))
            goto done;
        if (memcmp(owner->address, hash, sizeof hash)) continue;
        if (!owner_shape(owner, &desc) || !selected_curves(&d.vault, i)) goto done;
        if (cancelled && cancelled(context)) { status = XSL_VAULT_MATCH_CANCELLED; goto done; }
        copy_owner_slot(&d, &desc, i, out);
        status = XSL_VAULT_MATCH_OK;
        goto done;
    }
    status = XSL_VAULT_MATCH_UNRELATED;
done:
    release_pools(&d);
    return status;
}

struct XslBackupRecord {
    XslBackupPreview preview;
    size_t len;
    unsigned char json[];
};

typedef struct { unsigned char *p, *end; } Writer;

static int write_bytes(Writer *w, const void *p, size_t n)
{
    if ((size_t)(w->end - w->p) < n) return 0;
    memcpy(w->p, p, n);
    w->p += n;
    return 1;
}

static int literal(Writer *w, const char *p)
{
    return write_bytes(w, p, strlen(p));
}

static int field(Writer *w, int index, const char *name)
{
    return (!index || literal(w, ",")) && literal(w, "\"") &&
           literal(w, name) && literal(w, "\":");
}

static int token(Writer *w, XslJsonView t)
{
    return write_bytes(w, t.start, (size_t)(t.end - t.start));
}

static int emit_cosigners(Writer *w, XslJsonView cosigners)
{
    XslJsonArray entries;
    XslJsonView entry, parts[5];
    if (!xsl_json_array(cosigners, &entries) || !literal(w, "[")) return 0;
    int item, i = 0;
    while ((item = xsl_json_next(&entries, &entry)) > 0) {
        if ((i++ && !literal(w, ",")) || !literal(w, "{") ||
            !xsl_json_fields(entry, cosigner_names, parts, 5)) return 0;
        for (int j = 0; j < 5; ++j)
            if (parts[j].start && (!field(w, j, cosigner_names[j]) || !token(w, parts[j]))) return 0;
        if (!literal(w, "}")) return 0;
    }
    return item == 0 && literal(w, "]");
}

static int emit_vault(Writer *w, XslJsonView vault)
{
    XslJsonView f[8];
    if (!xsl_json_fields(vault, vault_fields, f, 8) || !literal(w, "{")) return 0;
    for (int i = 0; i < 8; ++i) {
        if (!f[i].start) continue;
        if (!field(w, i, vault_fields[i])) return 0;
        if (!(i == 3 ? emit_cosigners(w, f[i]) : token(w, f[i]))) return 0;
    }
    return literal(w, "}");
}

static int hex_bytes(Writer *w, const uint8_t *bytes, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    if (n > (size_t)(w->end - w->p) / 2) return 0;
    for (size_t i = 0; i < n; ++i) {
        *w->p++ = (uint8_t)digits[bytes[i] >> 4];
        *w->p++ = (uint8_t)digits[bytes[i] & 15u];
    }
    return 1;
}

XslBackupCheck xsl_multisig_backup_export(const unsigned char *json, size_t n,
    XslNetwork network, int (*cancelled)(void *), void *context,
    unsigned char **out, size_t *length)
{
    const char *net = network_name(network);
    /* Wrapper overhead bounded by 256 (format, network, short code, 64 hex). */
    enum { WRAPPER = 256 };
    if (!net || !json || !out || !length || n > XSL_BACKUP_JSON_MAX - WRAPPER)
        return XSL_BACKUP_INVALID;
    if (cancelled && cancelled(context)) return XSL_BACKUP_CANCELLED;
    XslJsonView vault;
    if (!xsl_json_object(json, n, &vault)) return XSL_BACKUP_INVALID;
    DecodedVault d = {0};
    XslBackupCheck result = decode_vault(vault, &d, cancelled, context);
    XslMultisigDescriptor first;
    XslMultisigIdentity identity;
    XslHash checksum;
    if (result == XSL_BACKUP_OK) {
        if (!xsl_multisig_pool_descriptor(&d.vault, 0, &first) ||
            !xsl_multisig_identity(network, &first, &identity) ||
            !xsl_multisig_pool_checksum(network, &d.vault, d.id, checksum)) {
            result = XSL_BACKUP_INVALID;
        } else {
            result = xsl_multisig_backup_check(network, &d.vault, d.id,
                identity.security_code, checksum, cancelled, context, &identity);
        }
    }
    release_pools(&d);
    if (result != XSL_BACKUP_OK) return result;
    unsigned char *buffer = malloc(n + WRAPPER + 1);
    if (!buffer) return XSL_BACKUP_INVALID;
    Writer w = {buffer, buffer + n + WRAPPER};
    if (!literal(&w, "{\"format\":\"scruple-vault-config-v1\",\"network\":\"") ||
        !literal(&w, net) || !literal(&w, "\",\"vault\":") ||
        !emit_vault(&w, vault) || !literal(&w, ",\"security_code\":\"") ||
        !literal(&w, identity.security_code) || !literal(&w, "\",\"checksum_hex\":\"") ||
        !hex_bytes(&w, checksum, sizeof checksum) || !literal(&w, "\"}")) {
        free(buffer);
        return XSL_BACKUP_INVALID;
    }
    if (cancelled && cancelled(context)) {
        free(buffer);
        return XSL_BACKUP_CANCELLED;
    }
    *w.p = 0;
    *out = buffer;
    *length = (size_t)(w.p - buffer);
    return XSL_BACKUP_OK;
}

XslBackupCheck xsl_multisig_backup_record_prepare(const unsigned char *json, size_t n,
    XslNetwork network, int (*cancelled)(void *), void *context, XslBackupRecord **out)
{
    if (!out) return XSL_BACKUP_INVALID;
    XslJsonView vault;
    XslBackupPreview preview;
    XslBackupCheck valid = verify(json, n, network, cancelled, context, &preview, &vault);
    if (valid != XSL_BACKUP_OK) return valid;
    const size_t cap = (size_t)(vault.end - vault.start);
    XslBackupRecord *record = malloc(sizeof *record + cap + 1);
    if (!record) return XSL_BACKUP_INVALID;
    Writer w = {record->json, record->json + cap};
    if (!emit_vault(&w, vault)) { free(record); return XSL_BACKUP_INVALID; }
    if (cancelled && cancelled(context)) { free(record); return XSL_BACKUP_CANCELLED; }
    record->preview = preview;
    record->len = (size_t)(w.p - record->json);
    record->json[record->len] = 0;
    *out = record;
    return XSL_BACKUP_OK;
}

/* The typed format already validated the name and labels (no ASCII control
 * characters); escape JSON delimiters while preserving the validated UTF-8. */
static int quoted_label(Writer *w, const char *name, const char *fallback)
{
    size_t n = strlen(name);
    xsl_msqr_trim(&name, &n);
    if (!n) { name = fallback; n = strlen(name); }
    if (!literal(w, "\"")) return 0;
    for (size_t i = 0; i < n; ++i) {
        if ((name[i] == '"' || name[i] == '\\') && !literal(w, "\\")) return 0;
        if (!write_bytes(w, name+i, 1)) return 0;
    }
    return literal(w, "\"");
}

static int packed(Writer *w, const char *field_name, const uint8_t *keys, uint32_t count)
{
    size_t n;
    if (!field(w, 1, field_name) || !literal(w, "\"") ||
        !xsl_base64url_encode(keys, (size_t)count * XSL_SQISIGN_KEY_BYTES, (char *)w->p,
                              (size_t)(w->end-w->p), &n)) return 0;
    w->p += n;
    return literal(w, "\"");
}

static int write_final_record(Writer *w, const XslMultisigFinal *f,
                              const XslHash id, uint64_t created_at,
                              int (*cancelled)(void *), void *context, int *stopped)
{
    static const char *const roles[] = {"desktop", "phone", "offline_backup", "other"};
    static const char *const fallback[] = {"Desktop PC", "Phone", "Paper Backup", "Cosigner"};
    char name[32], number[144];
    int n = snprintf(name, sizeof name, "%u-of-%u Vault", (unsigned)f->threshold, (unsigned)f->count);
    if (n < 0 || (size_t)n >= sizeof name || !literal(w, "{\"id\":\"") ||
        !hex_bytes(w,id,XSL_HASH_SIZE) || !literal(w, "\",\"name\":") || !quoted_label(w,f->name,name)) return 0;
    n = snprintf(number, sizeof number, ",\"threshold\":%u,\"cosigners\":[", (unsigned)f->threshold);
    if (n < 0 || (size_t)n >= sizeof number || !write_bytes(w, number, (size_t)n)) return 0;
    for (size_t i = 0; i < f->count; ++i) {
        if (cancelled && cancelled(context)) { *stopped = 1; return 0; }
        const XslMultisigPublicPool *pool = &f->pools[i];
        if ((i && !literal(w, ",")) || !literal(w, "{\"label\":") ||
            !quoted_label(w,f->labels[i],fallback[f->roles[i]]) || !literal(w, ",\"role\":\"") ||
            !literal(w,roles[f->roles[i]]) || !literal(w, "\",\"pubkey_hex\":\"") ||
            !hex_bytes(w,pool->active,XSL_SQISIGN_KEY_BYTES) || !literal(w, "\"") ||
            (pool->active_count > 1 && !packed(w,"pubkey_pool_b64",pool->active,pool->active_count)) ||
            (pool->reserve_count && !packed(w,"backup_reserve_b64",pool->reserve,pool->reserve_count)) ||
            !literal(w, "}")) return 0;
    }
    n = snprintf(number, sizeof number, "],\"created_at\":%" PRIu64 ",\"account\":%" PRIu32
        ",\"next_receive_index\":0,\"next_change_index\":1}", created_at, f->account);
    return n > 0 && (size_t)n < sizeof number && write_bytes(w, number, (size_t)n);
}

XslBackupCheck xsl_multisig_backup_record_from_final(const XslMultisigFinal *f,
    XslNetwork network, const uint8_t session[8], const uint8_t key[XSL_SQISIGN_KEY_BYTES],
    uint64_t created_at, int (*cancelled)(void *), void *context, XslBackupRecord **out)
{
    static const uint8_t zero[8] = {0};
    if (!out || !session || !key || !memcmp(session,zero,sizeof zero)) return XSL_BACKUP_INVALID;
    XslMultisigFinalView view;
    XslMultisigFinalStatus status = xsl_multisig_final_inspect(f, network, session, key, cancelled, context, &view);
    if (status == XSL_MS_FINAL_CANCELLED) return XSL_BACKUP_CANCELLED;
    if (status == XSL_MS_FINAL_BAD_CURVE) return XSL_BACKUP_CURVE;
    if (status != XSL_MS_FINAL_OK || view.known_key_index < 0) return XSL_BACKUP_INVALID;
    size_t cap = 1024 + 512 * (size_t)f->count;
    for (size_t i = 0; i < f->count; ++i) {
        const XslMultisigPublicPool *pool = &f->pools[i];
        size_t active = (size_t)pool->active_count * XSL_SQISIGN_KEY_BYTES;
        size_t reserve = (size_t)pool->reserve_count * XSL_SQISIGN_KEY_BYTES;
        cap += (active*4+2)/3 + (reserve*4+2)/3;
    }
    if (cap > XSL_BACKUP_JSON_MAX) return XSL_BACKUP_INVALID;
    XslBackupRecord *record = malloc(sizeof *record + cap + 1);
    if (!record) return XSL_BACKUP_INVALID;
    Writer writer = {record->json,record->json+cap};
    int stopped = 0;
    const int wrote = write_final_record(&writer,f,view.identity.hash,created_at,cancelled,context,&stopped);
    if (!stopped && cancelled) stopped = cancelled(context);
    if (!wrote || stopped) {
        free(record);
        return stopped ? XSL_BACKUP_CANCELLED : XSL_BACKUP_INVALID;
    }
    record->preview = (XslBackupPreview){view.identity,network,f->account,f->pools[0].active_count,f->threshold,f->count};
    record->len = (size_t)(writer.p - record->json);
    *writer.p = 0;
    *out = record;
    return XSL_BACKUP_OK;
}

const XslBackupPreview *xsl_multisig_backup_record_preview(const XslBackupRecord *record)
{
    return record ? &record->preview : NULL;
}

const unsigned char *xsl_multisig_backup_record_json(const XslBackupRecord *record, size_t *n)
{
    if (!record || !n) return NULL;
    *n = record->len;
    return record->json;
}

void xsl_multisig_backup_record_free(XslBackupRecord *record)
{
    free(record);
}
