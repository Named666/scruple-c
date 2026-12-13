#define _POSIX_C_SOURCE 200809L
#include "wallet_document.h"
#include "wallet_crypto.h"
#include "bip39.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define COUNT(a) (sizeof (a) / sizeof *(a))

void xsl_wallet_bytes_wipe(XslWalletBytes b)
{
    if (b.data) xsl_wallet_crypto_wipe(b.data, b.size);
    free(b.data);
}

static XslWalletViewResult read_wallet(int dir_fd, const char *path, XslWalletBytes *b,
                                       int private_only, struct stat *identity, size_t limit)
{
    /* Nonblocking open avoids hanging on a FIFO before checking its type. */
    int fd = openat(dir_fd, path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (private_only ? O_NOFOLLOW : 0));
    if (fd < 0) return errno == ENOENT ? XSL_WALLET_VIEW_MISSING : XSL_WALLET_VIEW_IO;
    struct stat st;
    XslWalletViewResult result = XSL_WALLET_VIEW_IO;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uintmax_t)st.st_size > limit ||
        (private_only && ((st.st_mode & 0777) != 0600 || st.st_uid != geteuid()))) goto done;
    b->size = (size_t)st.st_size;
    b->data = malloc(b->size ? b->size : 1);
    if (!b->data) goto done;
    size_t used = 0;
    while (used < b->size) {
        ssize_t n = read(fd, b->data + used, b->size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    unsigned char extra = 0;
    ssize_t n;
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    xsl_wallet_crypto_wipe(&extra, 1);
    if (!n) { *identity = st; result = XSL_WALLET_VIEW_OK; }
done:
    close(fd);
    return result;
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int xsl_wallet_unhex(const char *s, size_t n, unsigned char *out)
{
    if (n % 2) return 0;
    for (size_t i = 0; i < n; i += 2) {
        int hi = nibble(s[i]), lo = nibble(s[i + 1]);
        if (hi < 0 || lo < 0) return 0;
        if (out) out[i / 2] = (unsigned char)(16 * hi + lo);
    }
    return 1;
}

int xsl_wallet_text(XslJsonView v, char *out, size_t cap)
{
    size_t n;
    return xsl_rpc_json_text(&v, out, cap, &n) && n < cap;
}

int xsl_wallet_u32(XslJsonView v, uint32_t *out)
{
    uint64_t n;
    if (!xsl_json_uint(v, &n) || n > UINT32_MAX) return 0;
    *out = (uint32_t)n;
    return 1;
}

static int decrypt_payload(XslJsonView *f, XslWalletPassphrase get_pass,
                           void *context, XslWalletBytes *plain, const char **used_pass)
{
    XslWalletEnvelope env = {.version = XSL_WALLET_FORMAT_VERSION};
    char kdf[16];
    size_t hex_n;
    if (!xsl_wallet_text(f[3], kdf, sizeof kdf) || strcmp(kdf, "argon2id") ||
        !xsl_wallet_u32(f[4], &env.kdf_m_cost) || !xsl_wallet_u32(f[5], &env.kdf_t_cost) ||
        !xsl_wallet_u32(f[6], &env.kdf_p_cost) ||
        !xsl_wallet_text(f[7], env.salt_hex, sizeof env.salt_hex) ||
        !xsl_wallet_text(f[8], env.nonce_hex, sizeof env.nonce_hex) ||
        !xsl_rpc_json_text(&f[9], NULL, 0, &hex_n) || hex_n % 2 ||
        hex_n / 2 < XSL_WALLET_TAG_BYTES) return 0;
    const char *pass = get_pass ? get_pass(context) : NULL;
    if (!pass) return 0;
    *used_pass = pass;
    XslWalletBytes hex = {malloc(hex_n + 1), hex_n + 1};
    XslWalletBytes cipher = {malloc(hex_n / 2), hex_n / 2};
    plain->size = cipher.size - XSL_WALLET_TAG_BYTES;
    plain->data = malloc(plain->size ? plain->size : 1);
    int ok = hex.data && cipher.data && plain->data &&
             xsl_wallet_text(f[9], (char *)hex.data, hex.size) &&
             xsl_wallet_unhex((char *)hex.data, hex_n, cipher.data) &&
             xsl_wallet_decrypt((const unsigned char *)pass, strlen(pass), &env,
                                cipher.data, cipher.size, plain->data, plain->size)
                 == XSL_WALLET_CRYPTO_OK;
    xsl_wallet_bytes_wipe(hex);
    xsl_wallet_bytes_wipe(cipher);
    return ok;
}

int xsl_wallet_read_key(XslJsonView v, XslWalletPublicKey *out, int validate)
{
    static const char *const names[] = {
        "index", "address", "addr_hash_hex", "pubkey_hex", "secret_key_hex"
    };
    XslJsonView f[COUNT(names)];
    unsigned char pk[XSL_SQISIGN_KEY_BYTES], expected[32];
    char address[XSL_ADDRESS_TEXT_MAX], hash[65];
    size_t n;
    if (!xsl_json_fields(v, names, f, COUNT(f))) return 0;
    out->indexed = !xsl_json_null(f[0]);
    if ((out->indexed && !xsl_wallet_u32(f[0], &out->index)) ||
        !xsl_wallet_text(f[1], out->address, sizeof out->address) ||
        !xsl_wallet_text(f[2], hash, sizeof hash) || strlen(hash) != 64 ||
        !xsl_wallet_unhex(hash, 64, out->hash) ||
        !xsl_wallet_text(f[3], out->pubkey, sizeof out->pubkey) ||
        strlen(out->pubkey) != sizeof out->pubkey - 1 ||
        !xsl_wallet_unhex(out->pubkey, sizeof out->pubkey - 1, pk)) return 0;
    if (!validate) return 1;
    if (!xsl_rpc_json_text(&f[4], NULL, 0, &n) || n % 2) return 0;
    /* Check the private key's encoding without decoding secret key bytes. */
    XslWalletBytes secret = {malloc(n + 1), n + 1};
    int valid = secret.data && xsl_wallet_text(f[4], (char *)secret.data, secret.size) &&
                xsl_wallet_unhex((char *)secret.data, n, NULL);
    xsl_wallet_bytes_wipe(secret);
    if (!valid) return 0;
    xsl_address_hash_sqisign(pk, expected);
    return !memcmp(out->hash, expected, sizeof expected) &&
           xsl_address_format_legacy(1, out->hash, address, sizeof address) &&
           !strcmp(out->address, address);
}

static int read_recovery_material(XslJsonView raw_seed, XslJsonView raw_entropy,
                                  uint8_t *out_seed, char *out_words)
{
    char seed_hex[129], entropy_hex[65], phrase[XSL_BIP39_PHRASE_MAX];
    unsigned char seed[64], entropy[32], derived[64];
    int hd = !xsl_json_null(raw_seed), ok = 0;
    if (hd && (!xsl_wallet_text(raw_seed, seed_hex, sizeof seed_hex) ||
               strlen(seed_hex) != 128 || !xsl_wallet_unhex(seed_hex, 128, seed))) goto done;
    if (!xsl_json_null(raw_entropy)) {
        if (!xsl_wallet_text(raw_entropy, entropy_hex, sizeof entropy_hex)) goto done;
        size_t n = strlen(entropy_hex);
        if (!xsl_wallet_unhex(entropy_hex, n, entropy) ||
            !xsl_bip39_entropy_to_mnemonic_n(entropy, n / 2, phrase, sizeof phrase) ||
            (hd && (!xsl_bip39_mnemonic_to_seed(phrase, "", derived) ||
                    memcmp(seed, derived, sizeof seed)))) goto done;
    }
    if (out_seed && hd) memcpy(out_seed, seed, sizeof seed);
    if (out_words && !xsl_json_null(raw_entropy)) strcpy(out_words, phrase);
    ok = 1;
done:
    xsl_wallet_crypto_wipe(seed_hex, sizeof seed_hex);
    xsl_wallet_crypto_wipe(entropy_hex, sizeof entropy_hex);
    xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    xsl_wallet_crypto_wipe(entropy, sizeof entropy);
    xsl_wallet_crypto_wipe(derived, sizeof derived);
    return ok;
}

int xsl_wallet_read_hd(XslJsonView seed, XslJsonView entropy, uint8_t *out_seed)
{
    return read_recovery_material(seed, entropy, out_seed, NULL);
}

int xsl_wallet_read_recovery(XslJsonView seed, XslJsonView entropy,
                            char words[static XSL_BIP39_PHRASE_MAX])
{
    xsl_wallet_crypto_wipe(words, XSL_BIP39_PHRASE_MAX);
    return read_recovery_material(seed, entropy, NULL, words);
}

void xsl_wallet_document_wipe(XslWalletDocument *doc)
{
    xsl_wallet_bytes_wipe(doc->plain);
    xsl_wallet_bytes_wipe(doc->file);
    *doc = (XslWalletDocument){0};
}

int xsl_wallet_envelope_fields(XslJsonView v, XslJsonView out[static XSL_WALLET_FIELDS])
{
    static const char *const names[] = {
        "encrypted", "version", "wallet", "kdf", "kdf_m_cost", "kdf_t_cost",
        "kdf_p_cost", "salt_hex", "nonce_hex", "ciphertext_hex"
    };
    return xsl_json_fields(v, names, out, COUNT(names));
}

XslWalletViewResult xsl_wallet_document_probe(int dir_fd, const char *path, size_t limit,
    size_t *charged, int *encrypted, struct stat *identity)
{
    *charged = 0;
    *encrypted = 0;
    XslWalletBytes file = {0};
    if (limit > XSL_WALLET_FILE_MAX) limit = XSL_WALLET_FILE_MAX;
    XslWalletViewResult result = read_wallet(dir_fd, path, &file, 1, identity, limit);
    *charged = file.data ? file.size : 0;
    if (result != XSL_WALLET_VIEW_OK) goto done;
    result = XSL_WALLET_VIEW_INVALID;
    XslJsonView outer, fields[XSL_WALLET_FIELDS], keys;
    static const char *const key_name[] = {"keys"};
    if (!xsl_json_object(file.data, file.size, &outer) ||
        !xsl_wallet_envelope_fields(outer, fields)) goto done;
    XslJsonView payload = outer;
    int secret = 0;
    if (!xsl_json_null(fields[XSL_WALLET_FIELD_ENCRYPTED])) {
        uint32_t version;
        if (!xsl_json_bool(fields[XSL_WALLET_FIELD_ENCRYPTED], &secret) ||
            !xsl_wallet_u32(fields[XSL_WALLET_FIELD_VERSION], &version) ||
            version != XSL_WALLET_FORMAT_VERSION) goto done;
        if (secret) {
            char kdf[16];
            size_t cipher_len = 0;
            if (!xsl_wallet_text(fields[XSL_WALLET_FIELD_KDF], kdf, sizeof kdf) ||
                strcmp(kdf, "argon2id") ||
                !xsl_rpc_json_text(&fields[XSL_WALLET_FIELD_CIPHER], NULL, 0, &cipher_len) ||
                cipher_len < 2 * XSL_WALLET_TAG_BYTES || cipher_len % 2) goto done;
        } else payload = fields[XSL_WALLET_FIELD_PAYLOAD];
    }
    if (!secret && (!xsl_json_fields(payload, key_name, &keys, 1) ||
                    !keys.start || *keys.start != '[')) goto done;
    *encrypted = secret;
    result = XSL_WALLET_VIEW_OK;
done:
    xsl_wallet_bytes_wipe(file);
    return result;
}

XslWalletViewResult xsl_wallet_document_load(const char *path, int private_only,
                                            XslWalletPassphrase pass, void *ctx,
                                            XslWalletDocument *doc)
{
    *doc = (XslWalletDocument){0};
    XslWalletViewResult result = read_wallet(AT_FDCWD, path, &doc->file, private_only, &doc->identity, XSL_WALLET_FILE_MAX);
    if (result != XSL_WALLET_VIEW_OK) goto failed;
    result = XSL_WALLET_VIEW_INVALID;
    if (!xsl_json_object(doc->file.data, doc->file.size, &doc->outer) ||
        !xsl_wallet_envelope_fields(doc->outer, doc->fields)) goto failed;
    doc->payload = doc->outer;
    uint32_t version;
    doc->wrapped = !xsl_json_null(doc->fields[0]);
    if (doc->wrapped) {
        if (!xsl_json_bool(doc->fields[0], &doc->encrypted) ||
            !xsl_wallet_u32(doc->fields[1], &version) ||
            version != XSL_WALLET_FORMAT_VERSION) goto failed;
        if (doc->encrypted) {
            result = XSL_WALLET_VIEW_AUTH;
            if (!decrypt_payload(doc->fields, pass, ctx, &doc->plain, &doc->passphrase) ||
                !xsl_json_object(doc->plain.data, doc->plain.size, &doc->payload)) goto failed;
        } else doc->payload = doc->fields[2];
    }
    if (!doc->payload.start || *doc->payload.start != '{') goto failed;
    return XSL_WALLET_VIEW_OK;
failed:
    xsl_wallet_document_wipe(doc);
    return result;
}

int xsl_wallet_validate_key_material(XslJsonView payload)
{
    static const char *const names[] = {"keys", "master_seed_hex", "mnemonic_entropy_hex"};
    XslJsonView f[COUNT(names)], row;
    XslJsonArray keys;
    if (!xsl_json_fields(payload, names, f, COUNT(f)) || !xsl_json_array(f[0], &keys) ||
        !xsl_wallet_read_hd(f[1], f[2], NULL)) return 0;
    int next;
    while ((next = xsl_json_next(&keys, &row)) > 0) {
        XslWalletPublicKey key;
        if (!xsl_wallet_read_key(row, &key, 1)) return 0;
    }
    return next == 0;
}
