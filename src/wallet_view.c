#define _POSIX_C_SOURCE 200809L
#include "wallet_view.h"
#include "wallet_crypto.h"
#include "json_view.h"
#include "address.h"
#include "bip39.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { WALLET_MAX = 32 * 1024 * 1024 };
#define COUNT(a) (sizeof (a) / sizeof *(a))

typedef struct {
    unsigned char *data;
    size_t size;
} WalletBytes;

static void forget(WalletBytes b)
{
    if (b.data) xsl_wallet_crypto_wipe(b.data, b.size);
    free(b.data);
}

static XslWalletViewResult read_wallet(const char *path, WalletBytes *b)
{
    /* Nonblocking open avoids hanging on a FIFO before checking its type. */
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? XSL_WALLET_VIEW_MISSING : XSL_WALLET_VIEW_IO;
    struct stat st;
    XslWalletViewResult result = XSL_WALLET_VIEW_IO;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uintmax_t)st.st_size > WALLET_MAX) goto done;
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
    if (!n) result = XSL_WALLET_VIEW_OK;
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

static int unhex(const char *s, size_t n, unsigned char *out)
{
    if (n % 2) return 0;
    for (size_t i = 0; i < n; i += 2) {
        int hi = nibble(s[i]), lo = nibble(s[i + 1]);
        if (hi < 0 || lo < 0) return 0;
        if (out) out[i / 2] = (unsigned char)(16 * hi + lo);
    }
    return 1;
}

static int read_text(XslJsonView v, char *out, size_t cap)
{
    size_t n;
    return xsl_rpc_json_text(&v, out, cap, &n) && n < cap;
}

static int u32(XslJsonView v, uint32_t *out)
{
    uint64_t n;
    if (!xsl_json_uint(v, &n) || n > UINT32_MAX) return 0;
    *out = (uint32_t)n;
    return 1;
}

static int decrypt_payload(XslJsonView *f, XslWalletPassphrase get_pass,
                           void *context, WalletBytes *plain)
{
    XslWalletEnvelope env = {.version = XSL_WALLET_FORMAT_VERSION};
    char kdf[16];
    size_t hex_n;
    if (!read_text(f[3], kdf, sizeof kdf) || strcmp(kdf, "argon2id") ||
        !u32(f[4], &env.kdf_m_cost) || !u32(f[5], &env.kdf_t_cost) ||
        !u32(f[6], &env.kdf_p_cost) ||
        !read_text(f[7], env.salt_hex, sizeof env.salt_hex) ||
        !read_text(f[8], env.nonce_hex, sizeof env.nonce_hex) ||
        !xsl_rpc_json_text(&f[9], NULL, 0, &hex_n) || hex_n % 2 ||
        hex_n / 2 < XSL_WALLET_TAG_BYTES) return 0;
    const char *pass = get_pass ? get_pass(context) : NULL;
    if (!pass) return 0;
    WalletBytes hex = {malloc(hex_n + 1), hex_n + 1};
    WalletBytes cipher = {malloc(hex_n / 2), hex_n / 2};
    plain->size = cipher.size - XSL_WALLET_TAG_BYTES;
    plain->data = malloc(plain->size ? plain->size : 1);
    int ok = hex.data && cipher.data && plain->data &&
             read_text(f[9], (char *)hex.data, hex.size) &&
             unhex((char *)hex.data, hex_n, cipher.data) &&
             xsl_wallet_decrypt((const unsigned char *)pass, strlen(pass), &env,
                                cipher.data, cipher.size, plain->data, plain->size)
                 == XSL_WALLET_CRYPTO_OK;
    forget(hex);
    forget(cipher);
    return ok;
}

typedef struct {
    int indexed;
    uint32_t index;
    char address[XSL_ADDRESS_TEXT_MAX];
    char pubkey[2 * XSL_SQISIGN_KEY_BYTES + 1];
    unsigned char hash[XSL_ADDRESS_HASH_BYTES];
} PublicKey;

static int read_key(XslJsonView v, PublicKey *out, int validate)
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
    if ((out->indexed && !u32(f[0], &out->index)) ||
        !read_text(f[1], out->address, sizeof out->address) ||
        !read_text(f[2], hash, sizeof hash) || strlen(hash) != 64 ||
        !unhex(hash, 64, out->hash) ||
        !read_text(f[3], out->pubkey, sizeof out->pubkey) ||
        strlen(out->pubkey) != sizeof out->pubkey - 1 ||
        !unhex(out->pubkey, sizeof out->pubkey - 1, pk)) return 0;
    if (!validate) return 1;
    if (!xsl_rpc_json_text(&f[4], NULL, 0, &n) || n % 2) return 0;
    /* Check the private key's encoding without decoding secret key bytes. */
    WalletBytes secret = {malloc(n + 1), n + 1};
    int valid = secret.data && read_text(f[4], (char *)secret.data, secret.size) &&
                unhex((char *)secret.data, n, NULL);
    forget(secret);
    if (!valid) return 0;
    xsl_address_hash_sqisign(pk, expected);
    return !memcmp(out->hash, expected, sizeof expected) &&
           xsl_address_format_legacy(1, out->hash, address, sizeof address) &&
           !strcmp(out->address, address);
}

static int read_hd(XslJsonView raw_seed, XslJsonView raw_entropy)
{
    char seed_hex[129], entropy_hex[65], phrase[XSL_BIP39_PHRASE_MAX];
    unsigned char seed[64], entropy[32], derived[64];
    int hd = !xsl_json_null(raw_seed), ok = 0;
    if (hd && (!read_text(raw_seed, seed_hex, sizeof seed_hex) ||
               strlen(seed_hex) != 128 || !unhex(seed_hex, 128, seed))) goto done;
    if (!xsl_json_null(raw_entropy)) {
        if (!read_text(raw_entropy, entropy_hex, sizeof entropy_hex)) goto done;
        size_t n = strlen(entropy_hex);
        if (!unhex(entropy_hex, n, entropy) ||
            !xsl_bip39_entropy_to_mnemonic_n(entropy, n / 2, phrase, sizeof phrase) ||
            (hd && (!xsl_bip39_mnemonic_to_seed(phrase, "", derived) ||
                    memcmp(seed, derived, sizeof seed)))) goto done;
    }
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

static int pending_count(XslJsonView v, size_t *n)
{
    static const char *const names[] = {"height", "tx_index", "out_index"};
    XslJsonArray it;
    XslJsonView row, f[COUNT(names)];
    *n = 0;
    if (!v.start) return 1;
    if (!xsl_json_array(v, &it)) return 0;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        uint64_t height;
        uint32_t tx, out;
        if (!xsl_json_fields(row, names, f, COUNT(f)) ||
            !xsl_json_uint(f[0], &height) || !u32(f[1], &tx) || !u32(f[2], &out))
            return 0;
        ++*n;
    }
    return next == 0;
}

typedef struct {
    char id[65];
    const char *direction;
    uint64_t amount, fee;
    int confirmed, has_status;
} RecentTx;

static int recent_history(XslJsonView view, RecentTx recent[static 10], size_t *count)
{
    static const char *const names[] = {
        "txid_hex", "direction", "recipient_address", "amount", "fee", "timestamp", "confirmed"
    };
    XslJsonArray it;
    XslJsonView row, f[COUNT(names)];
    *count = 0;
    if (!view.start) return 1;
    if (!xsl_json_array(view, &it)) return 0;
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        RecentTx *t = &recent[*count % 10];
        char direction[12];
        uint64_t timestamp;
        if (!xsl_json_fields(row, names, f, COUNT(f)) ||
            !read_text(f[0], t->id, sizeof t->id) ||
            !unhex(t->id, strlen(t->id), NULL) ||
            !read_text(f[1], direction, sizeof direction) ||
            !xsl_rpc_json_text(&f[2], NULL, 0, NULL) ||
            !xsl_json_uint(f[3], &t->amount) || !xsl_json_uint(f[4], &t->fee) ||
            !xsl_json_uint(f[5], &timestamp) || !xsl_json_bool(f[6], &t->confirmed))
            return 0;
        if (!strcmp(direction, "sent")) t->direction = "Sent";
        else if (!strcmp(direction, "received")) t->direction = "Received";
        else if (!strcmp(direction, "mined")) t->direction = "Mined";
        else return 0;
        ++*count;
    }
    return next == 0;
}

static int recent_statuses(XslJsonView map, RecentTx recent[static 10],
                           size_t count, char statuses[static 10][128])
{
    if (!map.start || !count) return 1;
    const char *names[10];
    size_t n = count < 10 ? count : 10;
    for (size_t i = 0; i < n; ++i) names[i] = recent[i].id;
    XslJsonView f[10];
    if (!xsl_json_fields(map, names, f, n)) return 0;
    for (size_t i = 0; i < n; ++i) {
        if (!f[i].start) continue;
        if (!read_text(f[i], statuses[i], 128)) return 0;
        recent[i].has_status = 1;
        /* Never forward control codes supplied by a file to a terminal. */
        for (const char *c = statuses[i]; *c; ++c)
            if ((unsigned char)*c < 32 || (unsigned char)*c > 126) return 0;
    }
    return 1;
}

static void print_history(FILE *out, const RecentTx recent[static 10], size_t count,
                          char statuses[static 10][128])
{
    const uint64_t unit = 100000000;
    if (count) fputs("Recent local transactions:\n", out);
    for (size_t i = 0; i < count && i < 10; ++i) {
        size_t slot = (count - i - 1) % 10;
        const RecentTx *t = &recent[slot];
        const char *status = t->has_status ? statuses[slot] : t->confirmed ? "confirmed" : "pending";
        fprintf(out, "  %.16s..  %s  ℈%" PRIu64 ".%08" PRIu64
                     " XSL  fee=℈%" PRIu64 ".%08" PRIu64 "  [%s]\n",
                t->id, t->direction, t->amount / unit, t->amount % unit,
                t->fee / unit, t->fee % unit, status);
    }
}

static int print_key(FILE *out, const PublicKey *key, size_t pos, int network)
{
    char addr[XSL_ADDRESS_TEXT_MAX];
    if (key->indexed)
        fprintf(out, "  [%" PRIu32 "] (%s)", key->index, key->index % 2 ? "change" : "receive");
    else fprintf(out, "  [legacy-%zu]", pos);
    if (network >= 0) {
        if (!xsl_address_format_bech32m((XslNetwork)network, 1, key->hash, addr, sizeof addr))
            return 0;
        return fprintf(out, " %s  (legacy: %s)\n", addr, key->address) >= 0;
    }
    return fprintf(out, " %s\n", key->address) >= 0;
}

static XslWalletViewResult inspect_payload(XslJsonView root, const char *path,
                                          int list, uint32_t index, int network,
                                          int encrypted, FILE *out, size_t *count)
{
    static const char *const names[] = {
        "master_seed_hex", "mnemonic_entropy_hex", "keys", "pending_spent",
        "tx_history", "tx_statuses"
    };
    XslJsonView f[COUNT(names)], row;
    XslJsonArray keys;
    size_t pending, history;
    RecentTx recent[10] = {0};
    char statuses[10][128] = {{0}};
    if (!xsl_json_fields(root, names, f, COUNT(f)) || !read_hd(f[0], f[1]) ||
        !xsl_json_array(f[2], &keys) || !pending_count(f[3], &pending) ||
        !recent_history(f[4], recent, &history) ||
        !recent_statuses(f[5], recent, history, statuses))
        return XSL_WALLET_VIEW_INVALID;
    XslJsonArray it = keys;
    PublicKey key = {0}, position = {0}, matched = {0};
    int next;
    while ((next = xsl_json_next(&it, &row)) > 0) {
        if (!read_key(row, &key, 1)) return XSL_WALLET_VIEW_INVALID;
        if (*count == index) position = key;
        if (!matched.pubkey[0] && key.indexed && key.index == index) matched = key;
        ++*count;
    }
    if (next < 0) return XSL_WALLET_VIEW_INVALID;
    if (!list) {
        const char *pubkey = matched.pubkey[0] ? matched.pubkey : position.pubkey;
        if (!*pubkey) return XSL_WALLET_VIEW_NO_KEY;
        return fprintf(out, "%s\n", pubkey) < 0 ? XSL_WALLET_VIEW_IO : XSL_WALLET_VIEW_OK;
    }
    fprintf(out, "Wallet: %s (type=%s, encrypted=%s, keys=%zu, pending_outgoing_utxos=%zu)\n",
            path, xsl_json_null(f[0]) ? "legacy" : "HD", encrypted ? "true" : "false",
            *count, pending);
    if (!*count) fputs("  (no addresses)\n", out);
    for (size_t i = 0; xsl_json_next(&keys, &row) > 0; ++i)
        if (!read_key(row, &key, 0) || !print_key(out, &key, i, network))
            return XSL_WALLET_VIEW_IO;
    print_history(out, recent, history, statuses);
    return ferror(out) ? XSL_WALLET_VIEW_IO : XSL_WALLET_VIEW_OK;
}

XslWalletViewResult xsl_wallet_view(const char *path, int list, uint32_t index,
                                   int network, XslWalletPassphrase pass, void *ctx,
                                   FILE *out, size_t *count)
{
    static const char *const names[] = {
        "encrypted", "version", "wallet", "kdf", "kdf_m_cost", "kdf_t_cost",
        "kdf_p_cost", "salt_hex", "nonce_hex", "ciphertext_hex"
    };
    WalletBytes file = {0}, plain = {0};
    XslJsonView root, f[COUNT(names)];
    uint32_t version;
    int encrypted = 0;
    *count = 0;
    XslWalletViewResult result = read_wallet(path, &file);
    if (result != XSL_WALLET_VIEW_OK) goto done;
    result = XSL_WALLET_VIEW_INVALID;
    if (!xsl_json_object(file.data, file.size, &root) ||
        !xsl_json_fields(root, names, f, COUNT(f))) goto done;
    if (!xsl_json_null(f[0])) {
        if (!xsl_json_bool(f[0], &encrypted) || !u32(f[1], &version) ||
            version != XSL_WALLET_FORMAT_VERSION) goto done;
        if (encrypted) {
            result = XSL_WALLET_VIEW_AUTH;
            if (!decrypt_payload(f, pass, ctx, &plain) ||
                !xsl_json_object(plain.data, plain.size, &root)) goto done;
        } else root = f[2];
    }
    result = inspect_payload(root, path, list, index, network, encrypted, out, count);
done:
    forget(plain);
    forget(file);
    return result;
}
