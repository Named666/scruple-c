#define _POSIX_C_SOURCE 200809L
#include "wallet_multisig_pool.h"
#include "multisig_public_pool.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_hd.h"
#include "wallet_sqi.h"

#include <stdlib.h>
#include <string.h>

static int cancelled(XslWalletPoolCancel cancel, void *context)
{
    return cancel && cancel(context);
}

static int derive_public(const uint8_t *seed, uint32_t account, uint32_t index,
    uint8_t out[static XSL_SQISIGN_KEY_BYTES])
{
    uint8_t child[32], secret[XSL_SQISIGN_SECRET_KEY_BYTES];
    xsl_wallet_multisig_child_seed(seed, account, index, child);
    const int ok = xsl_sqi_keypair_from_seed(child, out, secret);
    xsl_wallet_crypto_wipe(child, sizeof child);
    xsl_sqi_secret_key_wipe(secret);
    return ok;
}

XslWalletMultisigPoolStatus xsl_wallet_multisig_pool(const uint8_t *seed,
    uint32_t account, uint32_t start, size_t count, XslWalletPoolCancel cancel,
    XslWalletPoolProgress progress, void *context, uint8_t **keys)
{
    if (!seed || !keys || count > XSL_VAULT_MAX_POOL) return XSL_WALLET_MS_POOL_INVALID;
    if (cancelled(cancel, context)) return XSL_WALLET_MS_POOL_CANCELLED;
    uint8_t *public_keys = count ? malloc(count * XSL_SQISIGN_KEY_BYTES) : NULL;
    if (count && !public_keys) return XSL_WALLET_MS_POOL_IO;
    XslWalletMultisigPoolStatus result = XSL_WALLET_MS_POOL_OK;
    for (size_t offset = 0; offset < count; ++offset) {
        if (cancelled(cancel, context)) { result = XSL_WALLET_MS_POOL_CANCELLED; break; }
        const uint32_t index = offset > UINT32_MAX - start ? UINT32_MAX : start + (uint32_t)offset;
        if (!derive_public(seed, account, index, public_keys + offset * XSL_SQISIGN_KEY_BYTES)) {
            result = XSL_WALLET_MS_POOL_CRYPTO;
            break;
        }
        if (progress) progress(context, offset + 1, count);
    }
    if (result == XSL_WALLET_MS_POOL_OK && cancelled(cancel, context))
        result = XSL_WALLET_MS_POOL_CANCELLED;
    if (result == XSL_WALLET_MS_POOL_OK) *keys = public_keys;
    else free(public_keys);
    return result;
}

static int document_seed(const XslWalletDocument *doc, uint8_t seed[static 64])
{
    static const char *const fields[] = {"master_seed_hex", "mnemonic_entropy_hex"};
    XslJsonView hd[2];
    return doc && doc->encrypted && xsl_json_fields(doc->payload, fields, hd, 2) &&
        hd[0].start && !xsl_json_null(hd[0]) && xsl_wallet_read_hd(hd[0], hd[1], seed);
}

XslWalletMultisigPoolStatus xsl_wallet_multisig_pool_document(const XslWalletDocument *doc,
    uint32_t account, size_t count, XslWalletPoolCancel cancel, XslWalletPoolProgress progress,
    void *context, uint8_t **keys)
{
    if (cancelled(cancel, context)) return XSL_WALLET_MS_POOL_CANCELLED;
    uint8_t seed[64];
    XslWalletMultisigPoolStatus result = document_seed(doc, seed) ?
        xsl_wallet_multisig_pool(seed, account, 0, count, cancel, progress, context, keys) :
        XSL_WALLET_MS_POOL_INVALID;
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    return result;
}

XslWalletMultisigPoolStatus xsl_wallet_multisig_key_matches_document(
    const XslWalletDocument *doc, uint32_t account, uint32_t index,
    const uint8_t expected[static XSL_SQISIGN_KEY_BYTES], XslWalletPoolCancel cancel,
    void *context, int *matches)
{
    if (!matches) return XSL_WALLET_MS_POOL_INVALID;
    if (cancelled(cancel, context)) return XSL_WALLET_MS_POOL_CANCELLED;
    uint8_t seed[64], derived[XSL_SQISIGN_KEY_BYTES];
    XslWalletMultisigPoolStatus result = XSL_WALLET_MS_POOL_INVALID;
    if (document_seed(doc, seed)) {
        if (cancelled(cancel, context)) result = XSL_WALLET_MS_POOL_CANCELLED;
        else if (!derive_public(seed, account, index, derived)) result = XSL_WALLET_MS_POOL_CRYPTO;
        else if (cancelled(cancel, context)) result = XSL_WALLET_MS_POOL_CANCELLED;
        else {
            *matches = memcmp(expected, derived, sizeof derived) == 0;
            result = XSL_WALLET_MS_POOL_OK;
        }
    }
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    return result;
}

int xsl_wallet_multisig_sign_document(void *context, const uint8_t *expected,
    const XslHash digest, uint8_t *signature)
{
    const XslWalletHdCosignKey *key = context;
    uint8_t seed[64], child[32], public_key[XSL_SQISIGN_KEY_BYTES],
        secret[XSL_SQISIGN_SECRET_KEY_BYTES], signed_bytes[XSL_SQISIGN_SIG_BYTES];
    int ok = 0;
    if (key && expected && digest && signature && document_seed(key->document,seed)) {
        xsl_wallet_multisig_child_seed(seed,key->account,key->index,child);
        ok = xsl_sqi_keypair_from_seed(child,public_key,secret) &&
            !memcmp(public_key,expected,sizeof public_key) &&
            xsl_sqi_sign(secret,digest,XSL_HASH_SIZE,signed_bytes);
        if (ok) memcpy(signature,signed_bytes,sizeof signed_bytes);
    }
    xsl_wallet_crypto_wipe(seed,sizeof seed);
    xsl_wallet_crypto_wipe(child,sizeof child);
    xsl_sqi_secret_key_wipe(secret);
    xsl_wallet_crypto_wipe(signed_bytes,sizeof signed_bytes);
    return ok;
}

static XslWalletMultisigPoolStatus current(const char *path, const XslWalletLock *lease,
    const struct stat *expected)
{
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_WALLET_MS_POOL_LOCK;
    struct stat actual;
    if (lstat(path, &actual) || !S_ISREG(actual.st_mode) ||
        !xsl_wallet_file_identity_equal(expected, &actual)) return XSL_WALLET_MS_POOL_STALE;
    return XSL_WALLET_MS_POOL_OK;
}

XslWalletMultisigPoolStatus xsl_wallet_multisig_pool_leased(const char *path,
    XslWalletPassphrase pass, void *pass_context, const XslWalletLock *lease,
    const struct stat *expected, uint32_t account, size_t count, XslWalletPoolCancel cancel,
    XslWalletPoolProgress progress, void *context, uint8_t **keys)
{
    if (!path || !pass || !expected || !count || count > XSL_VAULT_MAX_POOL || !keys)
        return XSL_WALLET_MS_POOL_INVALID;
    if (cancelled(cancel, context)) return XSL_WALLET_MS_POOL_CANCELLED;
    XslWalletMultisigPoolStatus status = current(path, lease, expected);
    if (status != XSL_WALLET_MS_POOL_OK) return status;
    XslWalletDocument doc;
    const XslWalletViewResult read = xsl_wallet_document_load(path, 1, pass, pass_context, &doc);
    if (read != XSL_WALLET_VIEW_OK)
        return read == XSL_WALLET_VIEW_AUTH ? XSL_WALLET_MS_POOL_AUTH :
            read == XSL_WALLET_VIEW_INVALID ? XSL_WALLET_MS_POOL_INVALID : XSL_WALLET_MS_POOL_IO;
    uint8_t seed[64];
    if (!xsl_wallet_file_identity_equal(expected, &doc.identity)) status = XSL_WALLET_MS_POOL_STALE;
    else if (!document_seed(&doc, seed)) status = XSL_WALLET_MS_POOL_INVALID;
    xsl_wallet_document_wipe(&doc);
    uint8_t *derived = NULL;
    if (status == XSL_WALLET_MS_POOL_OK)
        status = xsl_wallet_multisig_pool(seed, account, 0, count, cancel, progress, context, &derived);
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    if (status == XSL_WALLET_MS_POOL_OK) status = current(path, lease, expected);
    if (status == XSL_WALLET_MS_POOL_OK) *keys = derived;
    else free(derived);
    return status;
}
