#define _POSIX_C_SOURCE 200809L
#include "wallet_encrypt.h"
#include "wallet_write_internal.h"
#include "wallet_file.h"

#include <fcntl.h>
#include <string.h>

XslWalletEncryptResult xsl_wallet_encrypt_leased(const char *path, const char *password,
    const char *confirmation, const struct stat *expected, const XslWalletLock *lease)
{
    if (!path || !password || !*password || !confirmation || strcmp(password, confirmation) || !expected)
        return XSL_WALLET_ENCRYPT_INVALID;
    if (!xsl_wallet_lock_matches(lease, path)) return XSL_WALLET_ENCRYPT_LOCK;
    size_t bytes = 0;
    int encrypted;
    struct stat seen;
    XslWalletViewResult checked = xsl_wallet_document_probe(AT_FDCWD, path, XSL_WALLET_FILE_MAX,
                                                           &bytes, &encrypted, &seen);
    if (checked != XSL_WALLET_VIEW_OK)
        return checked == XSL_WALLET_VIEW_INVALID ? XSL_WALLET_ENCRYPT_INVALID : XSL_WALLET_ENCRYPT_IO;
    if (!xsl_wallet_file_identity_equal(expected, &seen)) return XSL_WALLET_ENCRYPT_STALE;
    if (encrypted) return XSL_WALLET_ENCRYPT_ALREADY;
    XslWalletDocument doc;
    XslWalletBytes wrapped = {0};
    checked = xsl_wallet_document_load(path, 1, NULL, NULL, &doc);
    if (checked != XSL_WALLET_VIEW_OK)
        return checked == XSL_WALLET_VIEW_AUTH ? XSL_WALLET_ENCRYPT_STALE :
               checked == XSL_WALLET_VIEW_INVALID ? XSL_WALLET_ENCRYPT_INVALID : XSL_WALLET_ENCRYPT_IO;
    XslWalletEncryptResult r = XSL_WALLET_ENCRYPT_STALE;
    if (!xsl_wallet_file_identity_equal(expected, &doc.identity) || doc.encrypted) goto done;
    r = XSL_WALLET_ENCRYPT_INVALID;
    if (!xsl_wallet_validate_key_material(doc.payload)) goto done;
    size_t length = (size_t)(doc.payload.end - doc.payload.start);
    /* Leave enough room for hex ciphertext, AEAD tag and envelope fields. */
    if (length > (XSL_WALLET_FILE_MAX - 512) / 2) goto done;
    r = XSL_WALLET_ENCRYPT_CRYPTO;
    if (!xsl_wallet_make_envelope(doc.payload, password, &wrapped)) goto done;
    r = XSL_WALLET_ENCRYPT_LOCK;
    if (!xsl_wallet_lock_matches(lease, path)) goto done;
    XslWalletFileStatus saved = xsl_wallet_file_replace_durable_0600(path, wrapped.data, wrapped.size, expected);
    r = saved == XSL_WALLET_FILE_OK ? XSL_WALLET_ENCRYPT_OK :
        saved == XSL_WALLET_FILE_UNCERTAIN ? XSL_WALLET_ENCRYPT_UNCERTAIN :
        saved == XSL_WALLET_FILE_INVALID ? XSL_WALLET_ENCRYPT_STALE : XSL_WALLET_ENCRYPT_IO;
done:
    xsl_wallet_bytes_wipe(wrapped);
    xsl_wallet_document_wipe(&doc);
    return r;
}
