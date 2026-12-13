#ifndef XSL_WALLET_DOCUMENT_H
#define XSL_WALLET_DOCUMENT_H
#include "wallet_view.h"
#include "json_view.h"
#include "address.h"
#include "bip39.h"
#include <sys/stat.h>

enum { XSL_WALLET_FILE_MAX = 32 * 1024 * 1024 };
typedef struct { unsigned char *data; size_t size; } XslWalletBytes;

enum {
    XSL_WALLET_FIELD_ENCRYPTED, XSL_WALLET_FIELD_VERSION, XSL_WALLET_FIELD_PAYLOAD,
    XSL_WALLET_FIELD_KDF, XSL_WALLET_FIELD_COST_M, XSL_WALLET_FIELD_COST_T,
    XSL_WALLET_FIELD_COST_P, XSL_WALLET_FIELD_SALT, XSL_WALLET_FIELD_NONCE,
    XSL_WALLET_FIELD_CIPHER, XSL_WALLET_FIELDS
};

typedef struct {
    XslWalletBytes file, plain;
    XslJsonView outer, payload, fields[XSL_WALLET_FIELDS];
    struct stat identity;
    int wrapped, encrypted;
    const char *passphrase; /* Borrowed from the callback, not copied. */
} XslWalletDocument;

void xsl_wallet_bytes_wipe(XslWalletBytes);
int xsl_wallet_envelope_fields(XslJsonView, XslJsonView [static XSL_WALLET_FIELDS]);
void xsl_wallet_document_wipe(XslWalletDocument *);
/* Read private envelope metadata only, with no passphrase/KDF. The caller
 * owns dir_fd (AT_FDCWD supports an explicit path). Charge all allocated
 * file bytes to the scan budget, including rejected documents. */
XslWalletViewResult xsl_wallet_document_probe(int dir_fd, const char *path, size_t limit,
    size_t *charged, int *encrypted, struct stat *identity);
XslWalletViewResult xsl_wallet_document_load(const char *, int private_only,
                                            XslWalletPassphrase, void *, XslWalletDocument *);
int xsl_wallet_text(XslJsonView, char *, size_t);
int xsl_wallet_u32(XslJsonView, uint32_t *);
int xsl_wallet_unhex(const char *, size_t, unsigned char *);
typedef struct {
    int indexed;
    uint32_t index;
    char address[XSL_ADDRESS_TEXT_MAX];
    char pubkey[2 * XSL_SQISIGN_KEY_BYTES + 1];
    unsigned char hash[XSL_ADDRESS_HASH_BYTES];
} XslWalletPublicKey;

int xsl_wallet_validate_key_material(XslJsonView);
int xsl_wallet_read_key(XslJsonView, XslWalletPublicKey *, int validate);
int xsl_wallet_read_hd(XslJsonView seed, XslJsonView entropy, uint8_t *out_seed);
/* Empty output means no stored mnemonic. On error, output remains empty. */
int xsl_wallet_read_recovery(XslJsonView seed, XslJsonView entropy,
                            char words[static XSL_BIP39_PHRASE_MAX]);
#endif
