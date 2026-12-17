#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_save.h"
#include "wallet_file.h"

#include <stdio.h>
#include <sys/stat.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-save:%d: %s\n", __LINE__, #v); return 1; } } while (0)
static const char *passphrase(void *p) { return p; }

int main(int argc, char **argv)
{
    REQUIRE(argc == 3);
    char *password = argv[2];
    unsigned char input[8192];
    size_t n = fread(input, 1, sizeof input, stdin);
    REQUIRE(!ferror(stdin) && n < sizeof input);
    XslBackupRecord *record = NULL;
    REQUIRE(xsl_multisig_backup_record_prepare(input, n, XSL_DEVNET, NULL, NULL, &record) == XSL_BACKUP_OK);
    struct stat before, after;
    REQUIRE(!stat(argv[1], &before));
    XslWalletLock lease = {.fd = -1};
    REQUIRE(xsl_wallet_save_restored_vault_leased(argv[1], passphrase, password, &lease, &before,
        XSL_DEVNET, record) == XSL_VAULT_SAVE_LOCK);
    REQUIRE(xsl_wallet_lock_acquire(argv[1], &lease) == XSL_WALLET_LOCK_OK);
    REQUIRE(xsl_wallet_save_restored_vault_leased(argv[1], passphrase, password, &lease, &before,
        XSL_TESTNET, record) == XSL_VAULT_SAVE_INVALID);
    if (*password)
        REQUIRE(xsl_wallet_save_restored_vault_leased(argv[1], passphrase, "wrong", &lease, &before,
            XSL_DEVNET, record) == XSL_VAULT_SAVE_AUTH);
    struct stat stale = before;
    ++stale.st_size;
    REQUIRE(xsl_wallet_save_restored_vault_leased(argv[1], passphrase, password, &lease, &stale,
        XSL_DEVNET, record) == XSL_VAULT_SAVE_STALE);
    REQUIRE(!stat(argv[1], &after) && xsl_wallet_file_identity_equal(&before, &after));
    REQUIRE(xsl_wallet_save_restored_vault_leased(argv[1], passphrase, password, &lease, &before,
        XSL_DEVNET, record) == XSL_VAULT_SAVE_OK);
    REQUIRE(!stat(argv[1], &after) && !xsl_wallet_file_identity_equal(&before, &after) &&
        (after.st_mode & 0777) == 0600);
    REQUIRE(xsl_wallet_save_restored_vault_leased(argv[1], passphrase, password, &lease, &after,
        XSL_DEVNET, record) == XSL_VAULT_SAVE_UNCHANGED);
    REQUIRE(!stat(argv[1], &before) && xsl_wallet_file_identity_equal(&before, &after));
    xsl_wallet_lock_release(&lease);
    xsl_multisig_backup_record_free(record);
    return 0;
}
