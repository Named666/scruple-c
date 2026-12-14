#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"

#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-catalog:%d: %s\n", __LINE__, #v); return 1; } } while (0)

int main(int argc, char **argv)
{
    REQUIRE(argc == 4);
    XslWalletVaultPage p;
    XslWalletLock lease = {.fd = -1};
    REQUIRE(xsl_wallet_saved_vaults_leased(argv[1], NULL, NULL, &lease, XSL_DEVNET, 0, NULL, &p)
            == XSL_VAULT_PAGE_LOST_LEASE);
    REQUIRE(xsl_wallet_lock_acquire(argv[1], &lease) == XSL_WALLET_LOCK_OK);
    REQUIRE(xsl_wallet_saved_vaults_leased(argv[1], NULL, NULL, &lease, XSL_DEVNET, 0, NULL, &p)
            == XSL_VAULT_PAGE_OK);
    REQUIRE(p.from == 0 && p.count == 16 && p.total == 17 && !strcmp(p.rows[0].receive.identity.address, argv[2]));
    REQUIRE(xsl_wallet_saved_vaults_leased(argv[1], NULL, NULL, &lease, XSL_DEVNET, 16, NULL, &p)
            == XSL_VAULT_PAGE_INVALID);
    struct stat revision = p.revision;
    REQUIRE(xsl_wallet_saved_vaults_leased(argv[1], NULL, NULL, &lease, XSL_DEVNET, 16, &revision, &p)
            == XSL_VAULT_PAGE_OK);
    REQUIRE(p.from == 16 && p.count == 1 && p.total == 17 && !strcmp(p.rows[0].receive.identity.address, argv[3]));
    ++revision.st_size;
    REQUIRE(xsl_wallet_saved_vaults_leased(argv[1], NULL, NULL, &lease, XSL_DEVNET, 16, &revision, &p)
            == XSL_VAULT_PAGE_STALE);
    REQUIRE(p.from == 16 && p.count == 1);
    xsl_wallet_lock_release(&lease);
    puts("Saved vault catalog: exact reference addresses, bounded pages and stale revision rejection passed.");
    return 0;
}
