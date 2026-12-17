#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-receive:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static int cancelled(void *ctx)
{
    return ctx != NULL;
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 5);
    XslWalletLock lease = {.fd = -1};
    REQUIRE(xsl_wallet_lock_acquire(argv[1], &lease) == XSL_WALLET_LOCK_OK);
    XslWalletVaultPage page;
    REQUIRE(xsl_wallet_saved_vaults_leased(argv[1], NULL, NULL, &lease, XSL_DEVNET,
        0, NULL, &page) == XSL_VAULT_PAGE_OK);
    REQUIRE(page.count == 1);
    const uint8_t *id = page.rows[0].policy.identity.hash;
    XslRpcClient rpc = {argv[2], argv[3], 3000};
    XslWalletVaultReceive view;
    XslWalletVaultReceive marker;
    memset(&view, 0x5a, sizeof view);
    memcpy(&marker, &view, sizeof marker);
    REQUIRE(xsl_wallet_vault_receive_leased(argv[1], NULL, NULL, &lease, &rpc, XSL_DEVNET,
        id, &page.revision, cancelled, &rpc, &view) == XSL_VAULT_PAGE_CANCELLED);
    struct stat wrong = page.revision;
    ++wrong.st_size;
    REQUIRE(xsl_wallet_vault_receive_leased(argv[1], NULL, NULL, &lease, &rpc, XSL_DEVNET,
        id, &wrong, NULL, NULL, &view) == XSL_VAULT_PAGE_STALE);
    REQUIRE(!memcmp(&view, &marker, sizeof view));
    XslWalletVaultPageStatus status = xsl_wallet_vault_receive_leased(argv[1], NULL, NULL,
        &lease, &rpc, XSL_DEVNET, id, &page.revision, NULL, NULL, &view);
    xsl_wallet_lock_release(&lease);
    if (!strcmp(argv[4], "changed") || !strcmp(argv[4], "node")) {
        REQUIRE(status == (!strcmp(argv[4], "changed") ? XSL_VAULT_PAGE_TIP_CHANGED : XSL_VAULT_PAGE_NODE));
        REQUIRE(!memcmp(&view, &marker, sizeof view));
        return 0;
    }
    REQUIRE(status == XSL_VAULT_PAGE_OK);
    printf("%" PRIu64 " %" PRIu32 " %d %d %s\n", view.height, view.address.index,
        view.address.exhausted, view.legacy, view.address.identity.address);
    return 0;
}
