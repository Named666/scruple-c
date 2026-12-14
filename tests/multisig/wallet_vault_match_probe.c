#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"
#include "address.h"

#include <stdio.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"vault match:%d: %s\n",__LINE__,#v); return 1; } } while (0)

static int cancelled(void *p) { return p != NULL; }
static const char *fixture_password(void *p)
{
    return p ? "wrong-fixture-password" : "scruple-cosign-fixture-only";
}

int main(int argc, char **argv)
{
    CHECK(argc == 5 || (argc == 6 && !strcmp(argv[5],"encrypted")));
    XslWalletPassphrase pass = argc == 6 ? fixture_password : NULL;
    XslWalletLock lease = {.fd=-1};
    CHECK(xsl_wallet_lock_acquire(argv[1],&lease) == XSL_WALLET_LOCK_OK);
    XslWalletVaultPage page;
    CHECK(xsl_wallet_saved_vaults_leased(argv[1],pass,NULL,&lease,XSL_DEVNET,0,NULL,&page) == XSL_VAULT_PAGE_OK);
    CHECK(page.count == 1);
    const uint8_t *id = page.rows[0].policy.identity.hash;
    XslCosignInspection review = {.transaction={.amounts={.output_total=20000},.authorizations=1},
                                  .output_count=3};
    XslCosignApproval *owner = &review.transaction.approvals[0];
    int network = -1;
    CHECK(xsl_address_parse(argv[2],&network,&owner->version,owner->address) &&
          network == XSL_DEVNET && owner->version == 2);
    CHECK(xsl_address_parse(argv[3],&network,&review.outputs[0].version,review.outputs[0].address) &&
          network == XSL_DEVNET && review.outputs[0].version == 2);
    CHECK(xsl_address_parse(argv[4],&network,&review.outputs[1].version,review.outputs[1].address) &&
          network == XSL_DEVNET && review.outputs[1].version == 2);
    review.outputs[0].amount = 5000;
    review.outputs[1].version = 1; /* same hash, wrong address version */
    review.outputs[1].amount = 6000;
    review.outputs[2].version = 2;
    review.outputs[2].amount = 9000;
    memset(review.outputs[2].address,0xff,XSL_HASH_SIZE);
    XslSavedVaultOutputMatch result = {.returns_to_vault={17},.vault_total=123};
    if (pass) {
        int wrong = 1;
        CHECK(xsl_wallet_cosign_vault_match_leased(argv[1],pass,&wrong,&lease,id,&page.revision,
            &review,NULL,NULL,&result) == XSL_VAULT_PAGE_AUTH);
        CHECK(result.returns_to_vault[0]==17 && result.vault_total==123);
    }
    struct stat old = page.revision;
    ++old.st_size;
    CHECK(xsl_wallet_cosign_vault_match_leased(argv[1],pass,NULL,&lease,id,&old,&review,NULL,NULL,&result)
          == XSL_VAULT_PAGE_STALE);
    CHECK(xsl_wallet_cosign_vault_match_leased(argv[1],pass,NULL,&lease,id,&page.revision,&review,cancelled,&old,&result)
          == XSL_VAULT_PAGE_CANCELLED);
    owner->version = 1;
    CHECK(xsl_wallet_cosign_vault_match_leased(argv[1],pass,NULL,&lease,id,&page.revision,&review,NULL,NULL,&result)
          == XSL_VAULT_PAGE_UNRELATED);
    CHECK(result.returns_to_vault[0]==17 && result.vault_total==123);
    owner->version = 2;
    CHECK(xsl_wallet_cosign_vault_match_leased(argv[1],pass,NULL,&lease,id,&page.revision,&review,NULL,NULL,&result)
          == XSL_VAULT_PAGE_OK);
    CHECK(result.returns_to_vault[0]==1 && result.returns_to_vault[1]==0 && result.returns_to_vault[2]==0 &&
          result.vault_total==5000 && result.external_total==15000);
    xsl_wallet_lock_release(&lease);
    CHECK(xsl_wallet_cosign_vault_match_leased(argv[1],pass,NULL,&lease,id,&page.revision,&review,NULL,NULL,&result)
          == XSL_VAULT_PAGE_LOST_LEASE);
    puts("Matched Rust rotated input and return address from the selected saved vault; no wallet mutation.");
    return 0;
}
