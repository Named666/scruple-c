#define _POSIX_C_SOURCE 200809L
#include "wallet_vault_catalog.h"
#include "address.h"
#include "wallet_document.h"
#include "sqi_verify_ref.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"vault match:%d: %s\n",__LINE__,#v); return 1; } } while (0)

static int cancelled(void *p) { return p != NULL; }
static const char *fixture_password(void *p)
{
    return p ? "wrong-fixture-password" : "scruple-cosign-fixture-only";
}

static const char *hd_pass(void *p) { return p ? "wrong" : "fixture"; }

static int hd_owner(char **argv)
{
    const char *path = argv[2];
    const unsigned mask = (unsigned)strtoul(argv[4], NULL, 10);
    CHECK(mask <= 2);
    XslWalletLock lease;
    CHECK(xsl_wallet_lock_acquire(path, &lease) == XSL_WALLET_LOCK_OK);
    XslWalletVaultPage page;
    CHECK(xsl_wallet_saved_vaults_leased(path, hd_pass, NULL, &lease, XSL_DEVNET, 0, NULL, &page) == XSL_VAULT_PAGE_OK);
    CHECK(page.count == 1);
    const uint8_t *id = page.rows[0].policy.identity.hash;
    XslCosignInspection review = {.transaction={.authorizations=1}};
    XslCosignApproval *owner = &review.transaction.approvals[0];
    int network;
    CHECK(xsl_address_parse(argv[3], &network, &owner->version, owner->address) && network == XSL_DEVNET);
    owner->key_count = owner->threshold = 2;
    XslWalletHdOwnerApproval result = {.index=77, .local_mask=77};
    #define RUN(passarg, rev, stop, ctx) xsl_wallet_cosign_hd_owner_leased(path, hd_pass, passarg, \
        &lease, id, rev, &review, 0, stop, ctx, &result)
    CHECK(RUN(&lease, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_AUTH);
    struct stat stale = page.revision;
    ++stale.st_size;
    CHECK(RUN(NULL, &stale, NULL, NULL) == XSL_VAULT_PAGE_STALE);
    CHECK(RUN(NULL, &page.revision, cancelled, &stale) == XSL_VAULT_PAGE_CANCELLED);
    owner->valid_key_mask = 4;
    CHECK(RUN(NULL, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_INVALID);
    owner->valid_key_mask = 0;
    owner->version = 1;
    CHECK(RUN(NULL, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_UNRELATED);
    CHECK(result.index == 77 && result.local_mask == 77);
    owner->version = 2;
    CHECK(RUN(NULL, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_OK);
    CHECK(result.index == 2 && result.hd_checked && result.local_mask == mask && !result.approved_local_mask);
    owner->valid_key_mask = (uint16_t)(mask ? mask : 1);
    owner->valid = 1;
    CHECK(RUN(NULL, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_OK);
    CHECK(result.local_mask == mask && result.approved_local_mask == mask);
    if (mask) {
        owner->valid_key_mask = (uint16_t)(mask ^ 3u);
        CHECK(RUN(NULL, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_OK &&
              result.local_mask == mask && !result.approved_local_mask);
    }
    review.transaction.authorizations = 3;
    review.transaction.approvals[1] = *owner;
    review.transaction.approvals[1].valid = 0;
    review.transaction.approvals[1].valid_key_mask = 0;
    memcpy(review.transaction.approvals[1].address, id, XSL_HASH_SIZE);
    review.transaction.approvals[2].version = 1;
    memcpy(review.transaction.approvals[2].address, id, XSL_HASH_SIZE);
    review.output_count = 2;
    review.transaction.amounts.output_total = 9000;
    review.outputs[0] = (XslOutput){.version = 2, .amount = 7000};
    memcpy(review.outputs[0].address, id, XSL_HASH_SIZE);
    review.outputs[1] = (XslOutput){.version = 1, .amount = 2000, .address = {77}};
    XslWalletSavedVaultReview batch = {.outputs={.vault_total=77}};
    CHECK(xsl_wallet_cosign_vault_review_leased(path, hd_pass, NULL, &lease, id, &page.revision,
        &review, cancelled, &stale, &batch) == XSL_VAULT_PAGE_CANCELLED && batch.outputs.vault_total == 77);
    CHECK(xsl_wallet_cosign_vault_review_leased(path, hd_pass, NULL, &lease, id, &page.revision,
        &review, NULL, NULL, &batch) == XSL_VAULT_PAGE_OK);
    CHECK(batch.outputs.vault_total == 7000 && batch.outputs.external_total == 2000 &&
          batch.outputs.returns_to_vault[0] && !batch.outputs.returns_to_vault[1]);
    CHECK(batch.owners[0].hd_checked && batch.owners[0].index == 2 && batch.owners[0].local_mask == mask &&
          !batch.owners[0].approved_local_mask);
    CHECK(batch.owners[1].hd_checked && batch.owners[1].index == 0 && batch.owners[1].local_mask &&
          !batch.owners[1].approved_local_mask && !batch.owners[2].hd_checked);
    puts("Single wallet review kept return totals and matched HD owners in original order.");
    xsl_wallet_lock_release(&lease);
    CHECK(RUN(NULL, &page.revision, NULL, NULL) == XSL_VAULT_PAGE_LOST_LEASE);
    #undef RUN
    printf("Verified selected Rust HD owner at slot 2: %s.\n", mask ? "eligible" : "wrong slot key rejected");
    return 0;
}

static int sign_reviewed(char **argv, int stored)
{
    const char *path = argv[2];
    XslWalletLock lease;
    CHECK(xsl_wallet_lock_acquire(path,&lease) == XSL_WALLET_LOCK_OK);
    XslWalletVaultPage page;
    CHECK(xsl_wallet_saved_vaults_leased(path,hd_pass,NULL,&lease,XSL_DEVNET,0,NULL,&page) == XSL_VAULT_PAGE_OK);
    CHECK(page.count == 1);
    const uint8_t *id = page.rows[0].policy.identity.hash;
    XslRpcClient client = {argv[3],argv[4],3000};
    XslRpcPin *pin;
    CHECK(xsl_rpc_pin(&client,&pin) == XSL_RPC_CALL_OK);
    XslCosignInspection review;
    XslCosignInspectionStatus ok = xsl_wallet_cosign_inspect(pin,argv[5],strlen(argv[5]),
        xsl_verify_signature_reference,NULL,NULL,NULL,&review);
    CHECK(ok.review == XSL_COSIGN_REVIEW_OK && ok.anchor == XSL_COSIGN_ANCHOR_OK &&
          review.transaction.authorizations == 1);
    XslCosignRequest *req;
    CHECK(xsl_cosign_decode(argv[5],strlen(argv[5]),&req));
    char marker, *out = &marker;
    size_t n = 77, added = 77;
    uint8_t public_key[XSL_SQISIGN_KEY_BYTES] = {0};
    if (stored) CHECK(strlen(argv[7]) == 2 * sizeof public_key &&
                      xsl_wallet_unhex(argv[7],2 * sizeof public_key,public_key));
    if (stored && strspn(argv[7],"0") != 2 * sizeof public_key) {
        XslWalletSavedVaultReview eligibility;
        CHECK(xsl_wallet_cosign_vault_review_leased(path,hd_pass,NULL,&lease,id,&page.revision,
            &review,NULL,NULL,&eligibility) == XSL_VAULT_PAGE_OK);
        const XslWalletHdOwnerApproval *row = &eligibility.owners[0];
        CHECK(row->stored_checked && !row->hd_checked);
        if (!strcmp(argv[6],"sign")) {
            CHECK(row->stored_mask && !row->approved_stored_mask &&
                  !memcmp(row->single_stored_key,public_key,sizeof public_key));
        } else if (!strcmp(argv[6],"duplicate")) {
            CHECK(row->stored_mask && row->stored_mask == row->approved_stored_mask);
        } else CHECK(!row->stored_mask && !row->approved_stored_mask);
    }
#define RUN(passarg, revision, cancel, ctx) (stored ? \
    xsl_wallet_cosign_sign_stored_leased(path,hd_pass,passarg,&lease,revision,id,pin,req,&review,0, \
        public_key,cancel,ctx,&out,&n,&added) : \
    xsl_wallet_cosign_sign_hd_leased(path,hd_pass,passarg,&lease,revision,id,pin,req,&review,0, \
        cancel,ctx,&out,&n,&added))
    CHECK(RUN(&marker,&page.revision,NULL,NULL) == XSL_VAULT_PAGE_AUTH);
    struct stat stale = page.revision;
    ++stale.st_size;
    CHECK(RUN(NULL,&stale,NULL,NULL) == XSL_VAULT_PAGE_STALE);
    CHECK(RUN(NULL,&page.revision,cancelled,&marker) == XSL_VAULT_PAGE_CANCELLED);
    CHECK(out == &marker && n == 77 && added == 77);
    const int has_key = strcmp(argv[6],"unrelated") && strcmp(argv[6],"ambiguous");
    if (has_key) {
        review.checked_tip.hash[0] ^= 1;
        CHECK(RUN(NULL,&page.revision,NULL,NULL) == XSL_VAULT_PAGE_TIP_CHANGED);
        review.checked_tip.hash[0] ^= 1;
        review.transaction.digest[0] ^= 1;
        CHECK(RUN(NULL,&page.revision,NULL,NULL) == XSL_VAULT_PAGE_INVALID);
        review.transaction.digest[0] ^= 1;
        CHECK(out == &marker && n == 77 && added == 77);
        CHECK(RUN(NULL,&page.revision,NULL,NULL) == XSL_VAULT_PAGE_OK);
        CHECK(added == (size_t)(!strcmp(argv[6],"sign")) && n == strlen(out));
        if (!added) CHECK(!strcmp(out,argv[5]));
        puts(out);
        free(out);
    } else {
        XslWalletVaultPageStatus no_key = !strcmp(argv[6],"ambiguous") ?
            XSL_VAULT_PAGE_INVALID : XSL_VAULT_PAGE_UNRELATED;
        CHECK(RUN(NULL,&page.revision,NULL,NULL) == no_key);
        CHECK(out == &marker && n == 77 && added == 77);
    }
    xsl_wallet_lock_release(&lease);
    CHECK(RUN(NULL,&page.revision,NULL,NULL) == XSL_VAULT_PAGE_LOST_LEASE);
#undef RUN
    xsl_cosign_free(req);
    xsl_rpc_unpin(pin);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 7 && !strcmp(argv[1],"hd-sign")) return sign_reviewed(argv,0);
    if (argc == 8 && !strcmp(argv[1],"stored-sign")) return sign_reviewed(argv,1);
    if (argc == 5 && !strcmp(argv[1], "hd-owner")) return hd_owner(argv);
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
