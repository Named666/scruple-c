#define _POSIX_C_SOURCE 200809L
#include "wallet_create.h"
#include "wallet_crypto.h"
#include "wallet_file.h"
#include "wallet_multisig_pool.h"
#include "wallet_vault_save.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"new vault save:%d: %s\n",__LINE__,#v); exit(1); } } while (0)

static const char *pass(void *p) { return p; }
static int cancelled(void *p) { return p != NULL; }

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const char *file = argv[1];
    const uint8_t entropy[16] = {0};
    char phrase[XSL_BIP39_PHRASE_MAX], address[XSL_ADDRESS_TEXT_MAX];
    CHECK(xsl_wallet_create(file, entropy, sizeof entropy, 1, "fixture", phrase, address) == XSL_WALLET_CREATE_OK);
    xsl_wallet_crypto_wipe(phrase,sizeof phrase);
    struct stat revision, after;
    CHECK(!lstat(file,&revision));
    XslWalletLock lock;
    CHECK(xsl_wallet_lock_acquire(file,&lock) == XSL_WALLET_LOCK_OK);
    uint8_t *local, *remote;
    CHECK(xsl_wallet_multisig_pool_leased(file,pass,"fixture",&lock,&revision,9,2,NULL,NULL,NULL,&local) == XSL_WALLET_MS_POOL_OK);
    uint8_t seed[64] = {41};
    CHECK(xsl_wallet_multisig_pool(seed,9,0,2,NULL,NULL,NULL,&remote) == XSL_WALLET_MS_POOL_OK);
    xsl_wallet_crypto_wipe(seed,sizeof seed);
    XslMultisigFinal final = {.network=XSL_DEVNET,.session={7},.threshold=2,.count=2,.account=9,.name="Test new vault"};
    size_t i = memcmp(local,remote,XSL_SQISIGN_KEY_BYTES) < 0 ? 0 : 1;
    final.pools[i] = (XslMultisigPublicPool){local,NULL,2,0};
    final.pools[1-i] = (XslMultisigPublicPool){remote,NULL,2,0};
    final.roles[i] = 0;
    final.roles[1-i] = 1;
    XslMultisigFinalView view;
    CHECK(xsl_multisig_final_inspect(&final,XSL_DEVNET,final.session,local,NULL,NULL,&view) == XSL_MS_FINAL_OK);
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"fixture",&lock,&revision,
        &final,final.session,local,123,cancelled,local) == XSL_VAULT_SAVE_CANCELLED);
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"wrong",&lock,&revision,
        &final,final.session,local,123,NULL,NULL) == XSL_VAULT_SAVE_AUTH);
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"fixture",&lock,&revision,
        &final,final.session,remote,123,NULL,NULL) == XSL_VAULT_SAVE_INVALID);
    /* A valid different rotated key must not pass merely because index 0 matches. */
    uint8_t wrong[XSL_SQISIGN_KEY_BYTES];
    memcpy(wrong,local+XSL_SQISIGN_KEY_BYTES,sizeof wrong);
    memcpy(local+XSL_SQISIGN_KEY_BYTES,remote,sizeof wrong);
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"fixture",&lock,&revision,
        &final,final.session,local,123,NULL,NULL) == XSL_VAULT_SAVE_INVALID);
    memcpy(local+XSL_SQISIGN_KEY_BYTES,wrong,sizeof wrong);
    CHECK(!lstat(file,&after) && xsl_wallet_file_identity_equal(&revision,&after));
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"fixture",&lock,&revision,
        &final,final.session,local,123,NULL,NULL) == XSL_VAULT_SAVE_OK);
    CHECK(!lstat(file,&after) && !xsl_wallet_file_identity_equal(&revision,&after));
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"fixture",&lock,&revision,
        &final,final.session,local,999,NULL,NULL) == XSL_VAULT_SAVE_STALE);
    CHECK(xsl_wallet_save_new_vault_leased(file,pass,"fixture",&lock,&after,
        &final,final.session,local,999,NULL,NULL) == XSL_VAULT_SAVE_EXISTS);
    CHECK(!lstat(file,&revision) && xsl_wallet_file_identity_equal(&after,&revision));
    xsl_wallet_lock_release(&lock);
    free(local);
    free(remote);
    puts(view.identity.address);
    return 0;
}
