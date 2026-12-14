#define _POSIX_C_SOURCE 200809L
#include "wallet_multisig_pool.h"
#include "wallet_create.h"
#include "wallet_crypto.h"
#include "wallet_file.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(v) do { if (!(v)) { fprintf(stderr,"hd pool:%d: %s\n",__LINE__,#v); exit(1); } } while (0)

static const char *pass(void *p) { return p; }

typedef struct {
    size_t done, stop_at;
    const char *touch;
} Tracker;

static int stop(void *p)
{
    const Tracker *t = p;
    return t->stop_at && t->done >= t->stop_at;
}

static void progress(void *p, size_t done, size_t total)
{
    Tracker *t = p;
    CHECK(t->done + 1 == done && done <= total);
    t->done = done;
    if (t->touch && done == total) {
        struct timespec times[2] = {{0, UTIME_OMIT}, {1700000000, 123}};
        CHECK(!utimensat(AT_FDCWD, t->touch, times, 0));
    }
}

static void match(const uint8_t *keys, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        char encoded[2*XSL_SQISIGN_KEY_BYTES+2];
        CHECK(fgets(encoded,sizeof encoded,stdin));
        CHECK(encoded[sizeof encoded-2] == '\n');
        uint8_t expected[XSL_SQISIGN_KEY_BYTES];
        CHECK(xsl_wallet_unhex(encoded, sizeof encoded-2, expected));
        CHECK(!memcmp(keys+i*XSL_SQISIGN_KEY_BYTES,expected,sizeof expected));
    }
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const uint8_t entropy[16] = {0};
    const char *file = argv[1];
    char phrase[XSL_BIP39_PHRASE_MAX], address[XSL_ADDRESS_TEXT_MAX];
    CHECK(xsl_wallet_create(file, entropy, sizeof entropy, 1, "fixture", phrase, address) == XSL_WALLET_CREATE_OK);
    uint8_t seed[64], sentinel, *keys = &sentinel;
    CHECK(xsl_bip39_mnemonic_to_seed(phrase, "", seed));
    xsl_wallet_crypto_wipe(phrase, sizeof phrase);
    struct stat identity, after;
    CHECK(!lstat(file, &identity));
    CHECK(xsl_wallet_multisig_pool_leased(file, pass, "fixture", NULL, &identity,
        0, 2, NULL, NULL, NULL, &keys) == XSL_WALLET_MS_POOL_LOCK && keys == &sentinel);
    XslWalletLock lease;
    CHECK(xsl_wallet_lock_acquire(file, &lease) == XSL_WALLET_LOCK_OK);
    CHECK(xsl_wallet_multisig_pool_leased(file, pass, "wrong", &lease, &identity,
        0, 2, NULL, NULL, NULL, &keys) == XSL_WALLET_MS_POOL_AUTH && keys == &sentinel);
    Tracker t = {.stop_at = 1};
    CHECK(xsl_wallet_multisig_pool_leased(file, pass, "fixture", &lease, &identity,
        0, 2, stop, progress, &t, &keys) == XSL_WALLET_MS_POOL_CANCELLED && keys == &sentinel && t.done == 1);
    t = (Tracker){0};
    CHECK(xsl_wallet_multisig_pool_leased(file, pass, "fixture", &lease, &identity,
        0, 2, stop, progress, &t, &keys) == XSL_WALLET_MS_POOL_OK && t.done == 2);
    match(keys,2);
    free(keys);
    CHECK(!lstat(file,&after) && xsl_wallet_file_identity_equal(&identity,&after));

    t = (Tracker){0};
    CHECK(xsl_wallet_multisig_pool(seed,41,0,5,stop,progress,&t,&keys) == XSL_WALLET_MS_POOL_OK && t.done==5);
    match(keys,5);
    free(keys);
    CHECK(xsl_wallet_multisig_pool(seed, UINT32_MAX, UINT32_MAX-1, 5, NULL,NULL,NULL,&keys) == XSL_WALLET_MS_POOL_OK);
    match(keys,5);
    free(keys);
    CHECK(xsl_wallet_multisig_pool(seed,0,0,0,NULL,NULL,NULL,&keys) == XSL_WALLET_MS_POOL_OK && !keys);
    xsl_wallet_crypto_wipe(seed, sizeof seed);
    t = (Tracker){.touch=file};
    keys = &sentinel;
    CHECK(xsl_wallet_multisig_pool_leased(file, pass, "fixture", &lease, &identity,
        0, 1, stop, progress, &t, &keys) == XSL_WALLET_MS_POOL_STALE && keys == &sentinel);
    xsl_wallet_lock_release(&lease);
    puts("Rust HD public keys match: encrypted wallet, other account, saturated index. Cancellation, stale wallet and auth checked.");
    return 0;
}
