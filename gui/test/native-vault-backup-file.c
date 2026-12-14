#define _POSIX_C_SOURCE 200809L
#include "vault_backup_file.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "vault-file:%d: %s\n", __LINE__, #v); return 1; } } while (0)

static int cancel_now(void *ctx) { (void)ctx; return 1; }

typedef struct { const char *path; int checks, changed; } Alter;
static int alter(void *ctx)
{
    Alter *a = ctx;
    if (++a->checks == 2) a->changed = truncate(a->path, 8) == 0;
    return 0;
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 9);
    XslBackupPreview preview;
    REQUIRE(scruple_vault_backup_file(argv[1], XSL_DEVNET, NULL, NULL, &preview) == SCRUPLE_VAULT_FILE_OK);
    REQUIRE(!strcmp(preview.identity.address, argv[2]));
    unsigned char old[sizeof preview];
    memcpy(old, &preview, sizeof preview);
    REQUIRE(scruple_vault_backup_file(argv[1], XSL_TESTNET, NULL, NULL, &preview) == SCRUPLE_VAULT_FILE_INVALID);
    REQUIRE(scruple_vault_backup_file(argv[1], XSL_DEVNET, cancel_now, NULL, &preview) == SCRUPLE_VAULT_FILE_CANCELLED);
    for (int i = 3; i <= 5; ++i)
        REQUIRE(scruple_vault_backup_file(argv[i], XSL_DEVNET, NULL, NULL, &preview) == SCRUPLE_VAULT_FILE_UNREADABLE);
    REQUIRE(scruple_vault_backup_file(argv[6], XSL_DEVNET, NULL, NULL, &preview) == SCRUPLE_VAULT_FILE_TOO_LARGE);
    REQUIRE(scruple_vault_backup_file(argv[7], XSL_DEVNET, NULL, NULL, &preview) == SCRUPLE_VAULT_FILE_INVALID);
    Alter a = {argv[8], 0, 0};
    REQUIRE(scruple_vault_backup_file(argv[8], XSL_DEVNET, alter, &a, &preview) == SCRUPLE_VAULT_FILE_CHANGED);
    REQUIRE(a.changed && !memcmp(old, &preview, sizeof preview));
    puts("Native selected-file preview passed: exact Rust address, regular file only, bounded reads, cancellation and change detection.");
    return 0;
}
