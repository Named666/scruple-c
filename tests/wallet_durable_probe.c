#define _POSIX_C_SOURCE 200809L
#include "wallet_file.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int block_file, block_directory, file_attempts, directory_attempts;
int __real_fsync(int);

int __wrap_fsync(int fd)
{
    struct stat st;
    assert(!fstat(fd, &st));
    if (S_ISDIR(st.st_mode)) {
        ++directory_attempts;
        if (block_directory) { errno = EIO; return -1; }
    } else {
        ++file_attempts;
        if (block_file) { errno = EIO; return -1; }
    }
    return __real_fsync(fd);
}

static void check(const char *path, const char *expected)
{
    char read[16];
    FILE *stream = fopen(path, "rb");
    assert(stream);
    size_t n = fread(read, 1, sizeof read, stream);
    assert(!fclose(stream));
    assert(strlen(expected) == n && !memcmp(expected, read, n));
}

int main(void)
{
    char directory[] = "/tmp/xsl-wallet-sync-XXXXXX";
    char path[160];
    assert(mkdtemp(directory));
    assert(snprintf(path, sizeof path, "%s/wallet", directory) > 0);
    assert(xsl_wallet_file_create_atomic_0600(path, "old", 3) == XSL_WALLET_FILE_OK);
    struct stat original;
    assert(!stat(path, &original));
    block_file = 1;
    assert(xsl_wallet_file_replace_durable_0600(path, "one", 3, &original) == XSL_WALLET_FILE_IO);
    assert(directory_attempts == 0);
    check(path, "old");

    block_file = 0;
    block_directory = 1;
    assert(xsl_wallet_file_replace_durable_0600(path, "two", 3, &original) == XSL_WALLET_FILE_UNCERTAIN);
    check(path, "two");
    assert(directory_attempts == 1);

    block_directory = 0;
    /* The old expected identity cannot overwrite the newly reserved wallet. */
    assert(xsl_wallet_file_replace_durable_0600(path, "bad", 3, &original) == XSL_WALLET_FILE_IO);
    check(path, "two");
    assert(!stat(path, &original));
    assert(xsl_wallet_file_replace_durable_0600(path, "new", 3, &original) == XSL_WALLET_FILE_OK);
    check(path, "new");
    assert(directory_attempts == 2 && file_attempts == 5);
    assert(!unlink(path) && !rmdir(directory));
    puts("Wallet reservation publication: pre-rename failure, uncertain directory durability, stale identity and success.");
    return 0;
}
