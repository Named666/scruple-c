#ifndef SCRUPLE_WALLET_CATALOG_H
#define SCRUPLE_WALLET_CATALOG_H
#include <stddef.h>

typedef struct { char *name, *path; int encrypted; } ScrupleWalletEntry;
typedef struct {
    ScrupleWalletEntry *rows;
    size_t count;
    int limited;
} ScrupleWalletCatalog;

/* Native metadata only. Scan the caller-selected directory, never recurse.
 * Include an optional explicit wallet path once. 0 means directory/I/O
 * error; a missing directory is empty. Free the catalog after a success. */
int scruple_wallet_catalog(const char *directory, const char *explicit_wallet,
                           ScrupleWalletCatalog *out);
void scruple_wallet_catalog_free(ScrupleWalletCatalog *);
#endif
