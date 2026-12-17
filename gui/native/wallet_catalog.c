#define _POSIX_C_SOURCE 200809L
#include "wallet_catalog.h"
#include "wallet_document.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct { dev_t dev; ino_t ino; } Identity;

enum { CATALOG_ROWS = 128, CATALOG_ENTRIES = 4096, CATALOG_BYTES = 32 * 1024 * 1024 };

static unsigned char fold(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + 'a' - 'A') : c;
}

static int order(const void *first, const void *second)
{
    const ScrupleWalletEntry *a = first, *b = second;
    const unsigned char *p = (const unsigned char *)a->name, *q = (const unsigned char *)b->name;
    while (*p && fold(*p) == fold(*q)) { ++p; ++q; }
    int result = (int)fold(*p) - (int)fold(*q);
    return result ? result : strcmp(a->path, b->path);
}

void scruple_wallet_catalog_free(ScrupleWalletCatalog *out)
{
    for (size_t i = 0; i < out->count; ++i) {
        free(out->rows[i].name);
        free(out->rows[i].path);
    }
    free(out->rows);
    *out = (ScrupleWalletCatalog){0};
}

static char *join(const char *dir, const char *name)
{
    if (!dir) return strdup(name);
    size_t a = strlen(dir), b = strlen(name);
    if (a > SIZE_MAX - 2 || b > SIZE_MAX - a - 2) return NULL;
    int slash = a && dir[a - 1] != '/';
    char *path = malloc(a + b + (size_t)slash + 1);
    if (!path) return NULL;
    memcpy(path, dir, a);
    if (slash) path[a++] = '/';
    memcpy(path + a, name, b + 1);
    return path;
}

static int add(ScrupleWalletCatalog *out, Identity *seen, size_t *budget, int dir_fd,
               const char *dir, const char *file)
{
    if (!*budget || out->count == CATALOG_ROWS) { out->limited = 1; return 1; }
    char *path = join(dir, file);
    if (!path) return 0;
    for (size_t i = 0; i < out->count; ++i)
        if (!strcmp(path, out->rows[i].path)) { free(path); return 1; }
    int encrypted;
    size_t charged;
    struct stat identity;
    XslWalletViewResult result = xsl_wallet_document_probe(dir_fd, file, *budget,
                                                          &charged, &encrypted, &identity);
    *budget -= charged;
    if (result != XSL_WALLET_VIEW_OK) { free(path); return 1; }
    for (size_t i = 0; i < out->count; ++i)
        if (identity.st_dev == seen[i].dev && identity.st_ino == seen[i].ino) {
            free(path);
            return 1;
        }
    seen[out->count] = (Identity){identity.st_dev, identity.st_ino};
    const char *name = strrchr(file, '/');
    name = name ? name + 1 : file;
    const char *dot = strrchr(name, '.');
    size_t len = dot && dot != name ? (size_t)(dot - name) : strlen(name);
    char *stem = strndup(name, len);
    if (!stem) { free(path); return 0; }
    out->rows[out->count++] = (ScrupleWalletEntry){stem, path, encrypted};
    return 1;
}

int scruple_wallet_catalog(const char *directory, const char *explicit_wallet,
                           ScrupleWalletCatalog *out)
{
    *out = (ScrupleWalletCatalog){0};
    out->rows = calloc(CATALOG_ROWS, sizeof *out->rows);
    if (!out->rows) return 0;
    Identity seen[CATALOG_ROWS];
    size_t budget = CATALOG_BYTES;
    if (explicit_wallet && !add(out, seen, &budget, AT_FDCWD, NULL, explicit_wallet)) goto failed;
    if (directory) {
        int fd = open(directory, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
        if (fd < 0 && errno != ENOENT) goto failed;
        if (fd >= 0) {
            DIR *dir = fdopendir(fd);
            if (!dir) { close(fd); goto failed; }
            size_t count = 0;
            int ok = 1;
            while (!out->limited) {
                errno = 0;
                struct dirent *ent = readdir(dir);
                if (!ent) { ok = errno == 0; break; }
                if (++count > CATALOG_ENTRIES) { out->limited = 1; break; }
                size_t len = strlen(ent->d_name);
                if (len <= 5 || strcmp(ent->d_name + len - 5, ".json")) continue;
                if (!add(out, seen, &budget, fd, directory, ent->d_name)) { ok = 0; break; }
            }
            if (closedir(dir) != 0 || !ok) goto failed;
        }
    }
    qsort(out->rows, out->count, sizeof *out->rows, order);
    return 1;
failed:
    scruple_wallet_catalog_free(out);
    return 0;
}
