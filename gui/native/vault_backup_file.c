#define _POSIX_C_SOURCE 200809L
#include "vault_backup_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static int unchanged(const struct stat *a, const struct stat *b)
{
    return a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static ScrupleVaultFileResult checked_file(const char *path, XslNetwork network,
    int (*cancelled)(void *), void *context, XslBackupPreview *preview, XslBackupRecord **record)
{
    if (!path || !*path || (!preview && !record)) return SCRUPLE_VAULT_FILE_UNREADABLE;
    if (cancelled && cancelled(context)) return SCRUPLE_VAULT_FILE_CANCELLED;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return SCRUPLE_VAULT_FILE_UNREADABLE;
    struct stat before, after;
    ScrupleVaultFileResult result = SCRUPLE_VAULT_FILE_UNREADABLE;
    unsigned char *bytes = NULL;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0) goto done;
    if (!before.st_size) { result = SCRUPLE_VAULT_FILE_INVALID; goto done; }
    if (before.st_size > XSL_BACKUP_JSON_MAX) { result = SCRUPLE_VAULT_FILE_TOO_LARGE; goto done; }
    const size_t size = (size_t)before.st_size;
    bytes = malloc(size);
    if (!bytes) goto done;
    for (size_t offset = 0; offset < size;) {
        if (cancelled && cancelled(context)) { result = SCRUPLE_VAULT_FILE_CANCELLED; goto done; }
        const size_t left = size - offset;
        ssize_t got = read(fd, bytes + offset, left > 65536 ? 65536 : left);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) goto done;
        if (!got) { result = SCRUPLE_VAULT_FILE_CHANGED; goto done; }
        offset += (size_t)got;
    }
    if (fstat(fd, &after)) goto done;
    if (!unchanged(&before, &after)) { result = SCRUPLE_VAULT_FILE_CHANGED; goto done; }
    XslBackupCheck checked = record ?
        xsl_multisig_backup_record_prepare(bytes, size, network, cancelled, context, record) :
        xsl_multisig_backup_preview(bytes, size, network, cancelled, context, preview);
    switch (checked) {
    case XSL_BACKUP_OK: result = SCRUPLE_VAULT_FILE_OK; break;
    case XSL_BACKUP_CANCELLED: result = SCRUPLE_VAULT_FILE_CANCELLED; break;
    default: result = SCRUPLE_VAULT_FILE_INVALID; break;
    }
done:
    free(bytes);
    (void)close(fd);
    return result;
}

ScrupleVaultFileResult scruple_vault_backup_file(const char *path, XslNetwork network,
    int (*cancelled)(void *), void *context, XslBackupPreview *preview)
{
    return checked_file(path, network, cancelled, context, preview, NULL);
}

ScrupleVaultFileResult scruple_vault_backup_record_file(const char *path, XslNetwork network,
    int (*cancelled)(void *), void *context, XslBackupRecord **record)
{
    return checked_file(path, network, cancelled, context, NULL, record);
}
