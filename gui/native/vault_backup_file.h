#ifndef SCRUPLE_GUI_VAULT_BACKUP_FILE_H
#define SCRUPLE_GUI_VAULT_BACKUP_FILE_H
#include "multisig_backup_json.h"

typedef enum {
    SCRUPLE_VAULT_FILE_OK, SCRUPLE_VAULT_FILE_UNREADABLE, SCRUPLE_VAULT_FILE_CHANGED,
    SCRUPLE_VAULT_FILE_TOO_LARGE, SCRUPLE_VAULT_FILE_INVALID, SCRUPLE_VAULT_FILE_CANCELLED
} ScrupleVaultFileResult;

/* Linux desktop worker: consumes only a path selected in the native picker.
 * Never accept a path from JavaScript. No wallet access or file writes.
 * The path and callback context must stay live until this call returns. */
ScrupleVaultFileResult scruple_vault_backup_file(const char *path, XslNetwork,
    int (*cancelled)(void *), void *context, XslBackupPreview *preview);

/* Identical bounded read, returning an owned validated record suitable
 * for a later explicit restore review. */
ScrupleVaultFileResult scruple_vault_backup_record_file(const char *, XslNetwork,
    int (*cancelled)(void *), void *context, XslBackupRecord **record);

#endif
