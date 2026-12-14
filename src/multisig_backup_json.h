#ifndef XSL_MULTISIG_BACKUP_JSON_H
#define XSL_MULTISIG_BACKUP_JSON_H
#include "multisig_backup_check.h"

/* Maximum backup file size in this preview. Covers normally serialized
 * v0.0.7 backups at the maximum active + reserve population. */
enum { XSL_BACKUP_JSON_MAX = 40 * 1024 * 1024 };

typedef struct {
    XslMultisigIdentity identity;
    XslNetwork network;
    uint32_t account, active_count;
    uint8_t threshold, cosigner_count;
} XslBackupPreview;

/* Verify a public .scruple-vault.json without writing it, attaching it to a
 * wallet or asserting possession. Out is only written on success. */
XslBackupCheck xsl_multisig_backup_preview(const unsigned char *json, size_t length,
    XslNetwork expected, int (*cancelled)(void *), void *context,
    XslBackupPreview *out);


/* The persistable public record exposes only fields understood by the Rust
 * v0.0.7 wallet. Unknown backup metadata (including unknown vault/cosigner
 * fields) is never copied into a destination wallet. No write is performed. */
typedef struct XslBackupRecord XslBackupRecord;
XslBackupCheck xsl_multisig_backup_record_prepare(const unsigned char *, size_t,
    XslNetwork, int (*cancelled)(void *), void *context, XslBackupRecord **out);
const XslBackupPreview *xsl_multisig_backup_record_preview(const XslBackupRecord *);
const unsigned char *xsl_multisig_backup_record_json(const XslBackupRecord *, size_t *length);
void xsl_multisig_backup_record_free(XslBackupRecord *);

#endif
