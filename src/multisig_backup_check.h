#ifndef XSL_MULTISIG_BACKUP_CHECK_H
#define XSL_MULTISIG_BACKUP_CHECK_H
#include "multisig_public_pool.h"

typedef enum {
    XSL_BACKUP_OK, XSL_BACKUP_INVALID, XSL_BACKUP_CODE,
    XSL_BACKUP_CHECKSUM, XSL_BACKUP_CURVE, XSL_BACKUP_CANCELLED
} XslBackupCheck;

/* Validates the decoded Rust v0.0.7 public backup fields. The caller parses
 * and checks the format/version/net strings and Rust trimming first, and
 * verifies any locally held cosigner separately before attaching to a wallet.
 * Checksum and security code are not proof of possession. The worker's
 * optional cancellation callback is polled between public curve validations.
 * Output stays unchanged on any failure; no vault or wallet is modified. */
XslBackupCheck xsl_multisig_backup_check(XslNetwork,
    const XslMultisigPublicVault *, const XslHash claimed_id,
    const char *trimmed_code, const XslHash claimed_checksum,
    int (*cancelled)(void *), void *context, XslMultisigIdentity *out);
#endif
