#ifndef XSL_MULTISIG_BACKUP_JSON_H
#define XSL_MULTISIG_BACKUP_JSON_H
#include "multisig_backup_check.h"
#include "multisig_final.h"
#include "multisig_rotation.h"
#include "json_view.h"
#include "multisig_cosign_verify.h"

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


enum { XSL_SAVED_VAULT_NAME_CAP = 129 };
typedef struct {
    char name[XSL_SAVED_VAULT_NAME_CAP];
    XslBackupPreview policy;
    XslMultisigCursors cursors;
    XslMultisigReceive receive;
} XslSavedVault;

/* View a saved public record in an authenticated wallet. Computes the
 * stored-cursor address, not fresh or unused balance. Validates shape and
 * the public curves used by the displayed identities, without wallet writes. */
int xsl_multisig_saved_vault_summary(XslJsonView, XslNetwork, XslSavedVault *);

typedef struct {
    uint8_t returns_to_vault[XSL_COSIGN_OUTPUTS]; /* exact output order */
    uint64_t vault_total, external_total;
} XslSavedVaultOutputMatch;

typedef enum {
    XSL_VAULT_MATCH_OK, XSL_VAULT_MATCH_INVALID, XSL_VAULT_MATCH_CANCELLED,
    XSL_VAULT_MATCH_UNRELATED
} XslSavedVaultMatchStatus;

/* Compare approved input owner hashes and requested outputs to the selected
 * saved vault's active pool. Do not source this record from the request.
 * Membership requires an input from that vault. This proves neither wallet
 * key possession nor that an address is fresh or spendable. */
XslSavedVaultMatchStatus xsl_multisig_saved_vault_match_outputs(XslJsonView, XslNetwork,
    const XslCosignApproval *, size_t, const XslOutput *, size_t,
    int (*cancelled)(void *), void *, XslSavedVaultOutputMatch *);

typedef struct {
    uint32_t account, index, active_count;
    XslMultisigDescriptor descriptor;
    /* Same saved cosigner order, not canonical descriptor key order. */
    uint8_t primary[XSL_MAX_MULTISIG_KEYS][XSL_SQISIGN_KEY_BYTES];
    uint8_t at_slot[XSL_MAX_MULTISIG_KEYS][XSL_SQISIGN_KEY_BYTES];
} XslSavedVaultOwnerSlot;

/* Locate one v2 input owner in the saved active pool, never in reserve
 * or in request metadata. Output is unchanged on failure/unrelated. */
XslSavedVaultMatchStatus xsl_multisig_saved_vault_owner_slot(XslJsonView, XslNetwork,
    const XslCosignApproval *, int (*cancelled)(void *), void *, XslSavedVaultOwnerSlot *);

/* The same verified scan can also visit matched owner slots. The visitor
 * borrows data only during the call, in slot order, with original row index. */
typedef void (*XslSavedVaultVisitOwner)(void *, size_t, const XslSavedVaultOwnerSlot *);
XslSavedVaultMatchStatus xsl_multisig_saved_vault_review(XslJsonView, XslNetwork,
    const XslCosignApproval *, size_t, const XslOutput *, size_t,
    int (*cancelled)(void *), void *, XslSavedVaultVisitOwner, void *,
    XslSavedVaultOutputMatch *);

/* Select a receive address using a snapshot lookup supplied by the caller.
 * Validates canonical policy, stored ID and the selected public curves.
 * A legacy or exhausted result is not evidence of unused status. */
int xsl_multisig_saved_vault_receive(XslJsonView, XslNetwork,
    XslMultisigSeenQuery, void *context, XslMultisigReceive *, int *legacy);

/* Export exactly one saved public vault object (not a wallet document).
 * Only v0.0.7 public vault/cosigner fields are emitted, with derived network,
 * code and checksum. Validates full pool and reserve curves. On success
 * caller owns the returned malloc buffer, with a trailing NUL outside length.
 * Outputs stay unchanged on failure. No file, clipboard or wallet writes. */
XslBackupCheck xsl_multisig_backup_export(const unsigned char *vault, size_t size,
    XslNetwork, int (*cancelled)(void *), void *context,
    unsigned char **out, size_t *length);

/* The persistable public record exposes only fields understood by the Rust
 * v0.0.7 wallet. Unknown backup metadata (including unknown vault/cosigner
 * fields) is never copied into a destination wallet. No write is performed. */
typedef struct XslBackupRecord XslBackupRecord;
XslBackupCheck xsl_multisig_backup_record_prepare(const unsigned char *, size_t,
    XslNetwork, int (*cancelled)(void *), void *context, XslBackupRecord **out);
/* Build only the public Rust wallet record from a locally assembled final
 * payload. Requires the expected nonzero session and local index-0 public
 * key. Membership does not establish possession. No wallet access/writes. */
XslBackupCheck xsl_multisig_backup_record_from_final(const XslMultisigFinal *,
    XslNetwork, const uint8_t expected_session[8], const uint8_t local_key[XSL_SQISIGN_KEY_BYTES],
    uint64_t created_at, int (*cancelled)(void *), void *context, XslBackupRecord **out);
const XslBackupPreview *xsl_multisig_backup_record_preview(const XslBackupRecord *);
const unsigned char *xsl_multisig_backup_record_json(const XslBackupRecord *, size_t *length);
void xsl_multisig_backup_record_free(XslBackupRecord *);

#endif
