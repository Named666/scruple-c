#include "multisig_backup_check.h"
#include "sqisign.h"

#include <string.h>

XslBackupCheck xsl_multisig_backup_check(XslNetwork network,
    const XslMultisigPublicVault *vault, const XslHash id, const char *code,
    const XslHash checksum, int (*cancelled)(void *), void *context,
    XslMultisigIdentity *out)
{
    if (!out || !code || !checksum) return XSL_BACKUP_INVALID;
    if (cancelled && cancelled(context)) return XSL_BACKUP_CANCELLED;

    XslMultisigDescriptor descriptor;
    XslMultisigIdentity identity;
    XslHash expected_checksum;
    if (!xsl_multisig_pool_descriptor(vault, 0, &descriptor) ||
        !xsl_multisig_identity(network, &descriptor, &identity) ||
        !xsl_multisig_pool_checksum(network, vault, id, expected_checksum))
        return XSL_BACKUP_INVALID;
    if (strcmp(identity.security_code, code)) return XSL_BACKUP_CODE;
    if (memcmp(expected_checksum, checksum, sizeof expected_checksum)) return XSL_BACKUP_CHECKSUM;

    for (size_t i = 0; i < vault->count; ++i) {
        const XslMultisigPublicPool *pool = &vault->cosigners[i];
        const uint8_t *sets[] = {pool->active, pool->reserve};
        const uint32_t counts[] = {pool->active_count, pool->reserve_count};
        for (size_t set = 0; set < 2; ++set)
            for (uint32_t key = 0; key < counts[set]; ++key) {
                if (cancelled && cancelled(context)) return XSL_BACKUP_CANCELLED;
                if (!xsl_sqi_validate_public_curve(sets[set] + (size_t)key * XSL_SQISIGN_KEY_BYTES))
                    return XSL_BACKUP_CURVE;
            }
    }
    if (cancelled && cancelled(context)) return XSL_BACKUP_CANCELLED;
    *out = identity;
    return XSL_BACKUP_OK;
}
