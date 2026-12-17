#include "multisig_backup_json.h"
#include <stdio.h>

int main(void)
{
    unsigned char json[16384];
    size_t n = fread(json, 1, sizeof json, stdin);
    XslJsonView token;
    XslSavedVault row;
    if (ferror(stdin) || n == sizeof json || !xsl_json_object(json, n, &token) ||
        !xsl_multisig_saved_vault_summary(token, XSL_DEVNET, &row)) {
        puts("invalid");
        return 0;
    }
    printf("%s %s %lu %lu %lu %lu\n", row.policy.identity.address, row.receive.identity.address,
        (unsigned long)row.receive.index, (unsigned long)row.cursors.receive,
        (unsigned long)row.cursors.change, (unsigned long)row.policy.active_count);
    return 0;
}
