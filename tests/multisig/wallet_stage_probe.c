#include "wallet_vault_stage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    unsigned char input[32768];
    size_t size = fread(input, 1, sizeof input, stdin);
    XslJsonView root, values[2];
    static const char *const names[] = {"backup", "wallet"};
    XslBackupRecord *record = NULL;
    if (ferror(stdin) || size == sizeof input || !xsl_json_object(input, size, &root) ||
        !xsl_json_fields(root, names, values, 2) || !values[0].start ||
        xsl_multisig_backup_record_prepare(values[0].start, (size_t)(values[0].end - values[0].start),
            XSL_DEVNET, NULL, NULL, &record) != XSL_BACKUP_OK) {
        puts("invalid");
        return 0;
    }
    XslWalletBytes out = {0};
    XslVaultStage result = xsl_wallet_stage_vault(values[1], record, &out);
    xsl_multisig_backup_record_free(record);
    if (result == XSL_VAULT_STAGE_INVALID) { puts("invalid"); return 0; }
    if (result == XSL_VAULT_STAGE_UNCHANGED) {
        puts("unchanged");
        return out.data || out.size;
    }
    puts(result == XSL_VAULT_STAGE_REPLACED ? "replaced" : "added");
    int ok = fwrite(out.data, 1, out.size, stdout) == out.size;
    free(out.data);
    return !ok;
}
