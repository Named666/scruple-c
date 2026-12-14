#include "multisig_backup_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 2 || strlen(argv[1]) != 1 || argv[1][0] < '0' || argv[1][0] > '2') return 1;
    enum { MAX = 8192 };
    unsigned char json[MAX];
    size_t n = fread(json, 1, sizeof json, stdin);
    if (ferror(stdin) || n >= sizeof json) return 1;
    XslBackupPreview value;
    unsigned char marker[sizeof value];
    memset(&value, 0xa5, sizeof value);
    memcpy(marker, &value, sizeof value);
    XslBackupCheck result = xsl_multisig_backup_preview(json, n,
        (XslNetwork)(argv[1][0] - '0'), NULL, NULL, &value);
    if (result != XSL_BACKUP_OK) {
        if (memcmp(&value, marker, sizeof value)) return 1;
        puts("invalid");
    } else {
        printf("%s %s %u %u %lu %lu\n", value.identity.address, value.identity.security_code,
            (unsigned)value.threshold, (unsigned)value.cosigner_count,
            (unsigned long)value.account, (unsigned long)value.active_count);
    }
    return 0;
}
