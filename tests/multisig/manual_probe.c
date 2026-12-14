#include "multisig_manual.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int n = atoi(argv[1]), m = atoi(argv[2]);
    if (n < 0 || n > 2 || m < 0 || m > 255) return 2;
    char text[XSL_MULTISIG_TEXT_MAX + 1];
    size_t len = fread(text, 1, sizeof text, stdin);
    XslMultisigIdentity id = {.auth_bytes = 9999};
    XslMultisigManualStatus status =
        xsl_multisig_derive_manual((XslNetwork)n, (uint8_t)m, text, len, &id);
    if (status == XSL_MULTISIG_MANUAL_OK) puts(id.address);
    else if (id.auth_bytes == 9999) printf("invalid:%d\n", status);
    else return 2;
    return 0;
}
