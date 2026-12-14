#include "multisig_descriptor.h"

#include <assert.h>
#include <string.h>

int main(void)
{
    uint8_t keys[XSL_MAX_MULTISIG_KEYS + 1][XSL_SQISIGN_KEY_BYTES] = {{0}};
    const uint8_t *raw = (const uint8_t *)&keys;
    for (size_t i = 0; i < XSL_MAX_MULTISIG_KEYS; ++i)
        keys[i][XSL_SQISIGN_KEY_BYTES - 1] = (uint8_t)(XSL_MAX_MULTISIG_KEYS - i);
    XslMultisigDescriptor desc;
    assert(xsl_multisig_descriptor(2, XSL_MAX_MULTISIG_KEYS, raw, &desc));
    for (size_t i = 0; i < desc.key_count; ++i)
        assert(desc.keys[i][XSL_SQISIGN_KEY_BYTES - 1] == i + 1);
    XslMultisigIdentity a, b;
    assert(xsl_multisig_identity(XSL_DEVNET, &desc, &a));
    assert(xsl_multisig_identity(XSL_MAINNET, &desc, &b));
    assert(!memcmp(a.hash, b.hash, sizeof a.hash));
    assert(a.auth_bytes == 4 + XSL_MAX_MULTISIG_KEYS * 83 + 2 * 177);
    assert(strncmp(a.address, "dxsl1z", 6) == 0 && strncmp(b.address, "xsl1z", 5) == 0);
    assert(strlen(a.security_code) == 9 && a.security_code[4] == '-');
    assert(strcmp(a.security_code, b.security_code));

    keys[1][XSL_SQISIGN_KEY_BYTES - 1] = keys[0][XSL_SQISIGN_KEY_BYTES - 1];
    assert(!xsl_multisig_descriptor(2, 2, raw, &desc));
    assert(!xsl_multisig_descriptor(0, 2, raw, &desc));
    assert(!xsl_multisig_descriptor(3, 2, raw, &desc));
    assert(!xsl_multisig_descriptor(1, 0, raw, &desc));
    assert(!xsl_multisig_descriptor(1, XSL_MAX_MULTISIG_KEYS + 1, raw, &desc));
    assert(!xsl_multisig_identity((XslNetwork)3, &desc, &a));
    assert(desc.key_count == XSL_MAX_MULTISIG_KEYS);
    desc.keys[0][XSL_SQISIGN_KEY_BYTES - 1] = 2;
    assert(!xsl_multisig_identity(XSL_DEVNET, &desc, &a));
    assert(a.auth_bytes == b.auth_bytes);
    return 0;
}
