#include "wallet_qr.h"
#include "qrcodegen.h"

int scruple_receive_code(XslNetwork network, const char *stored, int legacy, ScrupleReceiveCode *out)
{
    enum { MAX_VERSION = 6, CAP = qrcodegen_BUFFER_LEN_FOR_VERSION(MAX_VERSION) };
    uint8_t work[CAP], encoded[CAP], version;
    XslHash hash;
    int parsed_network;
    if (!out) return 0;
    *out = (ScrupleReceiveCode){0};
    if (!stored || (unsigned)network > XSL_DEVNET ||
        !xsl_address_parse(stored, &parsed_network, &version, hash) ||
        (parsed_network >= 0 && parsed_network != (int)network) ||
        !(legacy ? xsl_address_format_legacy(version, hash, out->address, sizeof out->address) :
                   xsl_address_format_bech32m(network, version, hash, out->address, sizeof out->address)))
        return 0;
    /* Encode the address alone, not a URL, wallet name or payment request. */
    if (!qrcodegen_encodeText(out->address, work, encoded, qrcodegen_Ecc_MEDIUM,
                            1, MAX_VERSION, qrcodegen_Mask_AUTO, true)) {
        *out = (ScrupleReceiveCode){0};
        return 0;
    }
    out->side = (unsigned)qrcodegen_getSize(encoded);
    for (unsigned y = 0; y < out->side; ++y)
        for (unsigned x = 0; x < out->side; ++x)
            out->modules[y * out->side + x] = qrcodegen_getModule(encoded, (int)x, (int)y);
    return 1;
}
