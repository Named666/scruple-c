#include "wallet_qr.h"
#include "qrcodegen.h"
#include <string.h>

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


ScrupleCosignQrStatus scruple_cosign_qr(const char *reviewed_code, ScrupleCosignQr *out)
{
    static const char prefix[] = "xslms1:p:";
    if (!out || !reviewed_code || strncmp(reviewed_code,prefix,sizeof prefix - 1) ||
        !reviewed_code[sizeof prefix - 1]) return SCRUPLE_COSIGN_QR_INVALID;
    const size_t size = strlen(reviewed_code);
    if (size > SCRUPLE_COSIGN_QR_MAX_CHARS) return SCRUPLE_COSIGN_QR_TOO_LARGE;

    uint8_t scratch[qrcodegen_BUFFER_LEN_MAX], encoded[qrcodegen_BUFFER_LEN_MAX];
    /* v0.0.7 ui_kit::qr_card uses M up to 260 bytes, otherwise L. */
    if (!qrcodegen_encodeText(reviewed_code,scratch,encoded,
            size > 260 ? qrcodegen_Ecc_LOW : qrcodegen_Ecc_MEDIUM,
            1,qrcodegen_VERSION_MAX,qrcodegen_Mask_AUTO,false)) return SCRUPLE_COSIGN_QR_INVALID;
    const unsigned side = (unsigned)qrcodegen_getSize(encoded);
    for (unsigned y = 0; y < side; ++y)
        for (unsigned x = 0; x < side; ++x)
            out->modules[y * side + x] = qrcodegen_getModule(encoded,(int)x,(int)y);
    out->side = side;
    return SCRUPLE_COSIGN_QR_OK;
}
