#ifndef XSL_MULTISIG_MANUAL_H
#define XSL_MULTISIG_MANUAL_H

#include "multisig_descriptor.h"

enum { XSL_MULTISIG_TEXT_MAX = 8192 };
typedef enum {
    XSL_MULTISIG_MANUAL_OK, XSL_MULTISIG_MANUAL_INVALID,
    XSL_MULTISIG_MANUAL_EMPTY, XSL_MULTISIG_MANUAL_TOO_MANY,
    XSL_MULTISIG_MANUAL_HEX, XSL_MULTISIG_MANUAL_POLICY, XSL_MULTISIG_MANUAL_CURVE
} XslMultisigManualStatus;

/* Manual legacy vault derivation: one public key per line, ignoring blanks
 * and comment lines that start with '#'. Checks every supplied key curve.
 * No key creation/ownership proof, wallet writes or signing. */
XslMultisigManualStatus xsl_multisig_derive_manual(XslNetwork, uint8_t threshold,
                                                 const char *, size_t, XslMultisigIdentity *);

#endif
