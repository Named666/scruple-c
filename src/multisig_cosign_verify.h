#ifndef XSL_MULTISIG_COSIGN_VERIFY_H
#define XSL_MULTISIG_COSIGN_VERIFY_H

#include "block.h"
#include "multisig_cosign.h"

typedef struct {
    XslHash address;
    uint8_t version, valid, threshold, key_count;
    /* For v2, bit j means canonical descriptor key j verified for this
     * exact owner/digest. For v1, only bit 0 may be set. Not wallet ownership. */
    uint16_t valid_key_mask;
} XslCosignApproval;

typedef struct {
    XslCosignMeasure amounts;
    XslHash txid, digest;
    size_t authorizations, complete_authorizations;
    /* One row per distinct input owner, ordered by version then hash. Valid
     * counts all verified distinct signers, not just those used to finalize. */
    XslCosignApproval approvals[XSL_MAX_TX_IO];
} XslCosignReview;

typedef enum { XSL_COSIGN_REVIEW_OK, XSL_COSIGN_REVIEW_INVALID, XSL_COSIGN_REVIEW_BACKEND,
               XSL_COSIGN_REVIEW_CANCELLED, XSL_COSIGN_REVIEW_RESOURCE } XslCosignReviewStatus;

/* Exact Rust v0.0.7 signature ownership and digest checks using the claimed
 * input data, NOT a chain lookup. Even a complete result cannot establish
 * that inputs exist, remain unspent, or are mature. Never signs or submits.
 * Optional final bytes (both pointers supplied or neither) are caller-owned;
 * if signatures are incomplete sets bytes=NULL and size=0 on success.
 * Invalid, unbound or unrelated signatures do not count. A verifier backend
 * error is not treated as an invalid signature. Outputs unchanged on error. */
XslCosignReviewStatus xsl_cosign_review(const XslCosignRequest *, XslNetwork expected,
    XslVerifySignature, void *verify_context, int (*cancelled)(void *), void *cancel_context,
    XslCosignReview *, uint8_t **final_bytes, size_t *final_size);

/* Merge only valid, expected signatures for the same transaction/digest
 * into the reviewed base. Base metadata and existing valid signatures win.
 * Returns a caller-owned canonical xslms1:p string; all outputs are unchanged
 * on error. No wallet access, signing, chain lookup or submission. */
XslCosignReviewStatus xsl_cosign_merge(const XslCosignRequest *base,
    const XslCosignRequest *other, XslNetwork expected, XslVerifySignature,
    void *verify_context, int (*cancelled)(void *), void *cancel_context,
    char **encoded, size_t *encoded_size, size_t *added);

/* An explicit signer for one eligible owner of a previously reviewed
 * private-devnet request. Verify ownership and the exact reviewed digest
 * before calling sign; verify its output before publishing it. Already valid
 * approvals are a successful no-op; stale approvals may be replaced.
 * No chain lookup, key selection, wallet writes or submission. Outputs remain
 * untouched on error. The caller owns the encoded result. */
typedef int (*XslCosignSignDigest)(void *, const uint8_t key[XSL_SQISIGN_KEY_BYTES],
    const XslHash digest, uint8_t signature[XSL_SQISIGN_SIG_BYTES]);
XslCosignReviewStatus xsl_cosign_sign_reviewed(const XslCosignRequest *,
    const XslHash reviewed_digest, const XslHash owner,
    const uint8_t key[XSL_SQISIGN_KEY_BYTES], XslCosignSignDigest, void *sign_context,
    XslVerifySignature, void *verify_context, int (*cancelled)(void *), void *cancel_context,
    char **encoded, size_t *encoded_size, size_t *added);

#endif
