#include "multisig_cosign_verify.h"
#include "wire_internal.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    const XslOutput *output;
    const XslMultisigDescriptor *descriptor;
    const XslCosignSignature *valid[XSL_MAX_MULTISIG_KEYS];
    unsigned threshold, count;
} Owner;

static uint8_t *var(uint8_t *p, uint64_t value) { return p+xsl_varint_encode(value,p); }

static uint8_t *append(uint8_t *p, const void *bytes, size_t n)
{
    memcpy(p,bytes,n);
    return p+n;
}

static uint8_t *body(const XslCosignRequest *q, uint8_t *p, XslSpentOutput *spent)
{
    *p++ = 0;
    p = var(p,q->input_count);
    for (size_t i = 0; i < q->input_count; ++i) {
        const XslCosignInput *input = &q->inputs[i];
        p = var(p,input->point.height);
        p = var(p,input->point.tx_index);
        p = var(p,input->point.out_index);
        memcpy(spent[i].creating_txid,input->txid,XSL_HASH_SIZE);
        memcpy(spent[i].address_hash,input->output.address,XSL_HASH_SIZE);
        spent[i].amount = input->output.amount;
        spent[i].address_version = input->output.version;
    }
    p = var(p,q->output_count);
    for (size_t i = 0; i < q->output_count; ++i) {
        const XslOutput *out = &q->outputs[i];
        *p++ = out->version;
        p = var(append(p,out->address,XSL_HASH_SIZE),out->amount);
    }
    return p;
}

static int order(const void *a, const void *b)
{
    const XslOutput *first = ((const Owner *)a)->output, *second = ((const Owner *)b)->output;
    if (first->version != second->version) return (int)first->version - (int)second->version;
    return memcmp(first->address,second->address,XSL_HASH_SIZE);
}

static size_t owners(const XslCosignRequest *q, Owner *rows)
{
    XslHash hashes[XSL_MAX_TX_IO];
    for (size_t i = 0; i < q->descriptor_count; ++i) {
        const XslMultisigDescriptor *d = &q->descriptors[i];
        if (!xsl_address_hash_multisig(d->threshold,d->key_count,(const uint8_t *)d->keys,hashes[i])) return 0;
    }
    for (size_t i = 0; i < q->input_count; ++i) rows[i].output = &q->inputs[i].output;
    qsort(rows,q->input_count,sizeof *rows,order);
    size_t used = 0;
    for (size_t i = 0; i < q->input_count; ++i) {
        if (used && !order(&rows[used-1],&rows[i])) continue;
        rows[used] = rows[i];
        Owner *row = &rows[used++];
        row->threshold = 1;
        if (row->output->version == 1) continue;
        size_t j = 0;
        for (; j < q->descriptor_count && memcmp(row->output->address,hashes[j],XSL_HASH_SIZE); ++j) {}
        if (j == q->descriptor_count) return 0;
        row->descriptor = &q->descriptors[j];
        row->threshold = row->descriptor->threshold;
    }
    return used;
}

static int member(const Owner *row, const XslCosignSignature *sig)
{
    if (memcmp(row->output->address,sig->address,XSL_HASH_SIZE)) return -1;
    if (!row->descriptor) {
        XslHash actual;
        xsl_address_hash_sqisign(sig->key,actual);
        return memcmp(actual,sig->address,XSL_HASH_SIZE) ? -1 : 0;
    }
    const XslMultisigDescriptor *d = row->descriptor;
    for (unsigned j = 0; j < d->key_count; ++j)
        if (!memcmp(d->keys[j],sig->key,XSL_SQISIGN_KEY_BYTES)) return (int)j;
    return -1;
}

/* These are the fields bound by the Rust v0.0.7 txid and sighash.
 * Coinbase is host metadata, not included in the digest; keep base's value. */
static int same_output(const XslOutput *a, const XslOutput *b)
{
    return a->version == b->version && a->amount == b->amount &&
        !memcmp(a->address,b->address,XSL_HASH_SIZE);
}

static int same_spend(const XslCosignRequest *a, const XslCosignRequest *b)
{
    if (a->input_count != b->input_count || a->output_count != b->output_count) return 0;
    for (size_t i = 0; i < a->input_count; ++i) {
        const XslCosignInput *u = &a->inputs[i], *v = &b->inputs[i];
        if (u->point.height != v->point.height || u->point.tx_index != v->point.tx_index ||
            u->point.out_index != v->point.out_index || memcmp(u->txid,v->txid,XSL_HASH_SIZE) ||
            !same_output(&u->output,&v->output)) return 0;
    }
    for (size_t i = 0; i < a->output_count; ++i)
        if (!same_output(&a->outputs[i],&b->outputs[i])) return 0;
    return 1;
}

static int expected_signer(const Owner *rows, size_t count, const XslCosignSignature *s)
{
    for (size_t i = 0; i < count; ++i) if (member(&rows[i],s) >= 0) return 1;
    return 0;
}

static int same_signer(const XslCosignSignature *a, const XslCosignSignature *b)
{
    return !memcmp(a->address,b->address,XSL_HASH_SIZE) &&
        !memcmp(a->key,b->key,XSL_SQISIGN_KEY_BYTES);
}

static int verify_verdict(XslVerifySignature verify, void *ctx, const XslHash digest,
    const XslCosignSignature *s)
{
    const int result = verify(ctx,s->key,digest,s->signature);
    return result == 0 || result == 1 ? result : -1;
}

XslCosignReviewStatus xsl_cosign_merge(const XslCosignRequest *base, const XslCosignRequest *other,
    XslNetwork expected, XslVerifySignature verify, void *vctx, int (*cancel)(void *), void *ctx,
    char **encoded, size_t *encoded_size, size_t *added)
{
    if (!base || !other || base->network != expected || other->network != expected ||
        !verify || !encoded || !encoded_size || !added) return XSL_COSIGN_REVIEW_INVALID;
    if (cancel && cancel(ctx)) return XSL_COSIGN_REVIEW_CANCELLED;
    XslCosignMeasure measure, incoming;
    if (!xsl_cosign_measure(base,&measure) || !xsl_cosign_measure(other,&incoming) ||
        !same_spend(base,other)) return XSL_COSIGN_REVIEW_INVALID;

    XslCosignReviewStatus status = XSL_COSIGN_REVIEW_RESOURCE;
    Owner *rows = calloc(base->input_count,sizeof *rows);
    XslSpentOutput *spent = malloc(base->input_count*sizeof *spent);
    uint8_t *raw = malloc(measure.final_bytes);
    XslCosignSignature *merged = malloc(XSL_COSIGN_SIGNATURES*sizeof *merged);
    if (!rows || !spent || !raw || !merged) goto done;

    size_t owner_count = owners(base,rows);
    if (!owner_count) { status = XSL_COSIGN_REVIEW_INVALID; goto done; }
    XslHash digest;
    uint8_t *end = body(base,raw,spent);
    xsl_wire_spend_sighash(raw,(size_t)(end-raw),spent,base->input_count,digest);
    size_t count = base->signature_count, fresh = 0;
    if (count) memcpy(merged,base->signatures,count*sizeof *merged);
    for (size_t i = 0; i < other->signature_count; ++i) {
        if (cancel && cancel(ctx)) { status = XSL_COSIGN_REVIEW_CANCELLED; goto done; }
        const XslCosignSignature *s = &other->signatures[i];
        if (!expected_signer(rows,owner_count,s)) continue;
        int verdict = verify_verdict(verify,vctx,digest,s);
        if (verdict < 0) { status = XSL_COSIGN_REVIEW_BACKEND; goto done; }
        if (!verdict) continue;
        size_t prior = 0;
        while (prior < count && !same_signer(&merged[prior],s)) ++prior;
        if (prior < count) {
            verdict = verify_verdict(verify,vctx,digest,&merged[prior]);
            if (verdict < 0) { status = XSL_COSIGN_REVIEW_BACKEND; goto done; }
            if (verdict) continue;
        }
        /* Like Rust, only prune on an actual addition; preserve other
         * expected but invalid signatures until a valid replacement arrives. */
        size_t keep = 0;
        for (size_t j = 0; j < count; ++j)
            if (!same_signer(&merged[j],s) && expected_signer(rows,owner_count,&merged[j]))
                merged[keep++] = merged[j];
        if (keep == XSL_COSIGN_SIGNATURES) goto done;
        merged[keep++] = *s;
        count = keep;
        ++fresh;
    }
    if (cancel && cancel(ctx)) { status = XSL_COSIGN_REVIEW_CANCELLED; goto done; }
    XslCosignRequest result = *base;
    result.signatures = merged;
    result.signature_count = count;
    if (!xsl_cosign_encode(&result,encoded,encoded_size)) goto done;
    *added = fresh;
    status = XSL_COSIGN_REVIEW_OK;
done:
    free(merged);
    free(raw);
    free(spent);
    free(rows);
    return status;
}

XslCosignReviewStatus xsl_cosign_sign_reviewed(const XslCosignRequest *request,
    const XslHash reviewed_digest, const XslHash owner,
    const uint8_t key[XSL_SQISIGN_KEY_BYTES], XslCosignSignDigest sign, void *sctx,
    XslVerifySignature verify, void *vctx, int (*cancel)(void *), void *ctx,
    char **encoded, size_t *len, size_t *added)
{
    if (!request || !owner || !key || !reviewed_digest || !sign || !verify ||
        !encoded || !len || !added) return XSL_COSIGN_REVIEW_INVALID;
    XslCosignReview *review = malloc(sizeof *review);
    if (!review) return XSL_COSIGN_REVIEW_RESOURCE;
    XslCosignReviewStatus status = xsl_cosign_review(request,XSL_DEVNET,verify,vctx,
        cancel,ctx,review,NULL,NULL);
    if (status != XSL_COSIGN_REVIEW_OK) { free(review); return status; }
    if (memcmp(reviewed_digest,review->digest,XSL_HASH_SIZE)) {
        free(review);
        return XSL_COSIGN_REVIEW_INVALID;
    }

    /* Derive eligible slots from the validated transaction, never wallet
     * labels or user-provided slot indices. */
    Owner *rows = calloc(request->input_count,sizeof *rows);
    if (!rows) { free(review); return XSL_COSIGN_REVIEW_RESOURCE; }
    XslCosignSignature approval = {0};
    memcpy(approval.address,owner,XSL_HASH_SIZE);
    memcpy(approval.key,key,XSL_SQISIGN_KEY_BYTES);
    size_t count = owners(request,rows), row = 0;
    int slot = -1;
    for (; row < count; ++row) if ((slot = member(&rows[row],&approval)) >= 0) break;
    free(rows);
    if (slot < 0) { free(review); return XSL_COSIGN_REVIEW_INVALID; }
    if (cancel && cancel(ctx)) { free(review); return XSL_COSIGN_REVIEW_CANCELLED; }
    if (review->approvals[row].valid_key_mask & (1u << (unsigned)slot)) {
        free(review);
        if (!xsl_cosign_encode(request,encoded,len)) return XSL_COSIGN_REVIEW_RESOURCE;
        *added = 0;
        return XSL_COSIGN_REVIEW_OK;
    }
    if (sign(sctx,approval.key,review->digest,approval.signature) != 1) {
        free(review);
        return XSL_COSIGN_REVIEW_BACKEND;
    }
    if (cancel && cancel(ctx)) { free(review); return XSL_COSIGN_REVIEW_CANCELLED; }
    const int valid = verify_verdict(verify,vctx,review->digest,&approval);
    free(review);
    if (valid != 1) return XSL_COSIGN_REVIEW_BACKEND;
    XslCosignRequest response = *request;
    response.signatures = &approval;
    response.signature_count = 1;
    return xsl_cosign_merge(request,&response,XSL_DEVNET,verify,vctx,cancel,ctx,encoded,len,added);
}

static uint8_t *auth(uint8_t *p, const Owner *rows, size_t count)
{
    p = var(p,count);
    for (size_t i = 0; i < count; ++i) {
        const Owner *row = &rows[i];
        *p++ = row->output->version;
        if (!row->descriptor) {
            p = append(p,row->valid[0]->key,XSL_SQISIGN_KEY_BYTES);
            p = append(p,row->valid[0]->signature,XSL_SQISIGN_SIG_BYTES);
        } else {
            const XslMultisigDescriptor *d = row->descriptor;
            *p++ = d->threshold;
            *p++ = d->key_count;
            p = append(p,d->keys,d->key_count*(size_t)XSL_SQISIGN_KEY_BYTES);
            *p++ = d->threshold;
            for (unsigned j = 0, used = 0; j < d->key_count && used < d->threshold; ++j) {
                if (!row->valid[j]) continue;
                *p++ = (uint8_t)j;
                p = append(p,row->valid[j]->signature,XSL_SQISIGN_SIG_BYTES);
                ++used;
            }
        }
    }
    return p;
}

XslCosignReviewStatus xsl_cosign_review(const XslCosignRequest *q, XslNetwork expected,
    XslVerifySignature verify, void *vctx, int (*cancel)(void *), void *ctx,
    XslCosignReview *out, uint8_t **bytes, size_t *len)
{
    XslCosignReview review = {0};
    if (!q || q->network != expected || !verify || !out || (!!bytes != !!len)) return XSL_COSIGN_REVIEW_INVALID;
    if (cancel && cancel(ctx)) return XSL_COSIGN_REVIEW_CANCELLED;
    if (!xsl_cosign_measure(q,&review.amounts)) return XSL_COSIGN_REVIEW_INVALID;
    Owner *rows = calloc(q->input_count,sizeof *rows);
    XslSpentOutput *spent = malloc(q->input_count*sizeof *spent);
    uint8_t *raw = malloc(review.amounts.final_bytes);
    XslCosignReviewStatus result = XSL_COSIGN_REVIEW_RESOURCE;
    if (!rows || !spent || !raw) goto done;
    result = XSL_COSIGN_REVIEW_INVALID;
    review.authorizations = owners(q,rows);
    if (!review.authorizations) goto done;
    uint8_t *end = body(q,raw,spent);
    xsl_wire_txid(raw,(size_t)(end-raw),review.txid);
    xsl_wire_spend_sighash(raw,(size_t)(end-raw),spent,q->input_count,review.digest);
    for (size_t i = 0; i < review.authorizations; ++i) {
        Owner *row = &rows[i];
        for (size_t j = 0; j < q->signature_count; ++j) {
            const XslCosignSignature *signature = &q->signatures[j];
            if (cancel && cancel(ctx)) { result = XSL_COSIGN_REVIEW_CANCELLED; goto done; }
            int index = member(row,signature);
            if (index < 0 || row->valid[index]) continue;
            int verdict = verify(vctx,signature->key,review.digest,signature->signature);
            if (verdict < 0 || verdict > 1) { result = XSL_COSIGN_REVIEW_BACKEND; goto done; }
            if (verdict == 1) {
                row->valid[index] = signature;
                ++row->count;
                if (!row->descriptor) break;
            }
        }
        review.complete_authorizations += row->count >= row->threshold;
        XslCosignApproval *approval = &review.approvals[i];
        memcpy(approval->address,row->output->address,XSL_HASH_SIZE);
        approval->version = row->output->version;
        approval->valid = (uint8_t)row->count;
        approval->threshold = (uint8_t)row->threshold;
        approval->key_count = (uint8_t)(row->descriptor ? row->descriptor->key_count : 1);
        for (unsigned j = 0; j < approval->key_count; ++j)
            if (row->valid[j]) approval->valid_key_mask |= (uint16_t)(1u << j);
    }
    if (cancel && cancel(ctx)) { result = XSL_COSIGN_REVIEW_CANCELLED; goto done; }
    if (bytes) {
        if (review.complete_authorizations == review.authorizations) {
            if ((size_t)(auth(end,rows,review.authorizations)-raw) != review.amounts.final_bytes) goto done;
            XslTxWire decoded;
            if (xsl_tx_inspect(raw,review.amounts.final_bytes,&decoded) != XSL_WIRE_OK) goto done;
            *bytes = raw;
            *len = review.amounts.final_bytes;
            raw = NULL;
        } else { *bytes = NULL; *len = 0; }
    }
    *out = review;
    result = XSL_COSIGN_REVIEW_OK;
done:
    free(raw);
    free(spent);
    free(rows);
    return result;
}
