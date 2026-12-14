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
