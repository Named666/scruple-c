#include "proof.h"
#include "difficulty.h"

#include <randomx.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    XslHash seed;
    randomx_cache *cache;
    randomx_vm *vm;
} Slot;

struct XslProof {
    randomx_flags flags;
    Slot slots[2];
};

XslProof *xsl_proof_create(void)
{
    XslProof *ctx = malloc(sizeof *ctx);
    if (ctx) {
        *ctx = (XslProof){0};
        ctx->flags = randomx_get_flags();
    }
    return ctx;
}

static void release(Slot *slot)
{
    if (slot->vm) randomx_destroy_vm(slot->vm);
    if (slot->cache) randomx_release_cache(slot->cache);
    *slot = (Slot){0};
}

void xsl_proof_destroy(XslProof *ctx)
{
    if (!ctx) return;
    release(&ctx->slots[0]);
    release(&ctx->slots[1]);
    free(ctx);
}

static randomx_vm *vm_for_seed(XslProof *ctx, const XslHash seed)
{
    Slot *first = &ctx->slots[0], *second = &ctx->slots[1];
    if (first->vm && !memcmp(first->seed, seed, XSL_HASH_SIZE)) return first->vm;
    if (second->vm && !memcmp(second->seed, seed, XSL_HASH_SIZE)) {
        Slot previous = *first;
        *first = *second;
        *second = previous;
        return first->vm;
    }

    /* Evict before allocation so switching epochs doesn't require a third cache. */
    release(second);
    second->cache = randomx_alloc_cache(ctx->flags);
    if (!second->cache) return NULL;
    randomx_init_cache(second->cache, seed, XSL_HASH_SIZE);
    second->vm = randomx_create_vm(ctx->flags, second->cache, NULL);
    if (!second->vm) {
        release(second);
        return NULL;
    }
    memcpy(second->seed, seed, XSL_HASH_SIZE);
    Slot previous = *first;
    *first = *second;
    *second = previous;
    return first->vm;
}

int xsl_proof_hash(XslProof *ctx, const XslHash seed, const XslHeader *header, XslHash out)
{
    uint8_t bytes[XSL_HEADER_SIZE];
    if (!ctx) return 0;
    randomx_vm *vm = vm_for_seed(ctx, seed);
    if (!vm) return 0;
    xsl_header_encode(header, bytes);
    randomx_calculate_hash(vm, bytes, sizeof bytes, out);
    return 1;
}

XslProofStatus xsl_proof_verify(XslProof *ctx, const XslHash seed, const XslHeader *header)
{
    XslHash hash, target;
    if (!xsl_target_from_bits(header->target_bits, target)) return XSL_PROOF_BAD_TARGET;
    if (!xsl_proof_hash(ctx, seed, header, hash)) return XSL_PROOF_RESOURCE;
    return memcmp(hash, target, XSL_HASH_SIZE) <= 0 ? XSL_PROOF_VALID : XSL_PROOF_TOO_HIGH;
}

XslHeaderStatus xsl_verify_header(XslProof *proof, XslNetwork network,
                                  const XslHeader *header, uint64_t now,
                                  XslHeaderLookup lookup, void *view, XslIndexedHeader *out)
{
    XslHeaderContext context;
    XslHeaderStatus status = xsl_check_header_context(network, header, now, lookup, view, &context);
    if (status != XSL_HEADER_OK) return status;
    switch (xsl_proof_verify(proof, context.seed, header)) {
    case XSL_PROOF_VALID: *out = context.entry; return XSL_HEADER_OK;
    case XSL_PROOF_BAD_TARGET: return XSL_HEADER_BITS;
    case XSL_PROOF_TOO_HIGH: return XSL_HEADER_LOW_WORK;
    case XSL_PROOF_RESOURCE: return XSL_HEADER_RESOURCE;
    }
    return XSL_HEADER_RESOURCE;
}
