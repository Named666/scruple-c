#include "multisig_pair_session.h"
#include "multisig_qr_internal.h"
#include "sqisign.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *active, *reserve;
    uint32_t active_count, reserve_count;
    uint8_t role;
    char label[XSL_MS_INVITE_LABEL + 1];
} Slot;

struct XslMultisigPairSession {
    XslMultisigInvite invite;
    Slot slots[XSL_MAX_MULTISIG_KEYS];
};

static uint8_t *copy(const uint8_t *p, uint32_t count)
{
    const size_t size = (size_t)count * XSL_SQISIGN_KEY_BYTES;
    uint8_t *out = malloc(size);
    if (out) memcpy(out, p, size);
    return out;
}

static int can_use(const uint8_t *keys, uint32_t n, int (*cancel)(void *), void *context)
{
    if (n && !keys) return 0;
    for (uint32_t i = 0; i < n; ++i) {
        if ((cancel && cancel(context)) ||
            !xsl_sqi_validate_public_curve(keys + (size_t)i * XSL_SQISIGN_KEY_BYTES)) return 0;
    }
    return 1;
}

static void label(char out[static XSL_MS_INVITE_LABEL+1], const char *input, uint8_t role)
{
    static const char *const fallback[] = {"Desktop PC", "Phone", "Paper Backup", "Cosigner"};
    size_t n = strlen(input);
    xsl_msqr_trim(&input, &n);
    if (!n) { input = fallback[role]; n = strlen(input); }
    memcpy(out, input, n);
    out[n] = 0;
}

XslMultisigPairSession *xsl_multisig_pair_new(const XslMultisigInvite *invite,
    const XslMultisigPublicPool *local, int (*cancel)(void *), void *context)
{
    size_t length;
    const uint16_t pool = invite && invite->pool_size ? invite->pool_size : 1;
    if (!invite || !local || invite->callback[0] || invite->role != 0 || invite->total_keys < 2 ||
        !xsl_multisig_invite_encode(invite, NULL, 0, &length) ||
        !local->active || !local->active_count || local->active_count != pool ||
        local->reserve_count > XSL_VAULT_MAX_POOL - local->active_count ||
        (local->active_count == 1 && local->reserve_count) ||
        memcmp(invite->public_key, local->active, XSL_SQISIGN_KEY_BYTES) ||
        !can_use(local->active, local->active_count, cancel, context) ||
        !can_use(local->reserve, local->reserve_count, cancel, context) ||
        (cancel && cancel(context))) return NULL;
    XslMultisigPairSession *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->invite = *invite;
    s->invite.pool_size = pool;
    Slot *first = &s->slots[0];
    first->active_count = local->active_count;
    first->reserve_count = local->reserve_count;
    first->active = copy(local->active, local->active_count);
    if (local->reserve_count) first->reserve = copy(local->reserve, local->reserve_count);
    if (!first->active || (local->reserve_count && !first->reserve)) {
        xsl_multisig_pair_free(s);
        return NULL;
    }
    first->role = 0;
    label(first->label, invite->label, 0);
    return s;
}

void xsl_multisig_pair_free(XslMultisigPairSession *s)
{
    if (!s) return;
    for (size_t i = 0; i < s->invite.total_keys; ++i) {
        free(s->slots[i].active);
        free(s->slots[i].reserve);
    }
    free(s);
}

size_t xsl_multisig_pair_pending(const XslMultisigPairSession *s)
{
    size_t pending = 0;
    if (s) for (size_t i = 1; i < s->invite.total_keys; ++i) pending += !s->slots[i].active;
    return pending;
}

uint16_t xsl_multisig_pair_pool_size(const XslMultisigPairSession *s)
{
    return s ? s->invite.pool_size : 0;
}

int xsl_multisig_pair_invite(const XslMultisigPairSession *s, XslMultisigInvite *out)
{
    if (!s || !out || !xsl_multisig_pair_pending(s)) return 0;
    *out = s->invite;
    return 1;
}

static XslMultisigPairStatus accept(XslMultisigPairSession *s, size_t preferred,
    const uint8_t *key, const uint8_t *extras, size_t extra_count, uint8_t role,
    const char *hint, int allow, int (*cancel)(void *), void *context)
{
    const uint32_t count = (uint32_t)extra_count + 1;
    const int downgrade = s->invite.pool_size > 1 && count == 1;
    /* A rotating response to a single-address invite could not become a valid
     * Rust final vault. Reject here rather than strand a filled slot. */
    if (!downgrade && count != s->invite.pool_size) return XSL_MS_PAIR_POOL;
    size_t target = 0;
    if (preferred && preferred < s->invite.total_keys && !s->slots[preferred].active) target = preferred;
    for (size_t i = 0; i < s->invite.total_keys; ++i) {
        const Slot *prior = &s->slots[i];
        if (!prior->active) {
            if (!target) target = i;
            continue;
        }
        if (cancel && cancel(context)) return XSL_MS_PAIR_CANCELLED;
        if (!memcmp(prior->active, key, XSL_SQISIGN_KEY_BYTES)) return XSL_MS_PAIR_COLLISION;
        for (size_t j = 1; j < count; ++j) {
            if (!memcmp(prior->active + j * XSL_SQISIGN_KEY_BYTES,
                        extras + (j-1) * XSL_SQISIGN_KEY_BYTES, XSL_SQISIGN_KEY_BYTES))
                return XSL_MS_PAIR_COLLISION;
        }
    }
    if (!target) return XSL_MS_PAIR_FULL;
    if (downgrade && !allow) return XSL_MS_PAIR_DOWNGRADE;
    uint8_t *keys = malloc((size_t)count * XSL_SQISIGN_KEY_BYTES);
    if (!keys) return XSL_MS_PAIR_RESOURCE;
    memcpy(keys, key, XSL_SQISIGN_KEY_BYTES);
    if (extra_count) memcpy(keys + XSL_SQISIGN_KEY_BYTES, extras, extra_count * XSL_SQISIGN_KEY_BYTES);
    if (cancel && cancel(context)) { free(keys); return XSL_MS_PAIR_CANCELLED; }
    if (downgrade) {
        s->invite.pool_size = 1;
        for (size_t i = 0; i < s->invite.total_keys; ++i) {
            Slot *old = &s->slots[i];
            old->active_count = old->active ? 1 : 0;
            free(old->reserve);
            old->reserve = NULL;
            old->reserve_count = 0;
        }
    }
    Slot *slot = &s->slots[target];
    slot->active = keys;
    slot->active_count = count;
    slot->role = role;
    label(slot->label, hint, role);
    return XSL_MS_PAIR_OK;
}

static XslMultisigPairStatus proof_result(XslMultisigProofStatus result)
{
    return result == XSL_MS_POP_CANCELLED ? XSL_MS_PAIR_CANCELLED : XSL_MS_PAIR_PROOF;
}

XslMultisigPairStatus xsl_multisig_pair_accept(XslMultisigPairSession *s, size_t preferred,
    const XslMultisigResponse *r, int allow, XslVerifySignature verify, void *vcontext,
    int (*cancel)(void *), void *context, XslMultisigProofStatus *proof)
{
    if (!s || !r || r->role > 3 || !xsl_msqr_label(r->label)) return XSL_MS_PAIR_INVALID;
    XslMultisigProofStatus result = xsl_multisig_response_verify(&r->proof, s->invite.network,
        s->invite.session, s->invite.public_key, verify, vcontext, cancel, context);
    if (proof) *proof = result;
    if (result != XSL_MS_POP_OK) return proof_result(result);
    return accept(s, preferred, r->proof.key, r->proof.extra_keys, r->proof.extra_count,
        r->role, r->label, allow, cancel, context);
}

XslMultisigPairStatus xsl_multisig_pair_accept_share(XslMultisigPairSession *s, size_t preferred,
    const XslMultisigKeyShare *r, int allow, XslVerifySignature verify, void *vcontext,
    int (*cancel)(void *), void *context, XslMultisigProofStatus *proof)
{
    if (!s || !r) return XSL_MS_PAIR_INVALID;
    XslMultisigProofStatus result = xsl_multisig_key_share_verify(r, s->invite.network, verify,
        vcontext, cancel, context);
    if (proof) *proof = result;
    if (result != XSL_MS_POP_OK) return proof_result(result);
    return accept(s, preferred, r->key, NULL, 0, r->role, r->label, allow, cancel, context);
}

XslMultisigPairStatus xsl_multisig_pair_accept_paper_key(XslMultisigPairSession *s, size_t preferred,
    const uint8_t key[XSL_SQISIGN_KEY_BYTES], int allow, int (*cancel)(void *), void *context)
{
    if (!s || !key) return XSL_MS_PAIR_INVALID;
    if (cancel && cancel(context)) return XSL_MS_PAIR_CANCELLED;
    if (!xsl_sqi_validate_public_curve(key)) return XSL_MS_PAIR_INVALID;
    return accept(s, preferred, key, NULL, 0, 2, "Paper Backup", allow, cancel, context);
}

int xsl_multisig_pair_final(const XslMultisigPairSession *s, int compact, XslMultisigFinal *out)
{
    if (!s || !out || xsl_multisig_pair_pending(s)) return 0;
    const XslMultisigInvite *invite = &s->invite;
    const Slot *order[XSL_MAX_MULTISIG_KEYS];
    XslMultisigFinal value = {.network = invite->network, .threshold = invite->threshold,
        .count = invite->total_keys, .account = invite->account};
    memcpy(value.session, invite->session, sizeof value.session);
    memcpy(value.name, invite->name, sizeof value.name);
    for (size_t i = 0; i < value.count; ++i) {
        const Slot *slot = &s->slots[i];
        size_t pos = i;
        while (pos && memcmp(slot->active, order[pos-1]->active, XSL_SQISIGN_KEY_BYTES) < 0) {
            order[pos] = order[pos-1];
            --pos;
        }
        order[pos] = slot;
    }
    for (size_t i = 0; i < value.count; ++i) {
        const Slot *slot = order[i];
        value.pools[i] = (XslMultisigPublicPool){slot->active, compact ? NULL : slot->reserve,
            slot->active_count, compact ? 0 : slot->reserve_count};
        value.roles[i] = slot->role;
        memcpy(value.labels[i], slot->label, sizeof value.labels[i]);
    }
    size_t n;
    if (!xsl_multisig_final_encode(&value, NULL, 0, &n)) return 0;
    *out = value;
    return 1;
}
