#include "sqi_challenge.h"

#include <string.h>

static int zero(XslFp2 a) { return xsl_fp2_equal(a, xsl_fp2_small(0)); }
static XslFp2 twice(XslFp2 a) { return xsl_fp2_add(a, a); }

static XslSqiPoint double_projective(XslSqiPoint p, XslSqiPoint a24)
{
    XslFp2 s = xsl_fp2_square(xsl_fp2_add(p.x, p.z));
    XslFp2 d = xsl_fp2_square(xsl_fp2_sub(p.x, p.z));
    XslFp2 t = xsl_fp2_sub(s, d);
    d = xsl_fp2_mul(d, a24.z);
    return (XslSqiPoint){xsl_fp2_mul(s, d), xsl_fp2_mul(t, xsl_fp2_add(d, xsl_fp2_mul(a24.x, t)))};
}

static XslSqiPoint isogeny_four(XslSqiPoint kernel, XslFp2 coeff[3])
{
    XslFp2 x2 = xsl_fp2_square(kernel.x), z2 = xsl_fp2_square(kernel.z);
    coeff[0] = twice(twice(z2));
    coeff[1] = xsl_fp2_sub(kernel.x, kernel.z);
    coeff[2] = xsl_fp2_add(kernel.x, kernel.z);
    return (XslSqiPoint){xsl_fp2_mul(xsl_fp2_add(z2, x2), xsl_fp2_sub(z2, x2)),
                         xsl_fp2_square(z2)};
}

static XslSqiPoint evaluate_four(XslSqiPoint p, const XslFp2 k[3])
{
    XslFp2 plus = xsl_fp2_add(p.x, p.z), minus = xsl_fp2_sub(p.x, p.z);
    XslFp2 x = xsl_fp2_mul(plus, k[1]), z = xsl_fp2_mul(minus, k[2]);
    XslFp2 t = xsl_fp2_mul(xsl_fp2_mul(plus, minus), k[0]);
    XslFp2 s = xsl_fp2_square(xsl_fp2_add(x, z));
    XslFp2 d = xsl_fp2_square(xsl_fp2_sub(x, z));
    return (XslSqiPoint){xsl_fp2_mul(xsl_fp2_add(t, s), s),
                         xsl_fp2_mul(d, xsl_fp2_sub(t, d))};
}

static int full_order_four(XslSqiPoint p, XslSqiPoint a24)
{
    if (zero(a24.z)) return 0;
    XslFp2 normalized = xsl_fp2_mul(a24.x, xsl_fp2_inv(a24.z));
    XslSqiCurve curve;
    if (!xsl_sqi_curve_from_a(xsl_fp2_sub(twice(twice(normalized)), xsl_fp2_small(2)), &curve))
        return 0;
    XslSqiPoint p2 = double_projective(p, a24);
    return !zero(p2.x) && xsl_sqi_point_is_two_torsion(p2, &curve);
}

static XslFp2 minus_i(XslFp2 a) { return (XslFp2){a.im, xsl_fp_neg(a.re)}; }

static int larger(XslFp2 a, XslFp2 b)
{
    uint8_t bytes[XSL_SQI_FP2_BYTES], other[XSL_SQI_FP2_BYTES];
    xsl_fp2_encode(a, bytes);
    xsl_fp2_encode(b, other);
    for (size_t i = sizeof bytes; i--;)
        if (bytes[i] != other[i]) return bytes[i] > other[i];
    return 0;
}

static int theta_to_montgomery(XslSqiPoint theta, XslSqiCurve *out)
{
    XslSqiPoint choices[] = {theta, {xsl_fp2_add(theta.x, theta.z),
                                    xsl_fp2_sub(theta.x, theta.z)},
                                   {xsl_fp2_add(minus_i(theta.x), theta.z),
                                    xsl_fp2_add(theta.x, minus_i(theta.z))}};
    XslFp2 best = xsl_fp2_small(0);
    for (size_t i = 0; i < sizeof choices / sizeof choices[0]; ++i) {
        XslFp2 x = xsl_fp2_square(xsl_fp2_square(choices[i].x));
        XslFp2 z = xsl_fp2_square(xsl_fp2_square(choices[i].z));
        XslFp2 den = xsl_fp2_sub(x, z);
        if (zero(den)) return 0;
        XslFp2 num = twice(xsl_fp2_add(x, z));
        XslFp2 a = xsl_fp2_mul(num, xsl_fp2_inv(den)), negative = xsl_fp2_neg(a);
        if (larger(a, best)) best = a;
        if (larger(negative, best)) best = negative;
    }
    return xsl_sqi_curve_from_a(best, out);
}

static int challenge_curve(const XslSqiCurve *domain, XslSqiPoint kernel, XslSqiCurve *out)
{
    enum { LENGTH = 130, STACK = 16 };
    XslSqiPoint stack[STACK], a24 = {domain->a24, xsl_fp2_small(1)};
    unsigned todo[STACK];
    size_t depth = 0;
    stack[0] = kernel; todo[0] = LENGTH;
    for (unsigned step = 0; step < LENGTH / 2 - 1; ++step) {
        while (todo[depth] != 2) {
            if (todo[depth] < 2 || depth + 1 == STACK) return 0;
            unsigned n = (todo[depth] / 4) * 2 + todo[depth] % 2;
            stack[depth + 1] = stack[depth];
            todo[depth + 1] = todo[depth] - n;
            ++depth;
            while (n--) stack[depth] = double_projective(stack[depth], a24);
        }
        if (!step && !full_order_four(stack[depth], a24)) return 0;
        XslFp2 coeff[3];
        a24 = isogeny_four(stack[depth], coeff);
        for (size_t i = 0; i < depth; ++i) {
            stack[i] = evaluate_four(stack[i], coeff);
            todo[i] -= 2;
        }
        if (!depth) return 0;
        --depth;
    }
    return depth == 0 && todo[0] == 2 && full_order_four(stack[0], a24) &&
           theta_to_montgomery(stack[0], out);
}

int xsl_sqi_expand_compressed(const XslSqiPublicKey *key, const XslSqiCompressed *sig,
                              uint8_t out[static XSL_SQI_EXPANDED_BYTES])
{
    enum { RESPONSE_ORDER = 198 };
    XslFp2 pk_a, aux_a;
    XslSqiCurve pk, aux, challenge;
    XslSqiBasis pk_basis, aux_basis, challenge_basis;
    XslSqiPoint kernel;
    if (!xsl_fp2_decode(key->curve, sizeof key->curve, &pk_a) ||
        !xsl_fp2_decode(sig->auxiliary_curve, sizeof sig->auxiliary_curve, &aux_a) ||
        !xsl_sqi_curve_from_a(pk_a, &pk) || !xsl_sqi_curve_from_a(aux_a, &aux) ||
        !xsl_sqi_basis_from_hint(&pk, 130, key->hint, &pk_basis) ||
        !xsl_sqi_ladder3(&pk_basis, sig->challenge, sizeof sig->challenge, &pk, &kernel) ||
        !challenge_curve(&pk, kernel, &challenge) ||
        !xsl_sqi_basis_from_hint(&challenge, RESPONSE_ORDER, sig->challenge_hint, &challenge_basis) ||
        !xsl_sqi_basis_from_hint(&aux, RESPONSE_ORDER, sig->auxiliary_hint, &aux_basis)) return 0;

    XslFp2 g, h;
    uint8_t log[XSL_SQI_FIELD_BYTES], matrix[4][XSL_SQI_RESPONSE_BYTES];
    if (!xsl_sqi_weil(&challenge, &challenge_basis, RESPONSE_ORDER, &g) ||
        !xsl_sqi_weil(&aux, &aux_basis, RESPONSE_ORDER, &h) ||
        !xsl_sqi_dlog_2e(xsl_fp2_inv(h), xsl_fp2_inv(g), RESPONSE_ORDER, log)) return 0;
    log[XSL_SQI_RESPONSE_BYTES - 1] &= 15;
    if (!xsl_sqi_recover_matrix(sig, log, matrix)) return 0;

    /* Recovered entries are below 2^197 by construction. The Rust
     * basis-change canonicality limit permits these representatives. */
    size_t at = 0;
    memcpy(out + at, sig->auxiliary_curve, sizeof sig->auxiliary_curve);
    at += sizeof sig->auxiliary_curve;
    memcpy(out + at, matrix, sizeof matrix);
    at += sizeof matrix;
    memcpy(out + at, sig->challenge, sizeof sig->challenge);
    at += sizeof sig->challenge;
    out[at++] = sig->auxiliary_hint;
    out[at] = sig->challenge_hint;
    return 1;
}
