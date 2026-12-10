#include "sqi_pairing.h"

#include <string.h>

static int zero(XslFp2 a) { return xsl_fp2_equal(a, xsl_fp2_small(0)); }

static int normalize(XslSqiPoint p, XslSqiPoint *normal, XslFp2 *ix)
{
    if (zero(p.x) || zero(p.z)) return 0;
    XslFp2 both_inverse = xsl_fp2_inv(xsl_fp2_mul(p.x, p.z));
    *ix = xsl_fp2_mul(xsl_fp2_square(p.z), both_inverse);
    *normal = (XslSqiPoint){xsl_fp2_mul(xsl_fp2_square(p.x), both_inverse), xsl_fp2_small(1)};
    return 1;
}

static XslSqiPoint translate(XslSqiPoint p, XslSqiPoint t)
{
    if (zero(t.z)) return p;
    if (zero(t.x)) return (XslSqiPoint){p.z, p.x};
    return (XslSqiPoint){xsl_fp2_sub(xsl_fp2_mul(t.x, p.x), xsl_fp2_mul(t.z, p.z)),
                         xsl_fp2_sub(xsl_fp2_mul(t.z, p.x), xsl_fp2_mul(t.x, p.z))};
}

/* Iterate the cubical doubling/addition, then apply the final 2-torsion
 * translation. Ratios remain projective until the two terms are combined. */
static XslSqiPoint monodromy(const XslSqiCurve *curve, XslSqiPoint p,
                             XslSqiPoint q, XslSqiPoint pq, XslFp2 ix, unsigned exponent)
{
    XslSqiPoint sum = pq, multiple = q;
    const XslSqiPoint diff = {xsl_fp2_small(1), ix};
    for (unsigned i = 1; i < exponent; ++i) {
        XslSqiPoint next = xsl_sqi_diff_add(sum, multiple, diff);
        multiple = xsl_sqi_double(multiple, curve);
        sum = next;
    }
    sum = translate(sum, multiple);
    XslSqiPoint translated = translate(multiple, multiple);
    return (XslSqiPoint){xsl_fp2_mul(translated.x, p.x), sum.x};
}

int xsl_sqi_weil(const XslSqiCurve *curve, const XslSqiBasis *basis, unsigned exponent, XslFp2 *out)
{
    if (exponent < 2 || exponent > 324) return 0;
    XslSqiPoint p, q;
    XslFp2 ix_p, ix_q;
    if (!normalize(basis->p, &p, &ix_p) || !normalize(basis->q, &q, &ix_q)) return 0;
    XslSqiPoint r0 = monodromy(curve, q, p, basis->difference, ix_q, exponent);
    XslSqiPoint r1 = monodromy(curve, p, q, basis->difference, ix_p, exponent);
    XslFp2 den = xsl_fp2_mul(r0.x, r1.z), num = xsl_fp2_mul(r0.z, r1.x);
    if (zero(den) || zero(num)) return 0;
    *out = xsl_fp2_mul(num, xsl_fp2_inv(den));
    return 1;
}

enum { STACK = 10 };
typedef struct {
    XslFp2 f[STACK], g[STACK], one;
    uint8_t scalar[XSL_SQI_FIELD_BYTES];
} Log;

static XslFp2 square_times(XslFp2 value, unsigned n)
{
    while (n--) value = xsl_fp2_square(value);
    return value;
}

/* Divide-and-conquer bit extraction. At a leaf, remove the current low
 * bit and square the generators of all outer subproblems. Low/high bits
 * occupy disjoint ranges so no full-width shifts or additions are needed. */
static int extract(Log *s, unsigned level, unsigned bits, unsigned offset)
{
    if (bits == 1) {
        int set = !xsl_fp2_equal(s->f[level], s->one);
        if (set && !xsl_fp2_equal(s->f[level], s->g[level])) return 0;
        if (set) s->scalar[offset / 8] |= (uint8_t)(1u << (offset % 8));
        for (unsigned i = 0; i < level; ++i) {
            if (set) s->f[i] = xsl_fp2_mul(s->f[i], s->g[i]);
            s->g[i] = xsl_fp2_square(s->g[i]);
        }
        return 1;
    }
    unsigned right = bits / 2, left = bits - right;
    if (level + 1 >= STACK) return 0;
    s->f[level + 1] = square_times(s->f[level], left);
    s->g[level + 1] = square_times(s->g[level], left);
    return extract(s, level + 1, right, offset) &&
           extract(s, level, left, offset + right);
}

int xsl_sqi_dlog_2e(XslFp2 f, XslFp2 g_inverse, unsigned exponent,
                     uint8_t out[static XSL_SQI_FIELD_BYTES])
{
    if (!exponent || exponent > 324) return 0;
    Log s = {0};
    s.one = xsl_fp2_small(1);
    if (!xsl_fp2_equal(square_times(g_inverse, exponent - 1), xsl_fp2_neg(s.one)))
        return 0;
    s.f[0] = f;
    s.g[0] = g_inverse;
    if (!extract(&s, 0, exponent, 0)) return 0;
    memcpy(out, s.scalar, sizeof s.scalar);
    return 1;
}
