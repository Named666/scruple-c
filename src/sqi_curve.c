#include "sqi_curve.h"

static int zero(XslFp2 x) { return xsl_fp2_equal(x, xsl_fp2_small(0)); }
static XslFp2 twice(XslFp2 x) { return xsl_fp2_add(x, x); }

int xsl_sqi_curve_from_a(XslFp2 a, XslSqiCurve *curve)
{
    XslFp2 two = xsl_fp2_small(2);
    if (xsl_fp2_equal(a, two) || xsl_fp2_equal(a, xsl_fp2_neg(two))) return 0;
    XslFp2 aplus = xsl_fp2_add(a, two);
    aplus.re = xsl_fp_half(xsl_fp_half(aplus.re));
    aplus.im = xsl_fp_half(xsl_fp_half(aplus.im));
    *curve = (XslSqiCurve){a, aplus};
    return 1;
}

int xsl_sqi_point_is_infinity(XslSqiPoint p) { return zero(p.z); }

int xsl_sqi_point_equal(XslSqiPoint p, XslSqiPoint q)
{
    int pi = xsl_sqi_point_is_infinity(p), qi = xsl_sqi_point_is_infinity(q);
    if (pi || qi) return pi == qi;
    return xsl_fp2_equal(xsl_fp2_mul(p.x, q.z), xsl_fp2_mul(p.z, q.x));
}

int xsl_sqi_point_is_two_torsion(XslSqiPoint p, const XslSqiCurve *curve)
{
    if (xsl_sqi_point_is_infinity(p)) return 0;
    if (zero(p.x)) return 1;
    XslFp2 squares = xsl_fp2_add(xsl_fp2_square(p.x), xsl_fp2_square(p.z));
    return zero(xsl_fp2_add(squares, xsl_fp2_mul(curve->a, xsl_fp2_mul(p.x, p.z))));
}

XslSqiPoint xsl_sqi_double(XslSqiPoint p, const XslSqiCurve *curve)
{
    XslFp2 positive = xsl_fp2_square(xsl_fp2_add(p.x, p.z));
    XslFp2 negative = xsl_fp2_square(xsl_fp2_sub(p.x, p.z));
    XslFp2 t = xsl_fp2_sub(positive, negative);
    return (XslSqiPoint){xsl_fp2_mul(positive, negative),
                         xsl_fp2_mul(t, xsl_fp2_add(negative, xsl_fp2_mul(curve->a24, t)))};
}

XslSqiPoint xsl_sqi_diff_add(XslSqiPoint p, XslSqiPoint q, XslSqiPoint difference)
{
    XslFp2 r = xsl_fp2_mul(xsl_fp2_add(p.x, p.z), xsl_fp2_sub(q.x, q.z));
    XslFp2 s = xsl_fp2_mul(xsl_fp2_sub(p.x, p.z), xsl_fp2_add(q.x, q.z));
    return (XslSqiPoint){xsl_fp2_mul(difference.z, xsl_fp2_square(xsl_fp2_add(r, s))),
                         xsl_fp2_mul(difference.x, xsl_fp2_square(xsl_fp2_sub(r, s)))};
}

int xsl_sqi_ladder(XslSqiPoint p, const uint8_t *scalar, size_t len,
                    unsigned bits, const XslSqiCurve *curve, XslSqiPoint *out)
{
    if (len > XSL_SQI_FIELD_BYTES || bits > len * 8 || zero(p.x) || zero(p.z)) return 0;
    XslSqiPoint r0 = {xsl_fp2_small(1), xsl_fp2_small(0)};
    XslSqiPoint r1 = p;
    while (bits--) {
        XslSqiPoint joined = xsl_sqi_diff_add(r0, r1, p);
        if ((scalar[bits / 8] >> (bits % 8)) & 1u) {
            r1 = xsl_sqi_double(r1, curve);
            r0 = joined;
        } else {
            r0 = xsl_sqi_double(r0, curve);
            r1 = joined;
        }
    }
    *out = r0;
    return 1;
}

static void swap(XslSqiPoint *p, XslSqiPoint *q)
{
    XslSqiPoint t = *p;
    *p = *q;
    *q = t;
}

int xsl_sqi_ladder3(const XslSqiBasis *basis, const uint8_t *scalar, size_t len,
                     const XslSqiCurve *curve, XslSqiPoint *out)
{
    if (len > XSL_SQI_FIELD_BYTES || zero(basis->difference.x) || zero(basis->difference.z))
        return 0;
    XslSqiPoint a = basis->q, b = basis->p, c = basis->difference;
    for (size_t i = 0; i < 8 * len; ++i) {
        int bit = (scalar[i / 8] >> (i % 8)) & 1u;
        if (!bit) swap(&b, &c);
        b = xsl_sqi_diff_add(a, b, c);
        a = xsl_sqi_double(a, curve);
        if (!bit) swap(&b, &c);
    }
    *out = b;
    return 1;
}

static XslFp2 conjugate(XslFp2 a)
{
    return (XslFp2){a.re, xsl_fp_neg(a.im)};
}

static XslSqiPoint affine(XslFp2 x)
{
    return (XslSqiPoint){x, xsl_fp2_small(1)};
}

/* For C=1, scale the biquadratics by conjugate(B_ZZ) before taking
 * the Round-3 square root. This fixes the sign across projective scalings. */
static int difference(XslSqiPoint p, XslSqiPoint q, const XslSqiCurve *curve, XslSqiPoint *out)
{
    XslFp2 xx = xsl_fp2_mul(p.x, q.x), zz = xsl_fp2_mul(p.z, q.z);
    XslFp2 xz = xsl_fp2_mul(p.x, q.z), zx = xsl_fp2_mul(p.z, q.x);
    XslFp2 bxx = xsl_fp2_square(xsl_fp2_sub(xx, zz));
    XslFp2 bzz = xsl_fp2_square(xsl_fp2_sub(xz, zx));
    XslFp2 bxz = xsl_fp2_add(xsl_fp2_mul(xsl_fp2_add(xx, zz), xsl_fp2_add(xz, zx)),
                            twice(xsl_fp2_mul(curve->a, xsl_fp2_mul(xz, zx))));
    XslFp2 scale = conjugate(bzz);
    bxx = xsl_fp2_mul(bxx, scale);
    bxz = xsl_fp2_mul(bxz, scale);
    bzz = xsl_fp2_mul(bzz, scale);
    XslFp2 delta;
    if (!xsl_fp2_sqrt(xsl_fp2_sub(xsl_fp2_square(bxz), xsl_fp2_mul(bxx, bzz)), &delta))
        return 0;
    *out = (XslSqiPoint){xsl_fp2_sub(bxz, delta), bzz};
    return 1;
}

static int on_curve(XslFp2 x, XslFp2 a)
{
    XslFp2 y;
    return xsl_fp2_sqrt(xsl_fp2_mul(xsl_fp2_add(
                           xsl_fp2_mul(xsl_fp2_add(x, a), x), xsl_fp2_small(1)), x), &y);
}

static int nqr_factor(XslFp2 a2, unsigned index)
{
    XslFp scalar = xsl_fp_small(index), unused;
    XslFp norm = xsl_fp_add(xsl_fp_mul(scalar, scalar), xsl_fp_small(1));
    if (xsl_fp_sqrt(norm, &unused)) return 0;
    XslFp2 z = {xsl_fp_small(1), scalar};
    XslFp2 imaginary = {xsl_fp_small(0), scalar}, root;
    return !xsl_fp2_sqrt(xsl_fp2_sub(xsl_fp2_mul(a2, imaginary), xsl_fp2_square(z)), &root);
}

static int hint_point(const XslSqiCurve *curve, uint8_t hint, XslSqiPoint *out)
{
    unsigned index = hint >> 1;
    if ((hint & 1u) == 0) {
        XslFp2 x = xsl_fp2_mul(curve->a, xsl_fp2_small(index ? index : 128));
        if (!index) {
            int found = 0;
            for (unsigned tried = 0; tried < 256; ++tried) {
                if (on_curve(x, curve->a)) { found = 1; break; }
                x = xsl_fp2_add(x, curve->a);
            }
            if (!found) return 0;
        }
        *out = affine(x);
        return 1;
    }

    XslFp2 z = {xsl_fp_small(1), xsl_fp_small(index)};
    if (!index) {
        XslFp2 a2 = xsl_fp2_square(curve->a);
        int found = 0;
        for (unsigned n = 128; n < 128 + 1024; ++n) {
            if (nqr_factor(a2, n)) { z.im = xsl_fp_small(n); found = 1; break; }
        }
        if (!found) return 0;
    }
    *out = (XslSqiPoint){xsl_fp2_neg(curve->a), z};
    return 1;
}

/* Encoded E0 basis constants from the pinned sqisign-verify 0.6.1
 * p324_3 parameter table. They are independent of any wallet key. */
static const uint8_t E0_PX[XSL_SQI_FP2_BYTES] = {
    0xd3, 0xc4, 0x7b, 0xf1, 0x7a, 0x9d, 0xd7, 0x32, 0xf5, 0x74, 0x7c, 0xb7,
    0xad, 0x4b, 0x14, 0xd1, 0xd9, 0x12, 0xfe, 0x3b, 0xd8, 0xb1, 0xef, 0x44,
    0xe6, 0x45, 0xc8, 0x59, 0xef, 0xe1, 0xcc, 0xee, 0xa9, 0x0a, 0xfd, 0x12,
    0x8c, 0xac, 0x94, 0x57, 0x2f, 0x2e, 0x60, 0xba, 0x53, 0x87, 0x89, 0x69,
    0x72, 0x39, 0x95, 0x8f, 0xd1, 0xca, 0x9c, 0x11, 0x00, 0x47, 0x38, 0xde,
    0xd2, 0x0f, 0xca, 0x8f, 0xa6, 0x73, 0x37, 0x8a, 0x2f, 0xa5, 0xe7, 0xd1,
    0x2d, 0xb6, 0x68, 0x1e, 0x96, 0x2a, 0xad, 0x13, 0x52, 0x1f,
};
static const uint8_t E0_QX[XSL_SQI_FP2_BYTES] = {
    0x5b, 0x38, 0xa6, 0xb1, 0x57, 0x22, 0x51, 0x79, 0x12, 0xf1, 0x4b, 0x9f,
    0x01, 0x08, 0xa0, 0x84, 0x34, 0x8a, 0x48, 0xca, 0x72, 0x06, 0x9e, 0x84,
    0xb0, 0x28, 0x8c, 0xef, 0xb5, 0xed, 0x6a, 0x96, 0x48, 0xaa, 0xa7, 0xaa,
    0x70, 0xf7, 0x26, 0xff, 0x17, 0xbb, 0x36, 0x5b, 0x94, 0x95, 0x6d, 0xee,
    0xcb, 0x6f, 0x92, 0x28, 0x22, 0xa6, 0x16, 0xd2, 0x90, 0xac, 0x5f, 0x0c,
    0x03, 0xd5, 0x4e, 0x02, 0xef, 0x2b, 0xa4, 0xc8, 0xa4, 0xa4, 0x9f, 0xe2,
    0x17, 0xbf, 0xd2, 0x7f, 0x56, 0xde, 0xc6, 0x0d, 0xa2, 0x1d,
};

int xsl_sqi_basis_from_hint(const XslSqiCurve *curve, unsigned exponent, uint8_t hint,
                             XslSqiBasis *out)
{
    enum { TWO_ADIC = 324 };
    if (exponent < 1 || exponent > TWO_ADIC) return 0;
    XslSqiPoint p, q, pmq;
    int e0 = zero(curve->a);
    if (e0) {
        XslFp2 x, y;
        if (!xsl_fp2_decode(E0_PX, sizeof E0_PX, &x) || !xsl_fp2_decode(E0_QX, sizeof E0_QX, &y))
            return 0;
        p = affine(x);
        q = affine(y);
    } else {
        if (!hint_point(curve, hint, &p)) return 0;
        q = (XslSqiPoint){xsl_fp2_neg(xsl_fp2_add(xsl_fp2_mul(curve->a, p.z), p.x)), p.z};
        const uint8_t cofactor = 3;
        if (!xsl_sqi_ladder(p, &cofactor, 1, 2, curve, &p) ||
            !xsl_sqi_ladder(q, &cofactor, 1, 2, curve, &q)) return 0;
    }
    for (unsigned i = exponent; i < TWO_ADIC; ++i) {
        p = xsl_sqi_double(p, curve);
        q = xsl_sqi_double(q, curve);
    }
    if (!difference(p, q, curve, &pmq)) return 0;
    /* The nonzero-curve construction orders the basis (P, P-Q, Q). */
    *out = e0 ? (XslSqiBasis){p, q, pmq} : (XslSqiBasis){p, pmq, q};
    return 1;
}

int xsl_sqi_validate_public_curve(const uint8_t key[static XSL_SQISIGN_KEY_BYTES])
{
    enum { CHALLENGE_ORDER = 130 };
    XslSqiPublicKey pk;
    XslFp2 a, root;
    XslSqiCurve curve;
    if (!xsl_sqi_decode_key(key, XSL_SQISIGN_KEY_BYTES, &pk) ||
        !xsl_fp2_decode(pk.curve, sizeof pk.curve, &a) ||
        !xsl_sqi_curve_from_a(a, &curve)) return 0;
    if (zero(a)) return pk.hint == 0;
    unsigned index = pk.hint >> 1;
    unsigned square = (unsigned)xsl_fp2_sqrt(a, &root);
    if (!index || (pk.hint & 1u) != square) return 0;
    XslSqiBasis basis;
    if (!xsl_sqi_basis_from_hint(&curve, CHALLENGE_ORDER, pk.hint, &basis)) return 0;
    for (unsigned i = 1; i < CHALLENGE_ORDER; ++i) {
        basis.p = xsl_sqi_double(basis.p, &curve);
        basis.q = xsl_sqi_double(basis.q, &curve);
    }
    if (!xsl_sqi_point_is_two_torsion(basis.p, &curve) ||
        !xsl_sqi_point_is_two_torsion(basis.q, &curve) ||
        xsl_sqi_point_equal(basis.p, basis.q)) return 0;
    XslFp2 a2 = xsl_fp2_square(a), x = a;
    for (unsigned i = 1; i <= index; ++i) {
        if (square ? nqr_factor(a2, i) : on_curve(x, a)) return i == index;
        x = xsl_fp2_add(x, a);
    }
    return 0;
}
