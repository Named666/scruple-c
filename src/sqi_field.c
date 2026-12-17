#include "sqi_field.h"

#include <string.h>

enum { N = XSL_SQI_LIMBS };
#define M UINT32_MAX

/* p = 3*2^324 - 1, R = 2^(32*N). Constants are in little-endian limbs.
 * R^2 mod p converts an ordinary number into Montgomery form. */
static const XslFp P = {{M, M, M, M, M, M, M, M, M, M, 0x2f}};
static const XslFp R2 = {{0x71c71c71, 0x5571c71c, 0x55555555, 0x55555555,
                          0x55555555, 0x55555555, 0x55555555, 0x55555555,
                          0x55555555, 0x55555555, 0x25}};
static const XslFp ONE = {{0x05555555, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}};
static const XslFp ZERO = {{0}};
static const XslFp INV_EXP = {{0xfffffffd, M, M, M, M, M, M, M, M, M, 0x2f}};
static const XslFp SQRT_EXP = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0c}};
static const XslFp QUARTER_EXP = {{M, M, M, M, M, M, M, M, M, M, 0x0b}};
#undef M

static int cmp(XslFp a, XslFp b)
{
    for (size_t i = N; i--;) {
        if (a.limb[i] != b.limb[i]) return a.limb[i] > b.limb[i] ? 1 : -1;
    }
    return 0;
}

/* Ordinary unsigned arithmetic on N limbs. For sums here, 2p < R. */
static XslFp plus(XslFp a, XslFp b)
{
    uint64_t carry = 0;
    for (size_t i = 0; i < N; ++i) {
        carry += (uint64_t)a.limb[i] + b.limb[i];
        a.limb[i] = (uint32_t)carry;
        carry >>= 32;
    }
    return a;
}

static XslFp minus(XslFp a, XslFp b)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < N; ++i) {
        uint64_t rhs = (uint64_t)b.limb[i] + borrow;
        borrow = a.limb[i] < rhs;
        a.limb[i] = (uint32_t)((uint64_t)a.limb[i] - rhs);
    }
    return a;
}

static XslFp canonical(XslFp a) { return cmp(a, P) >= 0 ? minus(a, P) : a; }

XslFp xsl_fp_mul(XslFp a, XslFp b)
{
    uint32_t t[2 * N + 1] = {0};
    for (size_t i = 0; i < N; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < N; ++j) {
            carry += (uint64_t)a.limb[i] * b.limb[j] + t[i+j];
            t[i+j] = (uint32_t)carry;
            carry >>= 32;
        }
        t[i+N] = (uint32_t)carry;
    }
    /* -p[0]^-1 = 1 mod 2^32, so the low word itself cancels that word. */
    for (size_t i = 0; i < N; ++i) {
        uint32_t m = t[i];
        uint64_t carry = 0;
        for (size_t j = 0; j < N; ++j) {
            carry += (uint64_t)m * P.limb[j] + t[i+j];
            t[i+j] = (uint32_t)carry;
            carry >>= 32;
        }
        for (size_t k = i + N; carry && k <= 2 * N; ++k) {
            carry += t[k];
            t[k] = (uint32_t)carry;
            carry >>= 32;
        }
    }
    XslFp out;
    memcpy(out.limb, t + N, sizeof out.limb);
    return canonical(out);
}

XslFp xsl_fp_small(uint32_t n)
{
    XslFp raw = {{n}};
    return xsl_fp_mul(raw, R2);
}

int xsl_fp_decode(const uint8_t *bytes, size_t len, XslFp *out)
{
    if (len != XSL_SQI_FIELD_BYTES) return 0;
    XslFp raw = {{0}};
    for (size_t i = 0; i < len; ++i)
        raw.limb[i / 4] |= (uint32_t)bytes[i] << (8 * (i % 4));
    if (cmp(raw, P) >= 0) return 0;
    *out = xsl_fp_mul(raw, R2);
    return 1;
}

void xsl_fp_encode(XslFp a, uint8_t out[static XSL_SQI_FIELD_BYTES])
{
    XslFp raw_one = {{1}};
    a = xsl_fp_mul(a, raw_one);
    for (size_t i = 0; i < XSL_SQI_FIELD_BYTES; ++i)
        out[i] = (uint8_t)(a.limb[i / 4] >> (8 * (i % 4)));
}

int xsl_fp_equal(XslFp a, XslFp b) { return cmp(a, b) == 0; }
XslFp xsl_fp_add(XslFp a, XslFp b) { return canonical(plus(a, b)); }
XslFp xsl_fp_sub(XslFp a, XslFp b) { return minus(cmp(a, b) < 0 ? plus(a, P) : a, b); }
XslFp xsl_fp_neg(XslFp a) { return xsl_fp_sub(ZERO, a); }

XslFp xsl_fp_half(XslFp a)
{
    if (a.limb[0] & 1u) a = plus(a, P);
    uint32_t carry = 0;
    for (size_t i = N; i--;) {
        uint32_t next = a.limb[i] & 1u;
        a.limb[i] = (a.limb[i] >> 1) | (carry << 31);
        carry = next;
    }
    return a;
}

static XslFp power(XslFp base, XslFp exponent)
{
    XslFp out = ONE;
    for (size_t i = 32 * N; i--;) {
        out = xsl_fp_mul(out, out);
        if ((exponent.limb[i / 32] >> (i % 32)) & 1u) out = xsl_fp_mul(out, base);
    }
    return out;
}

XslFp xsl_fp_inv(XslFp a) { return power(a, INV_EXP); }

int xsl_fp_sqrt(XslFp a, XslFp *out)
{
    XslFp r = power(a, SQRT_EXP);
    if (!xsl_fp_equal(xsl_fp_mul(r, r), a)) return 0;
    *out = r;
    return 1;
}

XslFp2 xsl_fp2_small(uint32_t a) { return (XslFp2){xsl_fp_small(a), ZERO}; }

int xsl_fp2_decode(const uint8_t *bytes, size_t len, XslFp2 *out)
{
    if (len != XSL_SQI_FP2_BYTES) return 0;
    XslFp2 a;
    if (!xsl_fp_decode(bytes, XSL_SQI_FIELD_BYTES, &a.re) ||
        !xsl_fp_decode(bytes + XSL_SQI_FIELD_BYTES, XSL_SQI_FIELD_BYTES, &a.im)) return 0;
    *out = a;
    return 1;
}

void xsl_fp2_encode(XslFp2 a, uint8_t out[static XSL_SQI_FP2_BYTES])
{
    xsl_fp_encode(a.re, out);
    xsl_fp_encode(a.im, out + XSL_SQI_FIELD_BYTES);
}

int xsl_fp2_equal(XslFp2 a, XslFp2 b)
{
    return xsl_fp_equal(a.re, b.re) && xsl_fp_equal(a.im, b.im);
}

XslFp2 xsl_fp2_add(XslFp2 a, XslFp2 b)
{
    return (XslFp2){xsl_fp_add(a.re, b.re), xsl_fp_add(a.im, b.im)};
}
XslFp2 xsl_fp2_sub(XslFp2 a, XslFp2 b)
{
    return (XslFp2){xsl_fp_sub(a.re, b.re), xsl_fp_sub(a.im, b.im)};
}
XslFp2 xsl_fp2_neg(XslFp2 a)
{
    return (XslFp2){xsl_fp_neg(a.re), xsl_fp_neg(a.im)};
}

XslFp2 xsl_fp2_mul(XslFp2 a, XslFp2 b)
{
    XslFp rr = xsl_fp_mul(a.re, b.re), ii = xsl_fp_mul(a.im, b.im);
    XslFp cross = xsl_fp_mul(xsl_fp_add(a.re, a.im), xsl_fp_add(b.re, b.im));
    return (XslFp2){xsl_fp_sub(rr, ii), xsl_fp_sub(xsl_fp_sub(cross, rr), ii)};
}

XslFp2 xsl_fp2_square(XslFp2 a)
{
    XslFp product = xsl_fp_mul(a.re, a.im);
    return (XslFp2){xsl_fp_mul(xsl_fp_add(a.re, a.im), xsl_fp_sub(a.re, a.im)),
                    xsl_fp_add(product, product)};
}

static XslFp norm(XslFp2 a)
{
    return xsl_fp_add(xsl_fp_mul(a.re, a.re), xsl_fp_mul(a.im, a.im));
}

XslFp2 xsl_fp2_inv(XslFp2 a)
{
    XslFp n = xsl_fp_inv(norm(a));
    return (XslFp2){xsl_fp_mul(a.re, n), xsl_fp_neg(xsl_fp_mul(a.im, n))};
}

int xsl_fp2_sqrt(XslFp2 a, XslFp2 *out)
{
    /* Round-3 root choice matters to basis hints. Match the pinned Rust
     * implementation's Aardal root selection, not Round-2 even roots. */
    XslFp root;
    if (xsl_fp_equal(a.im, ZERO)) root = a.re;
    else if (!xsl_fp_sqrt(norm(a), &root)) return 0;
    XslFp x = xsl_fp_add(root, a.re);
    XslFp twice = xsl_fp_add(x, x);
    XslFp f = power(twice, QUARTER_EXP);
    x = xsl_fp_mul(x, f);
    XslFp y = xsl_fp_mul(f, a.im);
    XslFp two_x = xsl_fp_add(x, x);
    XslFp2 r = xsl_fp_equal(xsl_fp_mul(two_x, two_x), twice) ?
               (XslFp2){x, y} : (XslFp2){y, xsl_fp_neg(x)};
    if (!xsl_fp2_equal(xsl_fp2_square(r), a)) return 0;
    *out = r;
    return 1;
}
