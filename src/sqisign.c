#include "sqisign.h"

#include <string.h>

/* Level I Round 3: canonical 41-byte little-endian field elements modulo
 * 3 * 2^324 - 1. The high byte of p is 0x2f; all lower bytes are 0xff. */
static int field(const uint8_t *p)
{
    if (p[XSL_SQI_FIELD_BYTES - 1] != 0x2f) return p[XSL_SQI_FIELD_BYTES - 1] < 0x2f;
    for (size_t i = 0; i + 1 < XSL_SQI_FIELD_BYTES; ++i)
        if (p[i] != 0xff) return 1;
    return 0;
}

static int field2(const uint8_t *p) { return field(p) && field(p + XSL_SQI_FIELD_BYTES); }

int xsl_sqi_decode_key(const uint8_t *bytes, size_t len, XslSqiPublicKey *out)
{
    if (len != XSL_SQISIGN_KEY_BYTES || !field2(bytes)) return 0;
    memcpy(out->curve, bytes, sizeof out->curve);
    out->hint = bytes[sizeof out->curve];
    return 1;
}

enum { LAST = XSL_SQI_RESPONSE_BYTES - 1, LOW196 = 15 };

static int low_scalars(const XslSqiCompressed *s)
{
    for (size_t i = 0; i < 3; ++i)
        if (s->scalar[i][LAST] > LOW196) return 0;
    return ((s->scalar[0][0] | s->scalar[1][0]) & 1u) && s->high_bits <= 15;
}

int xsl_sqi_decode_compressed(const uint8_t *bytes, size_t len, XslSqiCompressed *out)
{
    if (len != XSL_SQISIGN_SIG_BYTES || !field2(bytes)) return 0;
    XslSqiCompressed value;
    size_t i = 0;
    memcpy(value.auxiliary_curve, bytes, sizeof value.auxiliary_curve);
    i += sizeof value.auxiliary_curve;
    memcpy(value.scalar, bytes + i, sizeof value.scalar);
    i += sizeof value.scalar;
    memcpy(value.challenge, bytes + i, sizeof value.challenge);
    i += sizeof value.challenge;
    value.high_bits = bytes[i++];
    value.auxiliary_hint = bytes[i++];
    value.challenge_hint = bytes[i];
    if (!low_scalars(&value)) return 0;
    *out = value;
    return 1;
}

static int zero_coefficient(const uint8_t *bytes)
{
    unsigned bits = 0;
    for (size_t i = 0; i < 2 * XSL_SQI_FIELD_BYTES; ++i) bits |= bytes[i];
    return bits == 0;
}

int xsl_sqi_mempool_hints(const uint8_t key[static XSL_SQISIGN_KEY_BYTES],
                          const uint8_t sig[static XSL_SQISIGN_SIG_BYTES])
{
    XslSqiPublicKey pk;
    XslSqiCompressed signature;
    return xsl_sqi_decode_key(key, XSL_SQISIGN_KEY_BYTES, &pk) &&
           xsl_sqi_decode_compressed(sig, XSL_SQISIGN_SIG_BYTES, &signature) &&
           (pk.hint >= 2 || zero_coefficient(pk.curve)) &&
           (signature.auxiliary_hint >= 2 || zero_coefficient(signature.auxiliary_curve)) &&
           signature.challenge_hint >= 2;
}

typedef struct { uint8_t b[XSL_SQI_RESPONSE_BYTES]; } Scalar;

static Scalar mul(Scalar a, Scalar b)
{
    Scalar out = {{0}};
    for (size_t i = 0; i <= LAST; ++i) {
        unsigned carry = 0;
        for (size_t j = 0; i + j <= LAST; ++j) {
            carry += (unsigned)a.b[i] * b.b[j] + out.b[i + j];
            out.b[i + j] = (uint8_t)carry;
            carry >>= 8;
        }
    }
    out.b[LAST] &= LOW196;
    return out;
}

static Scalar add(Scalar a, Scalar b)
{
    unsigned carry = 0;
    for (size_t i = 0; i <= LAST; ++i) {
        carry += (unsigned)a.b[i] + b.b[i];
        a.b[i] = (uint8_t)carry;
        carry >>= 8;
    }
    a.b[LAST] &= LOW196;
    return a;
}

static Scalar sub(Scalar a, Scalar b)
{
    unsigned borrow = 0;
    for (size_t i = 0; i <= LAST; ++i) {
        unsigned rhs = b.b[i] + borrow;
        borrow = a.b[i] < rhs;
        a.b[i] = (uint8_t)((unsigned)a.b[i] - rhs);
    }
    a.b[LAST] &= LOW196;
    return a;
}

/* Newton iteration on odd scalars. Seven doublings take three correct
 * low bits past 196 bits. Inputs are public verifier data. */
static Scalar invert_odd(Scalar a)
{
    Scalar x = a, two = {{2}};
    for (unsigned good = 3; good < 196; good *= 2) x = mul(x, sub(two, mul(a, x)));
    return x;
}

int xsl_sqi_recover_matrix(const XslSqiCompressed *s,
                           const uint8_t det[static XSL_SQI_RESPONSE_BYTES],
                           uint8_t matrix[4][XSL_SQI_RESPONSE_BYTES])
{
    if (!low_scalars(s) || !(det[0] & 1u) || det[LAST] > LOW196) return 0;
    Scalar a, b, v, d, row[4];
    memcpy(a.b, s->scalar[0], sizeof a.b);
    memcpy(b.b, s->scalar[1], sizeof b.b);
    memcpy(v.b, s->scalar[2], sizeof v.b);
    memcpy(d.b, det, sizeof d.b);
    row[0] = a; row[1] = b;
    if (a.b[0] & 1u) {
        row[2] = v;
        row[3] = mul(add(d, mul(b, v)), invert_odd(a));
    } else {
        row[2] = mul(sub(mul(a, v), d), invert_odd(b));
        row[3] = v;
    }
    for (size_t i = 0; i < 4; ++i) {
        row[i].b[LAST] |= (uint8_t)(((s->high_bits >> i) & 1u) << 4);
        memcpy(matrix[i], row[i].b, XSL_SQI_RESPONSE_BYTES);
    }
    return 1;
}
