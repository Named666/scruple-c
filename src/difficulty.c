#include "difficulty.h"
#include "network_internal.h"

#include <string.h>

/* Private integer representation. 32-bit limbs let strict C99 use exact
 * 64-bit products and carries without a platform-dependent __int128. */
typedef struct { uint32_t d[8]; } Wide;
static const Wide one = {{1}};
static const Wide maximum = {{
    UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
    UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX
}};

static int cmp(Wide a, Wide b)
{
    for (size_t i = 8; i--;) {
        if (a.d[i] != b.d[i]) return a.d[i] > b.d[i] ? 1 : -1;
    }
    return 0;
}

static Wide min(Wide a, Wide b) { return cmp(a, b) < 0 ? a : b; }
static Wide max(Wide a, Wide b) { return cmp(a, b) > 0 ? a : b; }

static Wide add(Wide a, Wide b)
{
    uint64_t carry = 0;
    for (size_t i = 0; i < 8; ++i) {
        carry += (uint64_t)a.d[i] + b.d[i];
        a.d[i] = (uint32_t)carry;
        carry >>= 32;
    }
    return carry ? maximum : a;
}

/* Modulo subtraction is intentional: divide() can hold an extra leading bit. */
static Wide sub(Wide a, Wide b)
{
    uint64_t borrow = 0;
    for (size_t i = 0; i < 8; ++i) {
        uint64_t rhs = (uint64_t)b.d[i] + borrow;
        borrow = a.d[i] < rhs;
        a.d[i] = (uint32_t)((uint64_t)a.d[i] - rhs);
    }
    return a;
}

static Wide divide(Wide numerator, Wide denominator)
{
    Wide quotient = {{0}}, remainder = {{0}};
    for (size_t bit = 256; bit--;) {
        uint32_t carry = (numerator.d[bit / 32] >> (bit % 32)) & 1u;
        for (size_t i = 0; i < 8; ++i) {
            uint32_t next = remainder.d[i] >> 31;
            remainder.d[i] = (remainder.d[i] << 1) | carry;
            carry = next;
        }
        if (carry || cmp(remainder, denominator) >= 0) {
            remainder = sub(remainder, denominator);
            quotient.d[bit / 32] |= UINT32_C(1) << (bit % 32);
        }
    }
    return quotient;
}

/* Exact multiply then divide, saturating only after division. All LWMA
 * scalars fit in 32 bits for the fixed 60-block window and 300-second target. */
static Wide scale(Wide v, uint32_t mul, uint32_t div)
{
    uint32_t product[9];
    uint64_t carry = 0;
    for (size_t i = 0; i < 8; ++i) {
        carry += (uint64_t)v.d[i] * mul;
        product[i] = (uint32_t)carry;
        carry >>= 32;
    }
    product[8] = (uint32_t)carry;
    if (product[8] >= div) return maximum;
    carry = product[8];
    for (size_t i = 8; i--;) {
        uint64_t numerator = (carry << 32) | product[i];
        v.d[i] = (uint32_t)(numerator / div);
        carry = numerator % div;
    }
    return v;
}

static Wide load(const XslHash bytes)
{
    Wide n = {{0}};
    for (size_t i = 0; i < 32; ++i)
        n.d[i / 4] |= (uint32_t)bytes[31 - i] << (8 * (i % 4));
    return n;
}

static void save(Wide n, XslHash bytes)
{
    for (size_t i = 0; i < 32; ++i)
        bytes[31 - i] = (uint8_t)(n.d[i / 4] >> (8 * (i % 4)));
}

int xsl_target_from_bits(uint32_t bits, XslHash out)
{
    unsigned exp = bits >> 24;
    uint32_t mant = bits & UINT32_C(0x00ffffff);
    if (!exp || exp > 32 || (mant & UINT32_C(0x00800000))) return 0;
    if (!(mant >> (8 * (exp < 3 ? 3 - exp : 0)))) return 0;
    memset(out, 0, XSL_HASH_SIZE);
    for (unsigned i = 0; i < 3 && i < exp; ++i)
        out[32 - exp + i] = (uint8_t)(mant >> (16 - 8 * i));
    return 1;
}

int xsl_pool_share_target(uint64_t difficulty, uint32_t bits, XslHash out)
{
    XslHash bytes;
    if (!difficulty || !xsl_target_from_bits(bits, bytes)) return 0;
    Wide divisor = {{(uint32_t)difficulty, (uint32_t)(difficulty >> 32)}};
    Wide share = difficulty == 1 ? maximum : divide(maximum, divisor);
    save(max(share, load(bytes)), out);
    return 1;
}

uint32_t xsl_target_bits(const XslHash target)
{
    size_t start = 0;
    while (start < 32 && !target[start]) ++start;
    if (start == 32) return UINT32_C(0x01010000);
    uint32_t exp = (uint32_t)(32 - start), mant = 0;
    for (size_t i = 0; i < 3; ++i)
        mant = (mant << 8) | (start + i < 32 ? target[start + i] : 0u);
    if (mant & UINT32_C(0x00800000)) {
        mant >>= 8;
        ++exp;
    }
    return exp > 32 ? UINT32_C(0x207fffff) : (exp << 24) | mant;
}

int xsl_work_from_bits(uint32_t bits, XslHash out)
{
    XslHash bytes;
    if (!xsl_target_from_bits(bits, bytes)) return 0;
    Wide target = load(bytes);
    save(add(divide(sub(maximum, target), add(target, one)), one), out);
    return 1;
}

void xsl_add_chain_work(const XslHash a, const XslHash b, XslHash out)
{
    save(add(load(a), load(b)), out);
}

uint64_t xsl_epoch_seed_height(uint64_t height)
{
    return height < 2048 + 64 ? 0 : ((height - 64) / 2048) * 2048;
}

uint32_t xsl_next_target(XslNetwork network, const XslHeader *history, size_t count)
{
    const XslNetworkParams *params = xsl_network_params(network);
    if (!params) return 0;
    if (count < 2) return params->initial_bits;
    if (count > 61) {
        history += count - 61;
        count = 61;
    }

    uint64_t time = history[0].timestamp;
    uint32_t n = (uint32_t)count - 1, weighted = 0;
    Wide work = {{0}};
    XslHash bytes;
    for (uint32_t k = 1; k <= n; ++k) {
        uint64_t next = time == UINT64_MAX ? time : time + 1;
        if (history[k].timestamp > next) next = history[k].timestamp;
        uint64_t dt = next - time;
        weighted += k * (dt > 1800 ? 1800 : dt == 0 ? 1 : (uint32_t)dt);
        time = next;
        work = add(work, xsl_work_from_bits(history[k].target_bits, bytes) ? load(bytes) : one);
    }

    (void)xsl_target_from_bits(params->max_bits, bytes);
    Wide cap = load(bytes);
    Wide tip = xsl_target_from_bits(history[n].target_bits, bytes) ? min(load(bytes), cap) : cap;
    Wide lower = min(max(scale(tip, 1, 2), one), cap);
    Wide upper = max(min(scale(tip, 2, 1), cap), lower);
    Wide next_work = scale(scale(work, 1, n), 300u * n * (n + 1) / 2, weighted);
    Wide zero = {{0}};
    Wide raw = cmp(next_work, zero) == 0 ? cap : max(divide(maximum, next_work), one);
    save(min(max(raw, lower), upper), bytes);
    return xsl_target_bits(bytes);
}
