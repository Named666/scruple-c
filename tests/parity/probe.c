#include "difficulty.h"
#include "sqisign.h"
#include "sqi_field.h"
#include "sqi_curve.h"
#include "sqi_pairing.h"
#include "sqi_challenge.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t unhex(char *s)
{
    size_t chars = strlen(s);
    assert(chars % 2 == 0);
    for (size_t i = 0; i < chars; i += 2) {
        char pair[3] = {s[i], s[i + 1], 0};
        s[i / 2] = (char)strtoul(pair, NULL, 16);
    }
    return chars / 2;
}

static void hex(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i) printf("%02x", (unsigned)bytes[i]);
}

static XslWireStatus run(const char *mode, char *value)
{
    XslWireStatus s;
    XslHash id, seed;
    XslHeader header;
    if (!strcmp(mode, "genesis")) {
        uint8_t bytes[XSL_GENESIS_SIZE];
        int ok = xsl_genesis((XslNetwork)atoi(value), bytes, seed);
        assert(ok);
        s = xsl_header_decode(bytes, XSL_HEADER_SIZE, &header);
        assert(s == XSL_WIRE_OK);
        xsl_header_id(&header, id);
        hex(bytes, sizeof bytes); putchar(' '); hex(id, sizeof id);
        putchar(' '); hex(seed, sizeof seed);
        return XSL_WIRE_OK;
    }
    size_t len = unhex(value);
    const uint8_t *data = (const uint8_t *)value;
    if (!strcmp(mode, "sqi_pairing")) {
        XslSqiCurve curve;
        XslSqiBasis basis;
        XslFp2 a, g;
        if (len != 85 + XSL_SQI_FIELD_BYTES ||
            !xsl_fp2_decode(data, XSL_SQI_FP2_BYTES, &a) || !xsl_sqi_curve_from_a(a, &curve))
            return XSL_WIRE_BOUNDS;
        unsigned degree = data[83] | ((unsigned)data[84] << 8);
        if (!xsl_sqi_basis_from_hint(&curve, degree, data[82], &basis) ||
            !xsl_sqi_weil(&curve, &basis, degree, &g)) return XSL_WIRE_BOUNDS;
        XslFp2 f = xsl_fp2_small(1);
        for (unsigned i = degree; i--;) {
            f = xsl_fp2_square(f);
            if ((data[85+i/8] >> (i%8)) & 1u) f = xsl_fp2_mul(f, g);
        }
        uint8_t result[XSL_SQI_FIELD_BYTES], generator[XSL_SQI_FP2_BYTES];
        if (!xsl_sqi_dlog_2e(f, xsl_fp2_inv(g), degree, result)) return XSL_WIRE_BOUNDS;
        xsl_fp2_encode(g, generator);
        hex(generator, sizeof generator);
        putchar(' ');
        hex(result, sizeof result);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqi_basis")) {
        XslSqiCurve curve;
        XslSqiBasis basis;
        XslFp2 a;
        if (len != XSL_SQI_FP2_BYTES + 3 ||
            !xsl_fp2_decode(data, XSL_SQI_FP2_BYTES, &a) || !xsl_sqi_curve_from_a(a, &curve))
            return XSL_WIRE_BOUNDS;
        unsigned bits = data[83] | ((unsigned)data[84] << 8);
        if (!xsl_sqi_basis_from_hint(&curve, bits, data[82], &basis)) return XSL_WIRE_BOUNDS;
        XslSqiPoint p[] = {basis.p, basis.q, basis.difference};
        for (size_t i = 0; i < 3; ++i) {
            if (xsl_sqi_point_is_infinity(p[i])) fputs("infinity", stdout);
            else {
                uint8_t out[XSL_SQI_FP2_BYTES];
                xsl_fp2_encode(xsl_fp2_mul(p[i].x, xsl_fp2_inv(p[i].z)), out);
                hex(out, sizeof out);
            }
            putchar(';');
        }
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqi_curve")) {
        XslFp2 components[7];
        XslSqiCurve curve;
        const size_t prefix = 1 + 7 * XSL_SQI_FP2_BYTES;
        if (len != prefix + 24) return XSL_WIRE_BOUNDS;
        for (size_t i = 0; i < 7; ++i)
            if (!xsl_fp2_decode(data + 1 + i * XSL_SQI_FP2_BYTES,
                                XSL_SQI_FP2_BYTES, &components[i])) return XSL_WIRE_BOUNDS;
        if (!xsl_sqi_curve_from_a(components[0], &curve)) return XSL_WIRE_BOUNDS;
        XslSqiBasis b = {{components[1], components[2]}, {components[3], components[4]},
                        {components[5], components[6]}};
        XslSqiPoint result;
        switch (data[0]) {
        case 0: result = xsl_sqi_double(b.p, &curve); break;
        case 1: result = xsl_sqi_diff_add(b.p, b.q, b.difference); break;
        case 2: if (!xsl_sqi_ladder(b.p, data + prefix, 24, 192, &curve, &result))
                    return XSL_WIRE_BOUNDS;
                break;
        case 3: if (!xsl_sqi_ladder3(&b, data + prefix, 24, &curve, &result))
                    return XSL_WIRE_BOUNDS;
                break;
        default: return XSL_WIRE_BOUNDS;
        }
        if (xsl_sqi_point_is_infinity(result)) fputs("infinity", stdout);
        else {
            uint8_t out[XSL_SQI_FP2_BYTES];
            xsl_fp2_encode(xsl_fp2_mul(result.x, xsl_fp2_inv(result.z)), out);
            hex(out, sizeof out);
        }
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "fp")) {
        XslFp a, b;
        uint8_t out[XSL_SQI_FIELD_BYTES];
        if (len != 1 + 2 * XSL_SQI_FIELD_BYTES ||
            !xsl_fp_decode(data + 1, XSL_SQI_FIELD_BYTES, &a) ||
            !xsl_fp_decode(data + 1 + XSL_SQI_FIELD_BYTES, XSL_SQI_FIELD_BYTES, &b))
            return XSL_WIRE_BOUNDS;
        switch (data[0]) {
        case 0: break;
        case 1: a = xsl_fp_add(a, b); break;
        case 2: a = xsl_fp_sub(a, b); break;
        case 3: a = xsl_fp_mul(a, b); break;
        case 4: a = xsl_fp_inv(a); break;
        case 5: if (!xsl_fp_sqrt(a, &a)) return XSL_WIRE_BOUNDS; break;
        default: return XSL_WIRE_BOUNDS;
        }
        xsl_fp_encode(a, out);
        hex(out, sizeof out);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "fp2")) {
        XslFp2 a, b;
        uint8_t out[XSL_SQI_FP2_BYTES];
        if (len != 1 + 2 * XSL_SQI_FP2_BYTES ||
            !xsl_fp2_decode(data + 1, XSL_SQI_FP2_BYTES, &a) ||
            !xsl_fp2_decode(data + 1 + XSL_SQI_FP2_BYTES, XSL_SQI_FP2_BYTES, &b))
            return XSL_WIRE_BOUNDS;
        switch (data[0]) {
        case 0: break;
        case 1: a = xsl_fp2_add(a, b); break;
        case 2: a = xsl_fp2_sub(a, b); break;
        case 3: a = xsl_fp2_mul(a, b); break;
        case 4: a = xsl_fp2_inv(a); break;
        case 5: if (!xsl_fp2_sqrt(a, &a)) return XSL_WIRE_BOUNDS; break;
        case 6: a = xsl_fp2_square(a); break;
        default: return XSL_WIRE_BOUNDS;
        }
        xsl_fp2_encode(a, out);
        hex(out, sizeof out);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqiexpand")) {
        XslSqiPublicKey key;
        XslSqiCompressed sig;
        uint8_t expanded[XSL_SQI_EXPANDED_BYTES];
        if (len != XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES ||
            !xsl_sqi_decode_key(data, XSL_SQISIGN_KEY_BYTES, &key) ||
            !xsl_sqi_decode_compressed(data + XSL_SQISIGN_KEY_BYTES, XSL_SQISIGN_SIG_BYTES, &sig) ||
            !xsl_sqi_expand_compressed(&key, &sig, expanded)) return XSL_WIRE_BOUNDS;
        hex(expanded, sizeof expanded);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqicosigner")) {
        if (len != XSL_SQISIGN_KEY_BYTES) return XSL_WIRE_BOUNDS;
        fputs(xsl_sqi_validate_public_curve(data) ? "yes" : "no", stdout);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqihints")) {
        if (len != XSL_SQISIGN_KEY_BYTES + XSL_SQISIGN_SIG_BYTES) return XSL_WIRE_BOUNDS;
        fputs(xsl_sqi_mempool_hints(data, data + XSL_SQISIGN_KEY_BYTES) ? "yes" : "no", stdout);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqikey")) {
        XslSqiPublicKey key;
        if (!xsl_sqi_decode_key(data, len, &key)) return XSL_WIRE_BOUNDS;
        hex(key.curve, sizeof key.curve);
        hex(&key.hint, 1);
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sqisig") || !strcmp(mode, "sqimatrix")) {
        XslSqiCompressed sig;
        int matrix_mode = !strcmp(mode, "sqimatrix");
        size_t sig_len = len;
        if (matrix_mode) {
            if (len != XSL_SQISIGN_SIG_BYTES + XSL_SQI_RESPONSE_BYTES) return XSL_WIRE_BOUNDS;
            sig_len = XSL_SQISIGN_SIG_BYTES;
        }
        if (!xsl_sqi_decode_compressed(data, sig_len, &sig)) return XSL_WIRE_BOUNDS;
        if (matrix_mode) {
            uint8_t matrix[4][XSL_SQI_RESPONSE_BYTES];
            if (!xsl_sqi_recover_matrix(&sig, data + sig_len, matrix)) return XSL_WIRE_BOUNDS;
            for (size_t i = 0; i < 4; ++i) hex(matrix[i], sizeof matrix[i]);
        } else {
            hex(sig.auxiliary_curve, sizeof sig.auxiliary_curve);
            for (size_t i = 0; i < 3; ++i) hex(sig.scalar[i], sizeof sig.scalar[i]);
            hex(sig.challenge, sizeof sig.challenge);
            hex(&sig.high_bits, 1); hex(&sig.auxiliary_hint, 1); hex(&sig.challenge_hint, 1);
        }
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "sighash")) {
        XslSpentOutput spent[1024];
        assert(len >= 4);
        size_t tx_len = 0;
        for (size_t i = 0; i < 4; ++i) tx_len = (tx_len << 8) | data[i];
        assert(tx_len <= len - 4 && (len - 4 - tx_len) % 73 == 0);
        size_t n = (len - 4 - tx_len) / 73;
        assert(n <= sizeof spent / sizeof *spent);
        for (size_t i = 0; i < n; ++i) {
            const uint8_t *row = data + 4 + tx_len + i * 73;
            memcpy(spent[i].creating_txid, row, 32);
            spent[i].address_version = row[32];
            memcpy(spent[i].address_hash, row + 33, 32);
            spent[i].amount = 0;
            for (size_t j = 0; j < 8; ++j) spent[i].amount |= (uint64_t)row[65 + j] << (8 * j);
        }
        s = xsl_spend_sighash(data + 4, tx_len, spent, n, id);
        if (s == XSL_WIRE_OK) hex(id, sizeof id);
        return s;
    }
    if (!strcmp(mode, "compact") || !strcmp(mode, "work")) {
        uint32_t bits = 0;
        int work = !strcmp(mode, "work");
        assert(len == 4);
        for (size_t i = 0; i < len; ++i) bits = (bits << 8) | data[i];
        if (!(work ? xsl_work_from_bits(bits, id) : xsl_target_from_bits(bits, id)))
            return XSL_WIRE_BOUNDS;
        hex(id, sizeof id);
        if (!work) printf(" %08" PRIx32, xsl_target_bits(id));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "target")) {
        assert(len == 32);
        printf("%08" PRIx32, xsl_target_bits(data));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "epoch")) {
        uint64_t height = 0;
        assert(len == 8);
        for (size_t i = 0; i < len; ++i) height = (height << 8) | data[i];
        printf("%" PRIu64, xsl_epoch_seed_height(height));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "lwma")) {
        XslHeader history[128];
        assert(len >= 1 && (len - 1) % XSL_HEADER_SIZE == 0);
        size_t n = (len - 1) / XSL_HEADER_SIZE;
        assert(n <= sizeof history / sizeof history[0]);
        for (size_t i = 0; i < n; ++i) {
            s = xsl_header_decode(data + 1 + i * XSL_HEADER_SIZE, XSL_HEADER_SIZE, &history[i]);
            if (s != XSL_WIRE_OK) return s;
        }
        printf("%08" PRIx32, xsl_next_target((XslNetwork)data[0], history, n));
        return XSL_WIRE_OK;
    }
    if (!strcmp(mode, "varint")) {
        uint64_t v;
        s = xsl_varint_decode(data, len, &v);
        if (s == XSL_WIRE_OK) printf("%" PRIu64, v);
        return s;
    }
    if (!strcmp(mode, "header")) {
        uint8_t encoded[XSL_HEADER_SIZE];
        s = xsl_header_decode(data, len, &header);
        if (s == XSL_WIRE_OK) {
            xsl_header_encode(&header, encoded);
            xsl_header_id(&header, id);
            hex(encoded, sizeof encoded); putchar(' '); hex(id, sizeof id);
        }
        return s;
    }
    if (!strcmp(mode, "dsproof")) {
        XslDsProofWire proof;
        s = xsl_dsproof_inspect(data, len, &proof);
        if (s == XSL_WIRE_OK) {
            uint8_t *encoded = malloc(len);
            if (!encoded) return XSL_WIRE_BOUNDS;
            size_t count = xsl_dsproof_encode(&proof, encoded, len);
            if (count == len) hex(encoded, count);
            free(encoded);
            if (count != len) return XSL_WIRE_BOUNDS;
        }
        return s;
    }
    if (!strcmp(mode, "bump")) {
        XslTxBumpWire bump;
        s = xsl_tx_bump_inspect(data, len, &bump);
        if (s == XSL_WIRE_OK) {
            uint8_t *encoded = malloc(len);
            if (!encoded) return XSL_WIRE_BOUNDS;
            size_t size = xsl_tx_bump_encode(data, bump.tx_len, bump.proofs, bump.proof_count, encoded, len);
            int same = size == len && !memcmp(data, encoded, len);
            free(encoded);
            XslTxIds txids;
            if (!same || xsl_tx_ids(data, bump.tx_len, &txids) != XSL_WIRE_OK) return XSL_WIRE_BOUNDS;
            printf("%zu %zu ", bump.tx_len, bump.proof_count);
            hex(txids.txid, sizeof txids.txid);
            for (size_t i = 0; i < bump.proof_count; ++i) {
                XslRbfShrinkProof *p = &bump.proofs[i];
                xsl_rbf_shrink_sighash(p->old_txid, txids.txid, id);
                putchar(' ');
                hex(p->old_txid, sizeof p->old_txid);
                putchar(':');
                hex(id, sizeof id);
                putchar(':');
                hex(p->auth, p->auth_len);
            }
        }
        return s;
    }
    if (!strcmp(mode, "tx")) {
        XslTxIds tx;
        s = xsl_tx_ids(data, len, &tx);
        if (s == XSL_WIRE_OK) {
            hex(tx.txid, sizeof tx.txid); putchar(' '); hex(tx.wtxid, sizeof tx.wtxid);
        }
        return s;
    }
    assert(!strcmp(mode, "block"));
    s = xsl_block_root(data, len, id);
    if (s == XSL_WIRE_OK) hex(id, sizeof id);
    return s;
}

int main(void)
{
    static char line[100000];
    static const char *error[] = {"", "eof", "noncanonical", "overflow", "trailing", "bounds"};
    while (fgets(line, sizeof line, stdin)) {
        char *newline = strchr(line, '\n');
        char *value = strchr(line, ' ');
        if (!newline || !value) return 2;
        *newline = *value++ = 0;
        XslWireStatus s = run(line, value);
        puts(error[s]);
    }
    return ferror(stdin) ? 1 : 0;
}
