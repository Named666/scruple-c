#include "wallet_entropy.h"

#include "blake3.h"

#include <limits.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static int utf8_next(const unsigned char **cursor, uint32_t *cp)
{
    const unsigned char *p = *cursor;
    if (!*p) return 0;
    if (p[0] < 0x80) { *cp = p[0]; *cursor = p + 1; return 1; }
    unsigned n = p[0] >= 0xf0 ? 4u : p[0] >= 0xe0 ? 3u : p[0] >= 0xc2 ? 2u : 0u;
    if (!n) return -1;
    uint32_t v = p[0] & (n == 2 ? 0x1fu : n == 3 ? 0x0fu : 0x07u);
    for (unsigned i = 1; i < n; ++i) {
        if (!p[i] || (p[i] & 0xc0u) != 0x80u) return -1;
        v = (v << 6) | (p[i] & 0x3fu);
    }
    if ((n == 2 && v < 0x80) || (n == 3 && v < 0x800) ||
        (n == 4 && v < 0x10000) || v > 0x10ffff ||
        (v >= 0xd800 && v <= 0xdfff)) return -1;
    *cp = v; *cursor = p + n; return 1;
}

static int unicode_space(uint32_t c)
{
    return (c >= 0x09 && c <= 0x0d) || c == 0x20 || c == 0x85 ||
        c == 0xa0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200a) ||
        c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f ||
        c == 0x3000;
}

static void wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;\n    while (n--) *v++ = 0;
}

static XslWalletEntropyStatus mix_rng(blake3_hasher *h, int separator)
{
    uint8_t random_bytes[32];
    int fd = open("/dev/urandom", O_RDONLY);\n    if (fd < 0) return XSL_WALLET_ENTROPY_RANDOM_FAILURE;\n    size_t got = 0;\n    while (got < sizeof random_bytes) {\n        ssize_t n = read(fd, random_bytes + got, sizeof random_bytes - got);\n        if (n < 0 && errno == EINTR) continue;\n        if (n <= 0) { close(fd); wipe(random_bytes, sizeof random_bytes); return XSL_WALLET_ENTROPY_RANDOM_FAILURE; }\n        got += (size_t)n;\n    }\n    close(fd);
    if (separator) {
        const uint8_t zero = 0;
        blake3_hasher_update(h, &zero, 1);
    }
    blake3_hasher_update(h, random_bytes, sizeof random_bytes);
    wipe(random_bytes, sizeof random_bytes);
    return XSL_WALLET_ENTROPY_OK;
}

static XslWalletEntropyStatus normalized_symbols(const char *input, int coins,
                                                  int mix, uint8_t output[32],
                                                  size_t *count_out)
{
    if (!input || !output) return XSL_WALLET_ENTROPY_INVALID;
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, coins ? "scruple-byoe-coins-v1" : "scruple-byoe-dice-v1",
                         coins ? 21 : 20);
    size_t count = 0;
    const unsigned char *p = (const unsigned char *)input;
    while (*p) {
        uint32_t cp;
        int result = utf8_next(&p, &cp);
        if (result < 0) return XSL_WALLET_ENTROPY_INVALID;
        if (unicode_space(cp)) continue;
        unsigned char normalized;
        if (coins) {
            if (cp == '0' || cp == 'T' || cp == 't') normalized = '0';
            else if (cp == '1' || cp == 'H' || cp == 'h') normalized = '1';
            else return XSL_WALLET_ENTROPY_INVALID;
        } else {
            if (cp < '1' || cp > '6') return XSL_WALLET_ENTROPY_INVALID;
            normalized = (unsigned char)cp;
        }
        blake3_hasher_update(&h, &normalized, 1);
        ++count;
    }
    if (count == 0) return XSL_WALLET_ENTROPY_INVALID;
    if (!mix && count < (coins ? 256u : 99u)) return XSL_WALLET_ENTROPY_TOO_SHORT;
    if (mix) {
        XslWalletEntropyStatus status = mix_rng(&h, 1);
        if (status != XSL_WALLET_ENTROPY_OK) return status;
    }
    blake3_hasher_finalize(&h, output, 32);
    if (count_out) *count_out = count;
    return XSL_WALLET_ENTROPY_OK;
}

XslWalletEntropyStatus xsl_wallet_entropy_dice(const char *s, int mix, uint8_t out[static 32])
{ return normalized_symbols(s, 0, mix, out, NULL); }

XslWalletEntropyStatus xsl_wallet_entropy_coins(const char *s, int mix, uint8_t out[static 32])
{ return normalized_symbols(s, 1, mix, out, NULL); }

XslWalletEntropyStatus xsl_wallet_entropy_hex(const char *text, int mix, uint8_t out[static 32])
{
    if (!text || !out) return XSL_WALLET_ENTROPY_INVALID;
    const unsigned char *start = (const unsigned char *)text, *end = start + strlen(text);
    const unsigned char *p = start;
    while (p < end) { uint32_t cp; const unsigned char *next=p; if (utf8_next(&next,&cp)<0) return XSL_WALLET_ENTROPY_INVALID; if (!unicode_space(cp)) break; p=next; }
    const unsigned char *q = end;
    while (q > p) {
        const unsigned char *candidate=q-1;
        while (candidate>p && (*candidate&0xc0u)==0x80u) --candidate;
        const unsigned char *next=candidate; uint32_t cp;
        if (utf8_next(&next,&cp)<0 || next!=q) return XSL_WALLET_ENTROPY_INVALID;
        if (!unicode_space(cp)) break;
        q=candidate;
    }
    size_t n=(size_t)(q-p);
    if (n>=2 && p[0]=='0' && (p[1]=='x'||p[1]=='X')) { p+=2; n-=2; }
    if (n!=64) return XSL_WALLET_ENTROPY_INVALID;
    uint8_t decoded[32];
    for (size_t i=0;i<32;++i) {
        unsigned char a=p[2*i], b=p[2*i+1];
        int hi=(a>='0'&&a<='9')?a-'0':(a>='a'&&a<='f')?a-'a'+10:(a>='A'&&a<='F')?a-'A'+10:-1;
        int lo=(b>='0'&&b<='9')?b-'0':(b>='a'&&b<='f')?b-'a'+10:(b>='A'&&b<='F')?b-'A'+10:-1;
        if (hi<0||lo<0) { wipe(decoded,sizeof decoded); return XSL_WALLET_ENTROPY_INVALID; }
        decoded[i]=(uint8_t)((hi<<4)|lo);
    }
    if (!mix) memcpy(out,decoded,32);
    else {
        blake3_hasher h; blake3_hasher_init(&h);
        blake3_hasher_update(&h,"scruple-byoe-hex-v1",19);
        blake3_hasher_update(&h,decoded,32);
        uint8_t random_bytes[32];\n        int fd=open("/dev/urandom",O_RDONLY);\n        if(fd<0){wipe(decoded,sizeof decoded);return XSL_WALLET_ENTROPY_RANDOM_FAILURE;}\n        size_t got=0;\n        while(got<sizeof random_bytes){ssize_t nr=read(fd,random_bytes+got,sizeof random_bytes-got);if(nr<0&&errno==EINTR)continue;if(nr<=0){close(fd);wipe(decoded,sizeof decoded);wipe(random_bytes,sizeof random_bytes);return XSL_WALLET_ENTROPY_RANDOM_FAILURE;}got+=(size_t)nr;}\n        close(fd);
        blake3_hasher_update(&h,random_bytes,sizeof random_bytes);
        blake3_hasher_finalize(&h,out,32);
        wipe(random_bytes,sizeof random_bytes);
    }
    wipe(decoded,sizeof decoded);
    return XSL_WALLET_ENTROPY_OK;
}

XslWalletEntropyStatus xsl_wallet_entropy_text(const char *text, int mix, uint8_t out[static 32])
{
    if (!text || !*text || !out) return XSL_WALLET_ENTROPY_INVALID;
    size_t n=strlen(text);
    if (!mix && n<32) return XSL_WALLET_ENTROPY_TOO_SHORT;
    blake3_hasher h; blake3_hasher_init(&h);
    if (mix) {
        blake3_hasher_update(&h,"scruple-byoe-text-v1-mixed",26);
        uint64_t length=(uint64_t)n;
        uint8_t le[8];
        for (unsigned i=0;i<8;++i) le[i]=(uint8_t)(length>>(8*i));
        blake3_hasher_update(&h,le,sizeof le);
        blake3_hasher_update(&h,text,n);
        XslWalletEntropyStatus status=mix_rng(&h,0);
        if (status!=XSL_WALLET_ENTROPY_OK) return status;
    } else {
        blake3_hasher_update(&h,"scruple-byoe-text-v1",20);
        blake3_hasher_update(&h,text,n);
    }
    blake3_hasher_finalize(&h,out,32);
    return XSL_WALLET_ENTROPY_OK;
}

static int estimate(const char *s, int coins, size_t *count_out, double *bits_out)
{
    if (!s || !count_out || !bits_out) return 0;
    size_t count=0; const unsigned char *p=(const unsigned char *)s;
    while (*p) {
        uint32_t cp; int r=utf8_next(&p,&cp); if (r<0) return 0;
        if (unicode_space(cp)) continue;
        if (coins) {
            if (!(cp=='0'||cp=='1'||cp=='H'||cp=='T'||cp=='h'||cp=='t')) return 0;
        } else if (cp<'1'||cp>'6') return 0;
        ++count;
    }
    *count_out=count;
    *bits_out=coins?(double)count:(double)count*2.58496250072115618145;
    return 1;
}
int xsl_wallet_estimate_dice(const char *s,size_t *n,double *b){return estimate(s,0,n,b);}
int xsl_wallet_estimate_coins(const char *s,size_t *n,double *b){return estimate(s,1,n,b);}
