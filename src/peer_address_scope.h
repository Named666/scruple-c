#ifndef SCRUPLE_PEER_ADDRESS_SCOPE_H
#define SCRUPLE_PEER_ADDRESS_SCOPE_H

#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

/* The Rust peer policy's address classes, not a test of live reachability.
 * Mapped IPv6 shares its IPv4 policy. The caller controls port policy. */
static inline int xsl_peer_public_ip(const char *host)
{
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) != 1) {
        if (inet_pton(AF_INET6, host, &v6) != 1) return 0;
        const uint8_t *b = v6.s6_addr;
        if (!IN6_IS_ADDR_V4MAPPED(&v6)) {
            static const uint8_t discard[8] = {1, 0, 0, 0, 0, 0, 0, 0};
            static const uint8_t bench[6] = {0x20, 1, 0, 2, 0, 0};
            static const uint8_t siit[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0};
            static const uint8_t translation[6] = {0, 0x64, 0xff, 0x9b, 0, 1};
            return !IN6_IS_ADDR_LOOPBACK(&v6) && !IN6_IS_ADDR_UNSPECIFIED(&v6) &&
                   !IN6_IS_ADDR_MULTICAST(&v6) && (b[0] & 0xfeU) != 0xfc &&
                   !(b[0] == 0xfe && (b[1] & 0xc0U) >= 0x80) &&
                   memcmp(b, discard, sizeof discard) && memcmp(b, bench, sizeof bench) &&
                   memcmp(b, siit, sizeof siit) && memcmp(b, translation, sizeof translation);
        }
        memcpy(&v4, b + 12, sizeof v4);
    }
    uint32_t ip = ntohl(v4.s_addr);
    unsigned a = ip >> 24, b = (ip >> 16) & 255U;
    return a != 0 && a != 10 && a != 127 && a < 224 &&
           !(a == 172 && b >= 16 && b <= 31) && !(a == 192 && b == 168) &&
           !(a == 169 && b == 254) && !(a == 100 && b >= 64 && b <= 127) &&
           !(a == 198 && (b == 18 || b == 19));
}

#endif
