#ifndef ISH_DARWIN_ROUTE_SOCKADDR_H
#define ISH_DARWIN_ROUTE_SOCKADDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Darwin PF_ROUTE uses 32-bit sockaddr alignment even on 64-bit hosts.
#define DARWIN_ROUTE_ADDR_MAX 8
static inline bool darwin_route_sockaddrs(const uint8_t *data, size_t len,
        uint32_t mask, const uint8_t *addrs[DARWIN_ROUTE_ADDR_MAX]) {
    for (unsigned i = 0; i < DARWIN_ROUTE_ADDR_MAX; i++) {
        addrs[i] = NULL;
        if ((mask & (1u << i)) == 0)
            continue;
        if (len < 2)
            return false;
        size_t n = data[0];
        // A zero-length compressed netmask is valid; one byte is not a header.
        if (n == 1)
            return false;
        size_t step = n ? (n + 3u) & ~(size_t) 3u : 4u;
        if (step > len)
            return false;
        addrs[i] = data;
        data += step;
        len -= step;
    }
    return true;
}

static inline bool darwin_route_has_address(const uint8_t *sa,
        uint8_t family, size_t offset, size_t size) {
    return sa != NULL && sa[0] >= offset && size <= sa[0] - offset &&
        sa[0] >= 2 && sa[1] == family;
}

// Darwin can compress a zero netmask to a zero-length sockaddr. A missing
// mask is different: it does not establish a /0 network. The parser above
// has already checked the sockaddr's declared length and padding.
static inline bool darwin_route_is_default_mask(const uint8_t *sa,
        uint8_t family, size_t offset, size_t size) {
    if (sa == NULL)
        return false;
    if (sa[0] == 0)
        return true;
    if (sa[0] < 2 || (sa[1] != 0 && sa[1] != family))
        return false;
    for (size_t i = 0; i < size && offset + i < sa[0]; i++) {
        if (sa[offset + i] != 0)
            return false;
    }
    return true;
}

#endif
