// Synthetic Darwin routing sockaddr payloads, independent of host ABI.
// From repository root:
// cc -I. -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined tests/darwin_route_sockaddr.c -o /tmp/darwin-route-test
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "fs/darwin_route_sockaddr.h"

#define DST 0
#define GATEWAY 1
#define NETMASK 2
#define V4 2
#define V6 30

static bool extract(const uint8_t *p, size_t n, unsigned bits, uint8_t family,
                    uint8_t *out) {
    const uint8_t *a[DARWIN_ROUTE_ADDR_MAX];
    if (!darwin_route_sockaddrs(p,n,bits,a)) return false;
    size_t off = family==V4 ? 4 : 8;
    size_t len = family==V4 ? 4 : 16;
    if (!darwin_route_has_address(a[DST],family,off,len) ||
        !darwin_route_has_address(a[GATEWAY],family,off,len)) return false;
    for(size_t j=0;j<len;j++) if(a[DST][off+j]) return false;
    memcpy(out,a[GATEWAY]+off,len);
    return true;
}
int main(void) {
    uint8_t b[64]={0}, out[16]={0};
    const unsigned both=(1u<<DST)|(1u<<GATEWAY), with_mask=both|(1u<<NETMASK);
    b[0]=28; b[1]=V6; b[28]=28; b[29]=V6; b[36]=0xfe; b[37]=0x80; b[51]=1;
    assert(extract(b,56,both,V6,out)); assert(out[0]==0xfe && out[1]==0x80 && out[15]==1);
    for(size_t n=0;n<56;n++) assert(!extract(b,n,both,V6,out));
    assert(!extract(b,56,with_mask,V6,out));
    assert(extract(b,60,with_mask,V6,out));
    memset(b,0,sizeof b);
    b[0]=16; b[1]=V4; b[16]=16; b[17]=V4; b[20]=192; b[21]=168; b[22]=1; b[23]=1;
    assert(extract(b,32,both,V4,out)); assert(out[0]==192 && out[3]==1);
    assert(!extract(b,32,with_mask,V4,out));
    for(size_t n=0;n<32;n++) assert(!extract(b,n,both,V4,out));
    b[16]=2; assert(!extract(b,32,both,V4,out));
    b[16]=1; assert(!extract(b,32,both,V4,out));
    b[16]=0; assert(!extract(b,32,both,V4,out));
    b[16]=16; b[17]=V6; assert(!extract(b,32,both,V4,out));
    b[17]=V4; b[4]=1; assert(!extract(b,32,both,V4,out));
    // Zero destination alone is not enough to distinguish /0 from
    // a more specific zero-based prefix such as 0.0.0.0/1 or ::/1.
    uint8_t mask[28] = {0};
    assert(!darwin_route_is_default_mask(NULL,V4,4,4));
    assert(darwin_route_is_default_mask(mask,V4,4,4));
    assert(darwin_route_is_default_mask(mask,V6,8,16));
    mask[0]=5; mask[4]=0x80;
    assert(!darwin_route_is_default_mask(mask,V4,4,4));
    mask[4]=0;
    assert(darwin_route_is_default_mask(mask,V4,4,4));
    mask[0]=9; mask[8]=0x80;
    assert(!darwin_route_is_default_mask(mask,V6,8,16));
    mask[8]=0; mask[1]=V6;
    assert(darwin_route_is_default_mask(mask,V6,8,16));
    assert(!darwin_route_is_default_mask(mask,V4,4,4));
    mask[0]=28; mask[23]=1;
    assert(!darwin_route_is_default_mask(mask,V6,8,16));
    puts("PASS: Darwin IPv4/IPv6 sockaddr alignment, length and default-mask validation");
}
