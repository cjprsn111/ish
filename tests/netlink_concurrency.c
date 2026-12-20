// Concurrency regression test for the virtual NETLINK_ROUTE socket
// (fs/sock.c), audit finding F1 in docs/CJ_NETLINK_CLAUDE_AUDIT.md.
//
// Two guest threads share one Netlink socket: one keeps sending dump requests
// while the other keeps receiving (alternating plain and MSG_PEEK receives).
// Before "netlink: serialize access to the pending reply", the reply buffer
// was replaced and freed without a lock, and an AddressSanitizer build of iSH
// reported a heap-use-after-free in sys_recvfrom or a double free in
// netlink_clear_response within a few seconds. With the fix there must be no
// sanitizer report and the program prints PASS.
//
// The program only means something under a sanitizer build of iSH:
//
//   gcc -m32 -static -O1 -pthread -Wall -Wextra -Werror tests/netlink_concurrency.c -o netlink_concurrency
//   meson setup build-asan -Dengine=asbestos -Dkernel=ish -Dlog=strace -Db_sanitize=address,undefined -Db_lundef=false
//   ninja -C build-asan
//   ASAN_OPTIONS=detect_leaks=0 ./build-asan/ish -f <rootfs> /path/netlink_concurrency
//
// It also runs unchanged on Linux. pthread_join() is deliberately not used:
// static glibc pthread_join currently aborts in iSH with an unrelated futex
// error, so the main thread waits on a flag and exits with _exit().
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUESTS 20000

static int fd;
static volatile int stop;

static void *sender(void *arg) {
    (void) arg;
    struct {
        struct nlmsghdr h;
        struct rtgenmsg g;
        char pad[3];
    } r = {
        .h = {
            .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtgenmsg)),
            .nlmsg_type = RTM_GETLINK,
            .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
            .nlmsg_seq = 1,
        },
        .g = {.rtgen_family = AF_UNSPEC},
    };
    for (int i = 0; i < REQUESTS; i++)
        send(fd, &r, r.h.nlmsg_len, 0);
    stop = 1;
    return NULL;
}

int main(void) {
    fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (fd < 0) {
        perror("socket(AF_NETLINK)");
        return 2;
    }
    pthread_t thread;
    if (pthread_create(&thread, NULL, sender, NULL) != 0) {
        perror("pthread_create");
        return 2;
    }
    static char buf[65536];
    long received = 0;
    while (!stop) {
        int flags = MSG_DONTWAIT | ((received & 1) ? MSG_PEEK : 0);
        if (recv(fd, buf, sizeof(buf), flags) > 0)
            received++;
    }
    printf("PASS: concurrent send/receive on one Netlink socket completed (%s)\n",
            received > 0 ? "replies received" : "no replies observed");
    fflush(stdout);
    _exit(0);
}
