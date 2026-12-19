// Regression test for the virtual NETLINK_ROUTE transport (fs/sock.c).
//
// It uses only the Linux socket ABI, so the same static i386 binary can be
// checked against a real Linux kernel and then run inside iSH:
//
//   gcc -m32 -static -std=gnu11 -Wall -Wextra -Werror tests/netlink_transport.c -o netlink_transport
//   ./netlink_transport                       # reference: host Linux
//   ./build/ish -f <rootfs> /path/in/rootfs/netlink_transport
//
// Only behavior that iSH and Linux are expected to share is asserted. Reply
// payloads are not compared: iSH answers NLMSG_NOOP with -EOPNOTSUPP where
// Linux sends an ACK, but both send one NLMSG_ERROR datagram of the same size,
// which is all the transport checks below rely on.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#define REPLY_LEN ((ssize_t) NLMSG_LENGTH(sizeof(struct nlmsgerr)))

static int failures;

#define CHECK(cond, ...) do { \
    if (cond) { \
        printf("PASS: "); \
    } else { \
        printf("FAIL (line %d): ", __LINE__); \
        failures++; \
    } \
    printf(__VA_ARGS__); \
    printf("\n"); \
} while (0)

static int nl_socket(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        perror("socket(AF_NETLINK)");
        _exit(2);
    }
    return fd;
}

// One request that yields exactly one NLMSG_ERROR datagram on Linux and iSH.
static struct nlmsghdr noop_request(unsigned seq) {
    struct nlmsghdr h = {
        .nlmsg_len = NLMSG_HDRLEN,
        .nlmsg_type = NLMSG_NOOP,
        .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK,
        .nlmsg_seq = seq,
    };
    return h;
}

static void send_noop(int fd, unsigned seq) {
    struct nlmsghdr h = noop_request(seq);
    if (send(fd, &h, sizeof(h), 0) != (ssize_t) sizeof(h)) {
        perror("send");
        _exit(2);
    }
}

static int readable(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}

static int is_reply(const char *buf, ssize_t n, unsigned seq) {
    const struct nlmsghdr *h = (const void *) buf;
    return n >= (ssize_t) NLMSG_HDRLEN && h->nlmsg_type == NLMSG_ERROR &&
        h->nlmsg_seq == seq;
}

static void test_iov_limit(void) {
    // Linux rejects more than UIO_MAXIOV (1024) iovecs with EMSGSIZE before
    // touching the socket, so a queued reply must survive the rejected call.
    static struct iovec iov[1025];
    static char buf[4096];
    int fd = nl_socket();

    struct nlmsghdr h = noop_request(101);
    iov[0].iov_base = &h;
    iov[0].iov_len = sizeof(h);
    struct msghdr m = {.msg_iov = iov, .msg_iovlen = 1025};
    errno = 0;
    ssize_t n = sendmsg(fd, &m, 0);
    CHECK(n == -1 && errno == EMSGSIZE,
            "sendmsg with 1025 iovecs fails with EMSGSIZE (n=%zd errno=%d)", n, errno);
    CHECK(!readable(fd), "rejected sendmsg queued no reply");

    m.msg_iovlen = 1024;
    n = sendmsg(fd, &m, 0);
    CHECK(n == (ssize_t) sizeof(h), "sendmsg with 1024 iovecs is accepted (n=%zd)", n);

    memset(iov, 0, sizeof(iov));
    iov[0].iov_base = buf;
    iov[0].iov_len = sizeof(buf);
    struct msghdr r = {.msg_iov = iov, .msg_iovlen = 1025};
    errno = 0;
    n = recvmsg(fd, &r, MSG_DONTWAIT);
    CHECK(n == -1 && errno == EMSGSIZE,
            "recvmsg with 1025 iovecs fails with EMSGSIZE (n=%zd errno=%d)", n, errno);

    r.msg_iovlen = 1024;
    n = recvmsg(fd, &r, MSG_DONTWAIT);
    CHECK(n == REPLY_LEN && is_reply(buf, n, 101),
            "reply is still delivered after the rejected recvmsg (n=%zd)", n);
    close(fd);
}

static void test_iov_lengths(void) {
    // On i386, Linux reads iov_len as a signed 32-bit value: a "negative"
    // length is EINVAL, but iovecs whose lengths sum past 4 GiB are fine
    // (nothing is written beyond the datagram).
    static char buf[4096];
    int fd = nl_socket();
    send_noop(fd, 111);

    struct iovec neg[2] = {{buf, 0x80000000u}, {buf, 16}};
    struct msghdr m = {.msg_iov = neg, .msg_iovlen = 2};
    errno = 0;
    ssize_t n = recvmsg(fd, &m, MSG_DONTWAIT | MSG_PEEK);
    CHECK(n == -1 && errno == EINVAL,
            "recvmsg with a negative iov_len fails with EINVAL (n=%zd errno=%d)", n, errno);

    struct iovec big[3] = {{buf, 0x7fffffffu}, {buf, 0x7fffffffu}, {buf, 16}};
    memset(&m, 0, sizeof(m));
    m.msg_iov = big;
    m.msg_iovlen = 3;
    n = recvmsg(fd, &m, MSG_DONTWAIT | MSG_PEEK);
    CHECK(n == REPLY_LEN && !(m.msg_flags & MSG_TRUNC) && is_reply(buf, n, 111),
            "MSG_PEEK with iov lengths summing past 4 GiB returns the reply (n=%zd)", n);
    n = recvmsg(fd, &m, MSG_DONTWAIT);
    CHECK(n == REPLY_LEN && !(m.msg_flags & MSG_TRUNC) && is_reply(buf, n, 111),
            "receive with iov lengths summing past 4 GiB returns the reply (n=%zd)", n);
    close(fd);
}

static void test_peek_and_truncation(void) {
    char buf[256];
    int fd = nl_socket();

    CHECK(!readable(fd), "idle socket does not poll readable");
    errno = 0;
    ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    CHECK(n == -1 && errno == EAGAIN, "idle MSG_DONTWAIT recv gives EAGAIN (errno=%d)", errno);

    send_noop(fd, 201);
    CHECK(readable(fd), "socket polls readable once a reply is queued");

    // iproute2 sizes its buffer with a zero-length MSG_PEEK|MSG_TRUNC recvmsg.
    struct iovec iov = {.iov_base = NULL, .iov_len = 0};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1};
    n = recvmsg(fd, &m, MSG_PEEK | MSG_TRUNC);
    CHECK(n == REPLY_LEN && (m.msg_flags & MSG_TRUNC),
            "MSG_PEEK|MSG_TRUNC reports the full datagram length (n=%zd)", n);

    n = recv(fd, buf, sizeof(buf), MSG_PEEK);
    CHECK(n == REPLY_LEN && is_reply(buf, n, 201), "MSG_PEEK returns the reply (n=%zd)", n);
    CHECK(readable(fd), "MSG_PEEK leaves the reply queued");

    // A short buffer truncates and consumes the datagram.
    memset(&m, 0, sizeof(m));
    iov.iov_base = buf;
    iov.iov_len = 8;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    n = recvmsg(fd, &m, 0);
    CHECK(n == 8 && (m.msg_flags & MSG_TRUNC),
            "short recvmsg returns 8 bytes and sets MSG_TRUNC (n=%zd flags=%#x)", n, m.msg_flags);
    errno = 0;
    n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    CHECK(n == -1 && errno == EAGAIN, "truncated datagram was discarded (n=%zd errno=%d)", n, errno);

    // MSG_TRUNC on input returns the real length even into a short buffer.
    send_noop(fd, 202);
    n = recv(fd, buf, 4, MSG_TRUNC);
    CHECK(n == REPLY_LEN, "recv with MSG_TRUNC returns the full length (n=%zd)", n);
    CHECK(!readable(fd), "recv with MSG_TRUNC consumed the reply");

    // Scatter a reply across several iovecs.
    send_noop(fd, 203);
    char a[5], b[7], c[sizeof(buf)];
    struct iovec parts[3] = {{a, sizeof(a)}, {b, sizeof(b)}, {c, sizeof(c)}};
    memset(&m, 0, sizeof(m));
    m.msg_iov = parts;
    m.msg_iovlen = 3;
    n = recvmsg(fd, &m, 0);
    // Reassemble only after n is known to be the expected reply length, so a
    // failed or short receive cannot drive an out-of-bounds copy here.
    int intact = 0;
    if (n == REPLY_LEN && n > (ssize_t) (sizeof(a) + sizeof(b)) &&
            (size_t) n <= sizeof(buf)) {
        memcpy(buf, a, sizeof(a));
        memcpy(buf + sizeof(a), b, sizeof(b));
        memcpy(buf + sizeof(a) + sizeof(b), c, (size_t) n - sizeof(a) - sizeof(b));
        intact = !(m.msg_flags & MSG_TRUNC) && is_reply(buf, n, 203);
    }
    CHECK(intact, "reply is scattered across three iovecs intact (n=%zd)", n);
    close(fd);
}

static void test_read_write_and_dup(void) {
    char buf[256];
    int fd = nl_socket();

    struct nlmsghdr h = noop_request(301);
    ssize_t n = write(fd, &h, sizeof(h));
    CHECK(n == (ssize_t) sizeof(h), "write() sends a request (n=%zd)", n);
    n = read(fd, buf, sizeof(buf));
    CHECK(n == REPLY_LEN && is_reply(buf, n, 301), "read() returns the reply (n=%zd)", n);

    // The queued reply belongs to the open file, not to one descriptor.
    send_noop(fd, 302);
    int dup_fd = dup(fd);
    close(fd);
    n = recv(dup_fd, buf, sizeof(buf), MSG_DONTWAIT);
    CHECK(n == REPLY_LEN && is_reply(buf, n, 302),
            "reply stays readable through dup() after the original is closed (n=%zd)", n);
    close(dup_fd);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_iov_limit();
    test_iov_lengths();
    test_peek_and_truncation();
    test_read_write_and_dup();
    if (failures != 0) {
        printf("FAIL: %d netlink transport check(s) failed\n", failures);
        return 1;
    }
    printf("PASS: netlink transport checks\n");
    return 0;
}
