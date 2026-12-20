// Regression test for the virtual NETLINK_ROUTE transport (fs/sock.c).
//
// It uses only the Linux socket ABI, so the same static i386 binary can be
// checked against a real Linux kernel and then run inside iSH:
//
//   gcc -m32 -static -std=gnu11 -Wall -Wextra -Werror tests/netlink_transport.c -o netlink_transport
//   ./netlink_transport                       # reference: host Linux
//   ./build/ish -f <rootfs> /path/in/rootfs/netlink_transport
//
// The native default tests Linux behavior. Pass --ish-nonblocking only to
// the guest invocation to cover the deliberately deferred blocking receive.
// Other checks cover shared datagram framing, ordering, flags and error codes. The content of dump
// messages (which interfaces/addresses exist) is not compared.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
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

// Iterates the messages of one received datagram: returns the next complete
// message at *off and advances it, or NULL.
static struct nlmsghdr *next_msg(char *buf, ssize_t n, size_t *off) {
    if (n < 0 || *off + sizeof(struct nlmsghdr) > (size_t) n)
        return NULL;
    struct nlmsghdr *h = (void *) (buf + *off);
    if (h->nlmsg_len < sizeof(*h) || *off + h->nlmsg_len > (size_t) n)
        return NULL;
    *off += NLMSG_ALIGN(h->nlmsg_len);
    return h;
}

// Receives one datagram without blocking; returns its length or -errno.
static ssize_t recv_dgram(int fd, char *buf, size_t size) {
    ssize_t n = recv(fd, buf, size, MSG_DONTWAIT);
    return n < 0 ? -errno : n;
}

static const struct nlmsgerr *as_error(const char *buf, ssize_t n) {
    const struct nlmsghdr *h = (const void *) buf;
    if (n < (ssize_t) NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
            h->nlmsg_type != NLMSG_ERROR)
        return NULL;
    return NLMSG_DATA(h);
}

// A datagram holding exactly one NLMSG_ERROR for `seq` with `error`.
static int is_error_dgram(const char *buf, ssize_t n, unsigned seq, int error) {
    const struct nlmsghdr *h = (const void *) buf;
    const struct nlmsgerr *e = as_error(buf, n);
    return e != NULL && h->nlmsg_seq == seq && e->error == error &&
        NLMSG_ALIGN(h->nlmsg_len) >= (size_t) n;
}

struct dump_req {
    struct nlmsghdr h;
    struct rtgenmsg g;
    char pad[3];
};

static struct dump_req dump_request(int type, int flags, unsigned seq) {
    struct dump_req r;
    memset(&r, 0, sizeof(r));
    r.h.nlmsg_len = NLMSG_LENGTH(sizeof(r.g));
    r.h.nlmsg_type = type;
    r.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP | flags;
    r.h.nlmsg_seq = seq;
    r.g.rtgen_family = AF_UNSPEC;
    return r;
}

static void test_batching_and_queueing(void) {
    char buf[8192];
    int fd = nl_socket();

    // Two messages in one send: each is processed and answered separately.
    struct nlmsghdr two[2] = {noop_request(401), noop_request(402)};
    ssize_t n = send(fd, two, sizeof(two), 0);
    CHECK(n == (ssize_t) sizeof(two), "batched send accepted (n=%zd)", n);
    n = recv_dgram(fd, buf, sizeof(buf));
    int first = is_error_dgram(buf, n, 401, 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    int second = is_error_dgram(buf, n, 402, 0);
    CHECK(first && second, "batch yields an ACK datagram for each message in order");
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "nothing else is queued after the batch");

    // Replies to separate requests queue up instead of replacing each other.
    send_noop(fd, 403);
    send_noop(fd, 404);
    n = recv_dgram(fd, buf, sizeof(buf));
    first = is_error_dgram(buf, n, 403, 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    second = is_error_dgram(buf, n, 404, 0);
    CHECK(first && second, "replies to two unread requests are both delivered in order");

    // A trailing fragment shorter than a header is ignored; the send succeeds.
    char frag[sizeof(struct nlmsghdr) + 8];
    memset(frag, 0, sizeof(frag));
    struct nlmsghdr h = noop_request(405);
    memcpy(frag, &h, sizeof(h));
    n = send(fd, frag, sizeof(frag), 0);
    CHECK(n == (ssize_t) sizeof(frag), "send with a trailing fragment returns its full length (n=%zd)", n);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 405, 0) && recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
            "message before a trailing fragment is answered once");

    // A message claiming more bytes than remain ends processing silently.
    struct nlmsghdr overlong[2] = {noop_request(406), noop_request(407)};
    overlong[1].nlmsg_len = 64;
    n = send(fd, overlong, sizeof(overlong), 0);
    CHECK(n == (ssize_t) sizeof(overlong), "send with an overlong last message succeeds (n=%zd)", n);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 406, 0) && recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
            "only the complete message before the overlong one is answered");

    // An unaligned message length: the next message starts at the aligned offset.
    char unaligned[40];
    memset(unaligned, 0, sizeof(unaligned));
    h = noop_request(408);
    h.nlmsg_len = sizeof(h) + 1;
    memcpy(unaligned, &h, sizeof(h));
    h = noop_request(409);
    memcpy(unaligned + 20, &h, sizeof(h));
    send(fd, unaligned, 36, 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    first = is_error_dgram(buf, n, 408, 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    second = is_error_dgram(buf, n, 409, 0);
    CHECK(first && second, "messages are walked at NLMSG_ALIGN offsets");
    close(fd);
}

static void test_control_and_errors(void) {
    char buf[8192];
    int fd = nl_socket();
    ssize_t n;

    // Control messages and non-requests are only acknowledged.
    struct nlmsghdr h = noop_request(501);
    h.nlmsg_flags = NLM_F_REQUEST;
    send(fd, &h, sizeof(h), 0);
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "NLMSG_NOOP without NLM_F_ACK gets no reply");
    send_noop(fd, 502);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 502, 0), "NLMSG_NOOP with NLM_F_ACK is acknowledged with error 0");
    struct dump_req d = dump_request(RTM_GETLINK, NLM_F_ACK, 503);
    d.h.nlmsg_flags &= ~NLM_F_REQUEST;
    send(fd, &d, d.h.nlmsg_len, 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 503, 0) && recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
            "a message without NLM_F_REQUEST is acknowledged, not processed");

    // An error echoes the whole request; an ACK echoes only its header.
    struct { struct nlmsghdr h; uint32_t payload; } bad;
    memset(&bad, 0, sizeof(bad));
    bad.h.nlmsg_len = sizeof(bad);
    bad.h.nlmsg_type = 0x7f;
    bad.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    bad.h.nlmsg_seq = 504;
    bad.payload = 0x5a5a5a5a;
    send(fd, &bad, sizeof(bad), 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    const struct nlmsgerr *e = as_error(buf, n);
    CHECK(e != NULL && e->error == -EOPNOTSUPP &&
            n == (ssize_t) NLMSG_LENGTH(sizeof(int) + sizeof(bad)) &&
            memcmp(&e->msg, &bad, sizeof(bad)) == 0,
            "unsupported type gets one -EOPNOTSUPP error echoing the full request (n=%zd)", n);
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "a failed request is not also acknowledged");

    // Zero-length sends fail with ENODATA, as on Linux.
    errno = 0;
    n = send(fd, buf, 0, 0);
    CHECK(n == -1 && errno == ENODATA, "zero-length send fails with ENODATA (errno=%d)", errno);
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    errno = 0;
    n = sendmsg(fd, &m, 0);
    CHECK(n == -1 && errno == ENODATA, "sendmsg without iovecs fails with ENODATA (errno=%d)", errno);

    // recvmsg without iovecs consumes the next datagram and reports truncation.
    send_noop(fd, 505);
    memset(&m, 0, sizeof(m));
    n = recvmsg(fd, &m, MSG_DONTWAIT);
    CHECK(n == 0 && (m.msg_flags & MSG_TRUNC) && !readable(fd),
            "recvmsg without iovecs returns 0, sets MSG_TRUNC and consumes (n=%zd)", n);
    close(fd);
}

static void on_alarm(int sig) {
    (void) sig;
}

static void test_blocking_and_port_id(int expect_blocking) {
    char buf[256];
    int fd = nl_socket();

    ssize_t n;
    if (expect_blocking) {
        // Native Linux: a blocking receive waits for data; a signal interrupts it.
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_alarm;
        sigaction(SIGALRM, &sa, NULL);
        alarm(1);
        errno = 0;
        n = recv(fd, buf, sizeof(buf), 0);
        int saved = errno;
        alarm(0);
        CHECK(n == -1 && saved == EINTR, "blocking recv on an idle socket waits until interrupted (errno=%d)", saved);
    } else {
        // Preserve the existing guest behavior until descriptor lifetime is safe.
        errno = 0;
        n = recv(fd, buf, sizeof(buf), 0);
        CHECK(n == -1 && errno == EAGAIN, "guest empty receive returns EAGAIN (errno=%d)", errno);
    }

    // An unbound socket reports port ID 0, then autobinds to the process
    // ID on its first send, and replies are addressed to that port.
    struct sockaddr_nl a;
    socklen_t len = sizeof(a);
    memset(&a, 0, sizeof(a));
    getsockname(fd, (struct sockaddr *) &a, &len);
    CHECK(a.nl_pid == 0, "unbound socket reports port ID 0 (got %u)", a.nl_pid);
    send_noop(fd, 601);
    len = sizeof(a);
    getsockname(fd, (struct sockaddr *) &a, &len);
    CHECK(a.nl_pid == (unsigned) getpid(), "first send autobinds to the process ID (got %u)", a.nl_pid);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(n > 0 && ((struct nlmsghdr *) buf)->nlmsg_pid == a.nl_pid,
            "reply nlmsg_pid matches the bound port ID");
    close(fd);
}

static void test_dumps(void) {
    static char buf[65536];
    int fd = nl_socket();
    ssize_t n;

    // A dump is a series of multipart datagrams ending with a datagram that
    // holds only NLMSG_DONE.
    struct dump_req d = dump_request(RTM_GETLINK, 0, 701);
    send(fd, &d, d.h.nlmsg_len, 0);
    int dgrams = 0, data = 0, done = 0, bad = 0, done_alone = 0;
    while (!done && dgrams < 1000) {
        n = recv_dgram(fd, buf, sizeof(buf));
        if (n <= 0)
            break;
        dgrams++;
        int msgs = 0;
        size_t pos = 0;
        for (struct nlmsghdr *h; (h = next_msg(buf, n, &pos)) != NULL;) {
            msgs++;
            if (h->nlmsg_seq != 701)
                bad++;
            if (h->nlmsg_type == NLMSG_DONE)
                done = msgs;
            else if (h->nlmsg_type == RTM_NEWLINK && (h->nlmsg_flags & NLM_F_MULTI))
                data++;
            else
                bad++;
        }
        done_alone = done == 1 && msgs == 1;
    }
    CHECK(data > 0 && done && done_alone && !bad,
            "link dump: %d datagrams, %d NEWLINK, NLMSG_DONE alone in the last datagram", dgrams, data);
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "nothing follows NLMSG_DONE");

    // A dump flagged NLM_F_ACK is not acknowledged.
    d = dump_request(RTM_GETADDR, NLM_F_ACK, 702);
    send(fd, &d, d.h.nlmsg_len, 0);
    int acks = 0;
    done = 0;
    for (int i = 0; i < 100 && (n = recv_dgram(fd, buf, sizeof(buf))) > 0; i++) {
        size_t pos = 0;
        for (struct nlmsghdr *h; (h = next_msg(buf, n, &pos)) != NULL;) {
            if (h->nlmsg_type == NLMSG_ERROR)
                acks++;
            if (h->nlmsg_type == NLMSG_DONE)
                done++;
        }
    }
    CHECK(done == 1 && acks == 0, "dump with NLM_F_ACK ends with NLMSG_DONE and no ACK");

    // Requests sent during a dump are answered before its NLMSG_DONE, and a
    // second dump started before the first finished fails with -EBUSY.
    char batch[2 * sizeof(struct dump_req) + sizeof(struct nlmsghdr)];
    size_t off = 0;
    d = dump_request(RTM_GETADDR, 0, 703);
    memcpy(batch + off, &d, NLMSG_ALIGN(d.h.nlmsg_len));
    off += NLMSG_ALIGN(d.h.nlmsg_len);
    struct nlmsghdr noop = noop_request(704);
    memcpy(batch + off, &noop, sizeof(noop));
    off += sizeof(noop);
    d = dump_request(RTM_GETADDR, 0, 705);
    memcpy(batch + off, &d, NLMSG_ALIGN(d.h.nlmsg_len));
    off += NLMSG_ALIGN(d.h.nlmsg_len);
    send(fd, batch, off, 0);
    int order = 0, step = 0, busy = 0;
    done = 0;
    for (int i = 0; i < 100 && (n = recv_dgram(fd, buf, sizeof(buf))) > 0; i++) {
        size_t pos = 0;
        for (struct nlmsghdr *h; (h = next_msg(buf, n, &pos)) != NULL;) {
            if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_seq == 704) {
                if (step == 0)
                    step = 1;
            } else if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_seq == 705) {
                busy = ((struct nlmsgerr *) NLMSG_DATA(h))->error == -EBUSY;
                if (step == 1)
                    step = 2;
            } else if (h->nlmsg_type == NLMSG_DONE) {
                done++;
                order = step == 2 && h->nlmsg_seq == 703;
            }
        }
    }
    CHECK(busy && done == 1 && order,
            "ACK and -EBUSY for requests sent during a dump arrive before its NLMSG_DONE");
    close(fd);
}

// Native Linux receive capacity varies with rmem_default and skb accounting.
// Use a known small native receive budget, while testing the guest's own
// fixed default budget without changing its socket options.
static int configure_overrun_socket(int fd, int native_linux) {
    if (!native_linux)
        return 1;
    int budget = 32768;
    int rc = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &budget, sizeof(budget));
    CHECK(rc == 0, "native receive budget configured (rc=%d)", rc);
    return rc == 0;
}

static void test_overrun(int native_linux) {
    char buf[256];
    int fd = nl_socket();

    if (!configure_overrun_socket(fd, native_linux)) {
        close(fd);
        return;
    }

    // Unread replies beyond the receive budget are dropped and the overrun is
    // reported once, as ENOBUFS, before the queued replies.
    for (unsigned i = 0; i < 2000; i++)
        send_noop(fd, 800 + i);
    ssize_t n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(n == -ENOBUFS, "first receive after an overrun reports ENOBUFS (n=%zd)", n);
    int got = 0;
    int ordered = 1;
    while ((n = recv_dgram(fd, buf, sizeof(buf))) > 0) {
        if (!is_error_dgram(buf, n, 800u + (unsigned) got, 0))
            ordered = 0;
        got++;
    }
    int capacity_ok = native_linux ? (got > 0 && got < 2000)
                                   : (got >= 128 && got <= 512);
    CHECK(capacity_ok && ordered && n == -EAGAIN,
            "the oldest replies are kept in order and the rest dropped (kept %d)", got);
    close(fd);
}

static void test_pending_socket_error(int native_linux) {
    int fd = nl_socket();
    char buf[256];
    if (!configure_overrun_socket(fd, native_linux)) {
        close(fd);
        return;
    }
    for (unsigned i = 0; i < 2000; i++)
        send_noop(fd, 3000 + i);
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int ready = poll(&p, 1, 0);
    CHECK(ready == 1 && (p.revents & POLLERR), "receive overrun sets POLLERR");
    int error = -1;
    socklen_t len = sizeof(error);
    int rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
    CHECK(rc == 0 && error == ENOBUFS, "SO_ERROR reports pending ENOBUFS (error=%d)", error);
    error = -1;
    len = sizeof(error);
    rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
    CHECK(rc == 0 && error == 0, "SO_ERROR clears the pending error");
    p.revents = 0;
    ready = poll(&p, 1, 0);
    CHECK(ready == 1 && (p.revents & POLLIN) && !(p.revents & POLLERR),
            "poll still reports queued data without the consumed error");
    ssize_t n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 3000, 0), "SO_ERROR leaves the oldest queued reply intact");
    close(fd);
}

// Route point queries cannot describe arbitrary prefixes or a requested
// table/protocol/scope/type. Test the raw guest ABI without depending on
// iproute2's own command-line validation or host network availability.
static void test_route_get_headers(void) {
    int fd = nl_socket();
    char buf[256];
    unsigned seq = 6000;
    for (int family = AF_INET; family <= AF_INET6; family += AF_INET6 - AF_INET) {
        unsigned addr_len = family == AF_INET ? 4 : 16;
        struct {
            struct nlmsghdr h;
            struct rtmsg r;
            struct rtattr a;
            unsigned char dst[16];
        } req;
        memset(&req, 0, sizeof(req));
        req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.r)) + RTA_LENGTH(addr_len);
        req.h.nlmsg_type = RTM_GETROUTE;
        req.h.nlmsg_flags = NLM_F_REQUEST;
        req.r.rtm_family = family;
        req.a.rta_type = RTA_DST;
        req.a.rta_len = RTA_LENGTH(addr_len);
        if (family == AF_INET) {
            req.dst[0] = 127;
            req.dst[3] = 1;
        } else {
            req.dst[15] = 1;
        }
        for (int scenario = 0; scenario < 6; scenario++) {
            req.h.nlmsg_seq = ++seq;
            req.r.rtm_dst_len = addr_len * 8;
            req.r.rtm_table = 0;
            req.r.rtm_protocol = 0;
            req.r.rtm_scope = 0;
            req.r.rtm_type = 0;
            switch (scenario) {
            case 0: req.r.rtm_dst_len = addr_len * 8 - 8; break;
            case 1: req.r.rtm_dst_len = 0; break;
            case 2: req.r.rtm_table = RT_TABLE_MAIN; break;
            case 3: req.r.rtm_protocol = RTPROT_STATIC; break;
            case 4: req.r.rtm_scope = RT_SCOPE_LINK; break;
            case 5: req.r.rtm_type = RTN_UNICAST; break;
            }
            ssize_t sent = send(fd, &req, req.h.nlmsg_len, 0);
            ssize_t n = recv_dgram(fd, buf, sizeof(buf));
            CHECK(sent == (ssize_t) req.h.nlmsg_len &&
                    is_error_dgram(buf, n, seq, -EINVAL),
                    "route get family %d invalid header %d returns EINVAL", family, scenario);
        }
    }
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
            "invalid route headers leave no extra replies");
    close(fd);
}

// Exercise the virtual table selection directly, not iproute2's
// userspace filtering. Unknown virtual tables are deliberately empty.
static void test_route_dump_tables(void) {
    static char buf[65536];
    int fd = nl_socket();
    const unsigned tables[] = {RT_TABLE_LOCAL, RT_TABLE_MAIN,
        RT_TABLE_DEFAULT, 1000, RT_TABLE_LOCAL};
    for (unsigned i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        struct {
            struct nlmsghdr h;
            struct rtmsg r;
            struct rtattr a;
            unsigned table;
        } req;
        memset(&req, 0, sizeof(req));
        unsigned seq = 6200 + i;
        req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.r));
        req.h.nlmsg_type = RTM_GETROUTE;
        req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.h.nlmsg_seq = seq;
        req.r.rtm_family = AF_INET;
        if (i == 0) {
            req.r.rtm_table = RT_TABLE_LOCAL;
        } else {
            // Extended table IDs and ordinary iproute2 RTA_TABLE requests.
            req.a.rta_len = RTA_LENGTH(sizeof(req.table));
            req.a.rta_type = RTA_TABLE;
            req.table = tables[i];
            req.h.nlmsg_len += RTA_LENGTH(sizeof(req.table));
        }
        ssize_t sent = send(fd, &req, req.h.nlmsg_len, 0);
        int done = 0, bad = 0, routes = 0;
        for (int j = 0; j < 1000 && !done; j++) {
            ssize_t n = recv_dgram(fd, buf, sizeof(buf));
            if (n <= 0)
                break;
            size_t pos = 0;
            for (struct nlmsghdr *h; (h = next_msg(buf, n, &pos)) != NULL;) {
                if (h->nlmsg_seq != seq || !(h->nlmsg_flags & NLM_F_MULTI))
                    bad++;
                if (h->nlmsg_type == NLMSG_DONE) {
                    done++;
                } else if (h->nlmsg_type == RTM_NEWROUTE &&
                        h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
                    struct rtmsg *r = NLMSG_DATA(h);
                    routes++;
                    if (r->rtm_family != AF_INET || r->rtm_table != tables[i])
                        bad++;
                } else {
                    bad++;
                }
            }
        }
        int count_ok = tables[i] == RT_TABLE_LOCAL ? routes > 0 :
            tables[i] == RT_TABLE_MAIN ? 1 : routes == 0;
        CHECK(sent == (ssize_t) req.h.nlmsg_len && done == 1 && !bad &&
                count_ok && recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
                "route dump table %u (%s): %d matching routes, clean completion",
                tables[i], i == 0 ? "header" : "attribute", routes);
    }
    close(fd);
}

// Direct route dump selectors: verify filtering in the kernel-style reply,
// rather than relying on iproute2 to discard mismatches.
static void test_route_dump_selectors(void) {
    static char buf[65536];
    int fd = nl_socket();
    unsigned lo = if_nametoindex("lo");
    if (!lo)
        lo = if_nametoindex("lo0");
    CHECK(lo != 0, "resolve loopback interface index");
    const struct {
        unsigned table, protocol, type, oif;
        int expected; // -1: empty or populated, 0: empty, 1: populated, 2: ENODEV
    } cases[] = {
        {RT_TABLE_LOCAL, RTPROT_KERNEL, 0, 0, 1},
        {RT_TABLE_LOCAL, RTPROT_BOOT, 0, 0, 0},
        {RT_TABLE_LOCAL, 0, RTN_LOCAL, 0, 1},
        {RT_TABLE_LOCAL, 0, RTN_UNICAST, 0, 0},
        {RT_TABLE_LOCAL, RTPROT_KERNEL, RTN_LOCAL, lo, 1},
        {RT_TABLE_MAIN, 0, 0, lo, 0},
        {RT_TABLE_MAIN, 0, 0, UINT32_MAX, 2},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct {
            struct nlmsghdr h;
            struct rtmsg r;
            struct rtattr a;
            uint32_t oif;
        } req = {0};
        unsigned seq = 6300 + i;
        req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.r));
        req.h.nlmsg_type = RTM_GETROUTE;
        req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.h.nlmsg_seq = seq;
        req.r.rtm_family = AF_INET;
        req.r.rtm_table = cases[i].table;
        req.r.rtm_protocol = cases[i].protocol;
        req.r.rtm_type = cases[i].type;
        if (cases[i].oif) {
            req.a.rta_type = RTA_OIF;
            req.a.rta_len = RTA_LENGTH(sizeof(req.oif));
            req.oif = cases[i].oif;
            req.h.nlmsg_len += RTA_LENGTH(sizeof(req.oif));
        }
        ssize_t sent = send(fd, &req, req.h.nlmsg_len, 0);
        if (cases[i].expected == 2) {
            ssize_t n = recv_dgram(fd, buf, sizeof(buf));
            CHECK(sent == (ssize_t) req.h.nlmsg_len &&
                    is_error_dgram(buf, n, seq, -ENODEV) &&
                    recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
                    "invalid route dump interface returns ENODEV");
            continue;
        }
        int done = 0, bad = 0, routes = 0;
        for (int j = 0; j < 1000 && !done; j++) {
            ssize_t n = recv_dgram(fd, buf, sizeof(buf));
            if (n <= 0)
                break;
            size_t pos = 0;
            for (struct nlmsghdr *h; (h = next_msg(buf, n, &pos)) != NULL;) {
                if (h->nlmsg_seq != seq || !(h->nlmsg_flags & NLM_F_MULTI))
                    bad++;
                if (h->nlmsg_type == NLMSG_DONE) {
                    done++;
                } else if (h->nlmsg_type == RTM_NEWROUTE &&
                        h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
                    struct rtmsg *r = NLMSG_DATA(h);
                    routes++;
                    if (r->rtm_family != AF_INET || r->rtm_table != cases[i].table ||
                            (cases[i].protocol && r->rtm_protocol != cases[i].protocol) ||
                            (cases[i].type && r->rtm_type != cases[i].type))
                        bad++;
                    if (cases[i].oif) {
                        int rem = RTM_PAYLOAD(h);
                        uint32_t actual = 0;
                        for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, rem); a = RTA_NEXT(a, rem)) {
                            if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) == sizeof(actual))
                                memcpy(&actual, RTA_DATA(a), sizeof(actual));
                        }
                        if (actual != cases[i].oif)
                            bad++;
                    }
                } else {
                    bad++;
                }
            }
        }
        int count_ok = cases[i].expected == 0 ? routes == 0 : routes > 0;
        CHECK(sent == (ssize_t) req.h.nlmsg_len && done == 1 && !bad &&
                count_ok && recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
                "route dump selector %u: %d matching routes, clean completion", i, routes);
    }
    close(fd);
}

// Full route dump headers must not silently ignore unsupported constraints.
static void test_route_dump_headers(void) {
    int fd = nl_socket();
    char buf[4096];
    unsigned seq = 6400;
    for (int family = AF_INET; family <= AF_INET6; family += AF_INET6 - AF_INET) {
        for (int scenario = 0; scenario < 9; scenario++) {
            struct {
                struct nlmsghdr h;
                struct rtmsg r;
                struct rtattr a;
                uint32_t value;
            } req = {0};
            req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.r));
            req.h.nlmsg_type = RTM_GETROUTE;
            req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
            req.h.nlmsg_seq = ++seq;
            req.r.rtm_family = family;
            switch (scenario) {
            case 0: req.r.rtm_dst_len = 1; break;
            case 1: req.r.rtm_src_len = 1; break;
            case 2: req.r.rtm_tos = 16; break;
            case 3: req.r.rtm_scope = RT_SCOPE_LINK; break;
            case 4: req.r.rtm_flags = 0x80000000u; break;
            case 5:
                req.a.rta_type = RTA_PRIORITY;
                req.a.rta_len = RTA_LENGTH(sizeof(req.value));
                req.h.nlmsg_len += req.a.rta_len;
                break;
            case 6: req.r.rtm_flags = RTM_F_CLONED; break;
            case 7: req.r.rtm_flags = RTM_F_PREFIX; break;
            case 8: req.r.rtm_flags = RTM_F_CLONED | RTM_F_PREFIX; break;
            }
            ssize_t sent = send(fd, &req, req.h.nlmsg_len, 0);
            ssize_t n = recv_dgram(fd, buf, sizeof(buf));
            int ok;
            if (scenario < 6) {
                ok = is_error_dgram(buf, n, seq, -EINVAL);
            } else {
                size_t pos = 0;
                struct nlmsghdr *h = n > 0 ? next_msg(buf, n, &pos) : NULL;
                int status = -1;
                if (h && h->nlmsg_len >= NLMSG_LENGTH(sizeof(status)))
                    memcpy(&status, NLMSG_DATA(h), sizeof(status));
                ok = h && h->nlmsg_type == NLMSG_DONE &&
                    h->nlmsg_seq == seq && (h->nlmsg_flags & NLM_F_MULTI) &&
                    status == 0 && next_msg(buf, n, &pos) == NULL;
            }
            CHECK(sent == (ssize_t) req.h.nlmsg_len && ok &&
                    recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN,
                    "route dump family %d header/attribute scenario %d", family, scenario);
        }
    }
    close(fd);
}

// RTM_GETLINK without NLM_F_DUMP, as Linux rtnl_getlink() answers it.
struct link_req {
    struct nlmsghdr h;
    struct ifinfomsg i;
    char attrs[64];
};

static size_t link_request(struct link_req *r, unsigned seq, int flags,
        int index, const char *name, size_t name_len) {
    memset(r, 0, sizeof(*r));
    r->h.nlmsg_type = RTM_GETLINK;
    r->h.nlmsg_flags = NLM_F_REQUEST | flags;
    r->h.nlmsg_seq = seq;
    r->i.ifi_index = index;
    size_t len = NLMSG_LENGTH(sizeof(r->i));
    if (name != NULL) {
        struct rtattr *a = (void *) ((char *) r + NLMSG_ALIGN(len));
        a->rta_type = IFLA_IFNAME;
        a->rta_len = RTA_LENGTH(name_len);
        memcpy(RTA_DATA(a), name, name_len);
        len = NLMSG_ALIGN(len) + RTA_ALIGN(a->rta_len);
    }
    r->h.nlmsg_len = len;
    return len;
}

static void send_len(int fd, const void *req, size_t len) {
    if (send(fd, req, len, 0) != (ssize_t) len) {
        perror("send");
        _exit(2);
    }
}

// Finds the index and name of the first link a dump reports.
static int first_link(int fd, char *name, size_t name_size) {
    struct dump_req r = dump_request(RTM_GETLINK, 0, 900);
    send_len(fd, &r, r.h.nlmsg_len);
    static char buf[65536];
    int index = 0;
    for (;;) {
        ssize_t n = recv_dgram(fd, buf, sizeof(buf));
        if (n <= 0)
            break;
        size_t off = 0;
        struct nlmsghdr *h;
        int done = 0;
        while ((h = next_msg(buf, n, &off)) != NULL) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
                done = 1;
            if (h->nlmsg_type != RTM_NEWLINK || index != 0)
                continue;
            struct ifinfomsg *i = NLMSG_DATA(h);
            int al = (int) h->nlmsg_len - (int) NLMSG_LENGTH(sizeof(*i));
            for (struct rtattr *a = IFLA_RTA(i); RTA_OK(a, al); a = RTA_NEXT(a, al)) {
                if (a->rta_type == IFLA_IFNAME) {
                    snprintf(name, name_size, "%s", (char *) RTA_DATA(a));
                    index = i->ifi_index;
                }
            }
        }
        if (done)
            break;
    }
    return index;
}

// One datagram holding exactly one non-multipart RTM_NEWLINK for `index`.
static int is_single_link(const char *buf, ssize_t n, unsigned seq, int index) {
    const struct nlmsghdr *h = (const void *) buf;
    if (n < (ssize_t) NLMSG_LENGTH(sizeof(struct ifinfomsg)) ||
            h->nlmsg_type != RTM_NEWLINK || h->nlmsg_seq != seq ||
            h->nlmsg_flags != 0 || NLMSG_ALIGN(h->nlmsg_len) < (size_t) n)
        return 0;
    const struct ifinfomsg *i = NLMSG_DATA(h);
    return i->ifi_index == index;
}

static void expect_error(int fd, const void *req, size_t len, unsigned seq,
        int error, const char *what) {
    char buf[512];
    send_len(fd, req, len);
    ssize_t n = recv_dgram(fd, buf, sizeof(buf));
    const struct nlmsgerr *e = as_error(buf, n);
    CHECK(is_error_dgram(buf, n, seq, error) && e->msg.nlmsg_len == len,
            "%s: NLMSG_ERROR %d echoing the request (got n=%zd error=%d)",
            what, error, n, e != NULL ? e->error : 0);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(n == -EAGAIN, "%s: nothing else is queued (got %zd)", what, n);
}

static void test_getlink_doit(void) {
    int fd = nl_socket();
    char name[IFNAMSIZ] = "";
    int index = first_link(fd, name, sizeof(name));
    CHECK(index > 0 && name[0] != '\0', "a link dump reports a first link (%d %s)", index, name);
    if (index <= 0) {
        close(fd);
        return;
    }
    static char buf[65536];
    struct link_req r;
    ssize_t n;

    size_t len = link_request(&r, 910, 0, index, NULL, 0);
    send_len(fd, &r, len);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_single_link(buf, n, 910, index), "GETLINK by index: one RTM_NEWLINK without NLM_F_MULTI");
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(n == -EAGAIN, "GETLINK by index: no NLMSG_DONE follows (got %zd)", n);

    len = link_request(&r, 911, NLM_F_ACK, index, NULL, 0);
    send_len(fd, &r, len);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_single_link(buf, n, 911, index), "GETLINK by index + NLM_F_ACK: the link first");
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 911, 0) && n == REPLY_LEN, "GETLINK + NLM_F_ACK: then its own ACK datagram");
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "GETLINK + NLM_F_ACK: nothing else");

    len = link_request(&r, 912, 0, 0, name, strlen(name) + 1);
    send_len(fd, &r, len);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_single_link(buf, n, 912, index), "GETLINK by IFLA_IFNAME %s", name);
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "GETLINK by name: nothing else");

    len = link_request(&r, 913, 0, 0, name, strlen(name));
    send_len(fd, &r, len);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_single_link(buf, n, 913, index), "GETLINK by IFLA_IFNAME without a trailing NUL");

    len = link_request(&r, 914, 0, index, "nosuch0", 8);
    send_len(fd, &r, len);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_single_link(buf, n, 914, index), "GETLINK: a positive ifi_index takes precedence over IFLA_IFNAME");

    len = link_request(&r, 915, 0, 0x7ffffff0, NULL, 0);
    expect_error(fd, &r, len, 915, -ENODEV, "GETLINK unknown index");
    len = link_request(&r, 916, NLM_F_ACK, 0, "nosuch0", 8);
    expect_error(fd, &r, len, 916, -ENODEV, "GETLINK unknown name + NLM_F_ACK");
    len = link_request(&r, 917, 0, 0x7ffffff0, name, strlen(name) + 1);
    expect_error(fd, &r, len, 917, -ENODEV, "GETLINK unknown index with a valid name");
    len = link_request(&r, 918, 0, 0, NULL, 0);
    expect_error(fd, &r, len, 918, -EINVAL, "GETLINK without index or name");
    len = link_request(&r, 919, 0, -1, NULL, 0);
    expect_error(fd, &r, len, 919, -EINVAL, "GETLINK with a negative index");
    len = link_request(&r, 920, 0, 0, "abcdefghijklmnop", 16);
    expect_error(fd, &r, len, 920, -ERANGE, "GETLINK with a 16-byte name");
    len = link_request(&r, 921, 0, 0, "", 0);
    expect_error(fd, &r, len, 921, -ERANGE, "GETLINK with an empty IFLA_IFNAME");
    len = link_request(&r, 922, 0, 0, "abcdefghijklmno", 16);
    expect_error(fd, &r, len, 922, -ENODEV, "GETLINK with a 15-byte unknown name");
    len = link_request(&r, 923, 0, index, NULL, 0);
    r.h.nlmsg_len = len = NLMSG_HDRLEN + 8;
    expect_error(fd, &r, len, 923, -EINVAL, "GETLINK with a short ifinfomsg");

    // rtnetlink ignores a message without a payload byte, dumps included.
    len = link_request(&r, 924, 0, 0, NULL, 0);
    r.h.nlmsg_len = len = NLMSG_HDRLEN;
    send_len(fd, &r, len);
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "header-only GETLINK gets no reply");
    r.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    send_len(fd, &r, len);
    CHECK(recv_dgram(fd, buf, sizeof(buf)) == -EAGAIN, "header-only GETLINK dump gets no reply");
    r.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    send_len(fd, &r, len);
    n = recv_dgram(fd, buf, sizeof(buf));
    CHECK(is_error_dgram(buf, n, 924, 0) && n == REPLY_LEN, "header-only GETLINK + NLM_F_ACK is only acknowledged");
    close(fd);
}

static unsigned port_of(int fd) {
    struct sockaddr_nl a;
    socklen_t len = sizeof(a);
    memset(&a, 0, sizeof(a));
    if (getsockname(fd, (struct sockaddr *) &a, &len) < 0)
        return 0xffffffffu;
    return a.nl_pid;
}

static int bind_port(int fd, unsigned pid) {
    struct sockaddr_nl a;
    memset(&a, 0, sizeof(a));
    a.nl_family = AF_NETLINK;
    a.nl_pid = pid;
    return bind(fd, (struct sockaddr *) &a, sizeof(a)) == 0 ? 0 : -errno;
}

static void test_port_ids(void) {
    char buf[256];
    unsigned pid = (unsigned) getpid();
    // An arbitrary positive port ID no process is likely to own.
    unsigned port = 0x6e6c0000u | (pid & 0xffffu);

    int a = nl_socket(), b = nl_socket();
    send_noop(a, 1001);
    send_noop(b, 1002);
    CHECK(port_of(a) == pid, "first socket autobinds to the process ID (got %u)", port_of(a));
    CHECK((int) port_of(b) <= -4097, "second socket autobinds to a negative port ID (got %d)", (int) port_of(b));
    ssize_t n = recv_dgram(b, buf, sizeof(buf));
    CHECK(n > 0 && ((struct nlmsghdr *) buf)->nlmsg_pid == port_of(b), "replies are addressed to the negative port ID");
    recv_dgram(a, buf, sizeof(buf));
    int c = nl_socket();
    CHECK(bind_port(c, pid) == -EADDRINUSE, "bind to an autobound port ID is EADDRINUSE");
    CHECK(bind_port(c, port_of(b)) == -EADDRINUSE, "bind to a negative autobound port ID is EADDRINUSE");
    CHECK(bind_port(c, 0) == 0 && (int) port_of(c) <= -4097, "bind(0) while the process ID is taken autobinds negative (got %d)", (int) port_of(c));
    int d = dup(b);
    CHECK(port_of(d) == port_of(b), "dup shares the port ID");
    close(d);
    close(a);
    close(b);
    close(c);

    a = nl_socket();
    b = nl_socket();
    CHECK(bind_port(a, port) == 0 && port_of(a) == port, "explicit bind to a free port ID");
    CHECK(bind_port(b, port) == -EADDRINUSE, "explicit bind to a used port ID is EADDRINUSE");
    CHECK(bind_port(a, port + 1) == -EINVAL, "rebinding to another port ID is EINVAL");
    CHECK(bind_port(a, 0) == -EINVAL, "rebinding a bound socket to 0 is EINVAL");
    CHECK(bind_port(a, port) == 0, "rebinding to the same port ID succeeds");
    send_noop(a, 1003);
    CHECK(port_of(a) == port, "sending does not change an explicit port ID");
    recv_dgram(a, buf, sizeof(buf));
    int diag = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    CHECK(diag >= 0 && bind_port(diag, port) == 0, "NETLINK_SOCK_DIAG has its own port ID namespace");
    if (diag >= 0)
        close(diag);
    close(a);
    CHECK(bind_port(b, port) == 0, "close releases the port ID");
    close(b);

    a = nl_socket();
    struct sockaddr_nl to;
    memset(&to, 0, sizeof(to));
    to.nl_family = AF_NETLINK;
    CHECK(connect(a, (struct sockaddr *) &to, sizeof(to)) == 0 && port_of(a) == pid, "connect autobinds (got %u)", port_of(a));
    struct sockaddr unspec;
    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    CHECK(connect(a, &unspec, sizeof(unspec)) == 0 && port_of(a) == pid, "connect(AF_UNSPEC) keeps the port ID");

    pid_t child = fork();
    if (child == 0) {
        int x = nl_socket();
        send_noop(x, 1004);
        int ok = port_of(a) == pid && port_of(x) == (unsigned) getpid();
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "fork: the child shares the port ID; its new socket gets the child's process ID");
    close(a);
}

int main(int argc, char **argv) {
    int expect_blocking = 1;
    if (argc == 2 && strcmp(argv[1], "--ish-nonblocking") == 0)
        expect_blocking = 0;
    else if (argc != 1)
        return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    test_iov_limit();
    test_iov_lengths();
    test_peek_and_truncation();
    test_read_write_and_dup();
    test_batching_and_queueing();
    test_control_and_errors();
    test_blocking_and_port_id(expect_blocking);
    test_dumps();
    test_getlink_doit();
    test_port_ids();
    test_overrun(expect_blocking);
    test_pending_socket_error(expect_blocking);
    if (!expect_blocking) {
        test_route_get_headers();
        test_route_dump_tables();
        test_route_dump_selectors();
        test_route_dump_headers();
    }
    if (failures != 0) {
        printf("FAIL: %d netlink transport check(s) failed\n", failures);
        return 1;
    }
    printf("PASS: netlink transport checks\n");
    return 0;
}
