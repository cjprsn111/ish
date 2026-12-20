# CJ-Netlink transport and memory-safety audit (Claude, Assignment 1)

- Branch: `CJ-Netlink-claude`
- Audited base: `54726405` (`CJ-Netlink-claude`), application code identical to
  validated stable `a146a5075da9ef8fe31dd9df0744d41726d1d543` (`CJ-Netlink`).
- Scope: the virtual `AF_NETLINK` transport in `fs/sock.c` (`NETLINK_ROUTE`,
  `NETLINK_SOCK_DIAG`), its socket ABI definitions in `fs/sock.h`/`fs/fd.h`,
  descriptor lifecycle and syscall glue. Route-policy selectors and
  address/route fidelity were deliberately left alone (ChatGPT's area).
- Method: source reading, plus one static i386 probe binary run on the
  Linux host kernel (reference) and inside iSH. That gives a like-for-like ABI
  comparison. iSH ran in release, GCC ASan+UBSan and clang ASan+UBSan builds.

Line numbers refer to `fs/sock.c` after this branch's fixes.

## Request/response path (trace)

| Step | Entry point | Netlink handling |
| --- | --- | --- |
| create | `sys_socket` | `AF_NETLINK` with `NETLINK_ROUTE`/`NETLINK_SOCK_DIAG`, `SOCK_RAW`/`SOCK_DGRAM` -> `sock_fd_create(-1, ...)`; no host socket (`real_fd = -1`). |
| bind | `sys_bind` (1557) | Stores `netlink_pid` (0 -> `current->pid`) and groups. |
| getsockname | `sys_getsockname` (1734) | Returns `netlink_pid`, or `current->pid` if unbound. |
| write | `sock_write` -> `netlink_handle_request` | Host buffer supplied by generic `sys_write`. |
| sendto | `sys_sendto` (1867) | Copies <= 1 MiB guest buffer, destination address ignored. |
| sendmsg | `sys_sendmsg` (2208) | Gathers all iovecs (total <= 1 MiB) into one host buffer. |
| build | `netlink_handle_request` (1087) | Parses **only the first** `nlmsghdr`; builds a reply in a growable `netlink_builder`; `netlink_commit_response` (170) stamps `nlmsg_pid` and **replaces** the single pending reply. |
| read | `sock_read` -> `netlink_take_response` (1224) | Copies and consumes. |
| recvfrom | `sys_recvfrom` (1915) | Copies, honours `MSG_PEEK`/`MSG_TRUNC`, writes `sockaddr_nl{pid=0}`. |
| recvmsg | `sys_recvmsg` (2389) | Scatters across iovecs, sets `MSG_TRUNC` in `msg_flags`. |
| poll | `sock_poll` (2623) | Always `POLLOUT`; `POLLIN` when a reply is pending. |
| close | `sock_close` (2891) | Frees the pending reply; runs only when the last reference to `struct fd` goes away (dup/fork share the same `struct fd`). |

`NETLINK_SOCK_DIAG` takes the same path and always answers with
`NLMSG_ERROR(-EOPNOTSUPP)`, so `ss` falls back to procfs.

## Reference comparison (Linux host vs. iSH, same i386 binary)

| Case | Linux 6.18 | iSH before | iSH after this branch |
| --- | --- | --- | --- |
| `sendmsg`/`recvmsg` with 1025 iovecs | `EMSGSIZE` | accepted | `EMSGSIZE` (fixed, F2) |
| Two threads sharing one socket | safe | ASan heap-use-after-free / double free | clean (fixed, F1) |
| Dump split across datagrams | 3 datagrams for `RTM_GETLINK` | whole dump in 1 datagram | unchanged (F3) |
| Two `NLMSG_NOOP|NLM_F_ACK` in one `send` | two ACKs | one reply, for seq 1 only | unchanged (F4) |
| Two requests sent before reading | both replies queued | first reply silently replaced | unchanged (F5) |
| `NLMSG_NOOP|NLM_F_ACK` | ACK (error 0) | `-EOPNOTSUPP` | unchanged (F6) |
| 4-byte send / `nlmsg_len > len` send | accepted, silently ignored | `EINVAL` | unchanged (F7) |
| Zero-length send | `ENODATA` | `EINVAL` | unchanged (F7) |
| Blocking `recv` with nothing queued | blocks (`EINTR` on signal) | `EAGAIN` immediately | unchanged (F8) |
| Unbound socket shared across fork: reply `nlmsg_pid` vs `getsockname` | match (autobind) | mismatch | unchanged (F9) |
| `MSG_PEEK`, `MSG_PEEK|MSG_TRUNC` sizing, short-buffer truncation, `read`/`write`, dup-then-close | as reference | same | same |

## Confirmed findings (prioritized)

### F1 — High — Unsynchronized shared reply buffer: host use-after-free / double free (FIXED)

- **Where:** `netlink_commit_response`, `netlink_clear_response`,
  `netlink_take_response`, `sys_recvfrom`, `sys_recvmsg`, `sock_poll`.
- **Problem:** the pending reply (`netlink_response`, `_len`, `_pending`) lives
  in `struct fd`. Every descriptor that refers to the socket shares it: guest
  threads, `dup`, and `fork` (all guest processes share one host process).
  The send path freed and replaced the buffer, and the receive paths read and
  freed it, without any lock. One path could copy from or free a buffer that
  another had just freed.
- **Reproduction (high level):** two guest threads use one `NETLINK_ROUTE`
  socket at the same time, one sending requests and one receiving replies,
  under an ASan build of iSH. The trigger program is
  `tests/netlink_concurrency.c`, published at the repository owner's request
  once the fix was integrated; its header has the build and run commands.
- **Expected:** no host memory errors (Linux serializes via the socket queue).
- **Actual (base):** ASan `heap-use-after-free` in `sys_recvfrom` and
  `attempting double-free` in `netlink_clear_response`, in 3/3 runs.
- **Repair (commit "netlink: serialize access to the pending reply"):** all
  pending-reply state is now guarded by the existing `fd->lock`. Receivers call
  `netlink_snapshot_response()`, which under the lock either detaches the
  datagram (normal receive) or copies the requested prefix (`MSG_PEEK`). Guest
  memory is copied only after the lock is released, so no new lock ordering
  with the memory lock is introduced. `poll` and the zero-iovec `recvmsg` check
  use `netlink_has_response()`.
- **Behaviour note:** a non-peek receive that faults while copying to the guest
  now discards the datagram, as Linux does (`skb_free_datagram` runs whether
  or not the copy fails). Previously the datagram was kept.
- **Coverage:** with the fix, `tests/netlink_concurrency.c` is clean in 6/6
  GCC-ASan and 3/3 clang-ASan runs; the base fails 3/3. `tests/netlink_transport.c`
  covers the peek/truncate/scatter/read/dup paths touched by the refactor.

### F2 — High — Guest-controlled iovec count sizes host stack arrays (FIXED)

- **Where:** `sys_sendmsg`, `sys_recvmsg`, both the Netlink branch and the
  generic host-socket path (the latter predates CJ-Netlink).
- **Problem:** `msg_iovlen` from guest memory was used directly as the length
  of variable-length arrays on the host stack, with no upper bound. Linux
  rejects counts above `UIO_MAXIOV` (1024) with `EMSGSIZE` before using them.
- **Reproduction (safe form):** `sendmsg` on a Netlink socket with
  `msg_iovlen = 1025`.
- **Expected:** `-1/EMSGSIZE`, nothing queued. **Actual:** request accepted
  (`16`); `recvmsg` with 1025 iovecs likewise succeeded.
- **Repair (commit "sock: reject msghdr iovec counts above UIO_MAXIOV"):**
  `if (msg_fake.msg_iovlen > UIO_MAXIOV_) return _EMSGSIZE;` right after the
  msghdr is read in both syscalls, before any array is sized from it.
- **Coverage:** `tests/netlink_transport.c` `test_iov_limit` (1025 rejected,
  1024 accepted, rejected `recvmsg` does not consume the reply). Fails 4
  checks on the base and passes on Linux and on the fixed iSH.

### F3 — Medium — Whole multipart dump returned as one unbounded datagram (FIXED, Assignment 2)

- **Where:** `netlink_handle_request` / `netlink_commit_response`.
- **Problem:** Linux delivers dumps as a series of datagrams. Each is sized
  from the receiver's previous buffer size (`max_recvmsg_len`, at least
  `NLMSG_GOODSIZE`), and `NLMSG_DONE` arrives in a later datagram. iSH puts
  every message, including `NLMSG_DONE`, into one datagram. A reader whose
  buffer is smaller than the entire dump loses the tail (`MSG_TRUNC`) and never
  sees `NLMSG_DONE`.
- **Reproduction:** probe `dump_with_buf()`: `RTM_GETLINK` dump drained with a
  fixed buffer. Linux returns 3 datagrams with `NLMSG_DONE` last; iSH returns 1.
- **Impact:** iproute2 sizes its buffer with `MSG_PEEK|MSG_TRUNC`, so it is
  unaffected. BusyBox `ip` receives into a fixed buffer, believed to be 8 KiB,
  so a host with enough interfaces or addresses would get a truncated dump.
  This could not be demonstrated here (the container cannot create interfaces),
  so the user-visible impact is a **hypothesis** (H1).
- **Proposed repair:** at commit time, split the reply into a queue of
  datagrams of whole messages, each at most about 4 KiB, with `NLMSG_DONE` in
  the last one. This changes datagram boundaries seen by every tool, so it needs
  the full BusyBox + iproute2 E2E and should land together with F4/F5.
- **Coverage needed:** guest test draining a dump with 1 KiB/8 KiB buffers and
  asserting `NLMSG_DONE` is reached with no `MSG_TRUNC`.

### F4 — Medium — Only the first message of a batched request is processed (FIXED, Assignment 2)

- **Where:** `netlink_handle_request` (reads one `nlmsghdr`, ignores the rest).
- **Reproduction:** one `send` carrying two `NLMSG_NOOP|NLM_F_ACK` (seq 1, 2).
- **Expected (Linux):** two `NLMSG_ERROR` replies, seq 1 and seq 2.
  **Actual:** one reply, for seq 1.
- **Impact:** `ip -batch`, libmnl batches and `rtnl_talk` users that combine a
  request with an `NLM_F_ACK` probe see missing replies and may wait.
- **Proposed repair:** loop over `NLMSG_OK`/`NLMSG_NEXT` and process each
  message into the same builder. Ignore trailing bytes shorter than a header,
  as `netlink_rcv_skb` does. Requires F5's queue to hold several replies.

### F5 — Medium — A new request silently discards an unread reply (FIXED, Assignment 2)

- **Where:** `netlink_commit_response` (replaces `netlink_response`).
- **Reproduction:** send `NOOP|ACK` seq 11, then seq 12, then read.
- **Expected:** replies for 11 and 12. **Actual:** only 12.
- **Proposed repair:** append to a bounded per-socket queue (Linux drops with
  `ENOBUFS` when `sk_rcvbuf` overflows) rather than replacing. Pairs with F3/F4.

### F6 — Low — `NLMSG_NOOP` (and other control types) answered with `-EOPNOTSUPP` (FIXED, Assignment 2)

- Linux skips message types below `NLMSG_MIN_TYPE` (0x10) and only sends the
  ACK if `NLM_F_ACK` is set. iSH's `default:` case returns `-EOPNOTSUPP`.
  Repair: before the type switch, treat `type < 0x10` as "no reply, ACK if
  requested". This sits in the request dispatcher shared with the route-policy
  work, so it is left for coordination.

### F7 — Low — Malformed or short requests fail the send instead of being dropped (FIXED, Assignment 2)

- Linux `netlink_rcv_skb` silently ignores a trailing fragment shorter than
  `NLMSG_HDRLEN` or a message whose `nlmsg_len` exceeds the remaining bytes, and
  `send` returns the full length. A zero-length send fails with `ENODATA`.
  iSH returns `EINVAL` for all three. No memory-safety impact: lengths are
  validated before use. The 1 MiB send cap is also looser than Linux's
  `sk_sndbuf` (`EMSGSIZE` above about 212 KiB); this is harmless.

### F8 — Low — Blocking receive on an empty socket returns `EAGAIN` (FIXED, Assignment 2)

- Linux blocks (interruptible), and only returns `EAGAIN` for `O_NONBLOCK` or
  `MSG_DONTWAIT`. Replies are synchronous here, so this only affects a program
  that receives before sending, or a second reader. Repair: for blocking
  sockets with nothing pending, wait on `fd->cond` (signalled on commit) or
  return `EAGAIN` only when non-blocking.

### F9 — Low — Unbound socket port ID is the caller's pid, not a stable autobind ID (FIXED, Assignment 2)

- `getsockname` on an unbound socket returns `current->pid` (Linux: 0 until
  autobind), and replies are stamped with the *sender's* pid. If a forked child
  sends on an inherited unbound socket, the parent's `getsockname` no longer
  matches `nlmsg_pid`. Reproduced with the fork probe above. BusyBox and
  iproute2 bind explicitly (stable), so they are unaffected. Repair: on the
  first send or `getsockname` of an unbound socket, autobind by storing
  `current->pid` into `netlink_pid` (under `fd->lock`).

## Checked and found sound

- Builder arithmetic: `NL_ALIGN`, `netlink_start_msg`, `netlink_add_attr` zero
  padding from the previous end, keep `nlmsg_len` at the aligned attribute end,
  and re-derive `hdr` after `realloc`. Every payload pointer
  (`ifinfomsg`/`ifaddrmsg`/`rtmsg`/`fib_rule_hdr`) is written before the first
  `netlink_add_attr`, so no stale pointer survives a `realloc`.
- Allocation failure: `netlink_reserve` leaves the old buffer intact on
  failure. Every `netlink_start_msg` caller checks `SIZE_MAX`, and error paths
  free the partial builder before building `NLMSG_ERROR`.
- Request validation: `len >= sizeof(nlmsghdr)` and
  `sizeof(nlmsghdr) <= nlmsg_len <= len` are checked before dispatch. Family
  bytes are only read when `nlmsg_len` covers them.
- Gather in `sendmsg`: the total is bounded per iovec without overflow
  (`iov.len > 1 MiB - total`). For scatter in `recvmsg`, see "Review
  follow-up" below.
- Reply framing: `NLMSG_DONE` carries a 4-byte status. `NLMSG_ERROR` carries
  errno + request header. `nlmsg_seq` echoes the request. The `sockaddr_nl`
  source is pid 0. No ACK is added to dump requests (matches Linux).
- `MSG_PEEK`, `MSG_TRUNC` (input flag returns the real length; output
  `msg_flags`), short-buffer truncation discards the datagram, and dup-then-close
  keeps the reply readable. All match Linux in the reference run.

## Hypotheses (not confirmed)

- **H1:** BusyBox `ip` output is truncated on hosts whose dump exceeds its
  fixed receive buffer (see F3). Needs a device or host with many interfaces
  or addresses, for example an iPhone with several `utun`/`ipsec`/`pdp_ip`
  links.
- **H2:** `sock_getflags`/`sock_setflags` and `netlink_pid`/`netlink_groups`
  writes in `sys_bind` are also unsynchronized. They are plain word stores, with
  no use-after-free risk, but they could race with `netlink_commit_response`
  reading `netlink_pid`. Not observed.

## Tests run for this audit

Commands (Ubuntu 24.04 x86_64, GCC 13.3, clang 18.1, Linux 6.18 host):

```sh
meson setup build -Dengine=asbestos -Dkernel=ish -Dlog=strace && ninja -C build
meson setup build-asan -Dengine=asbestos -Dkernel=ish -Dlog=strace \
    -Db_sanitize=address,undefined -Db_lundef=false && ninja -C build-asan
CC=clang meson setup build-clang -Dengine=asbestos -Dkernel=ish -Dlog=strace \
    -Db_sanitize=address,undefined -Db_lundef=false && ninja -C build-clang
meson test -C build float80
for cc in gcc clang; do
  $cc -I. -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
      tests/darwin_route_sockaddr.c -o /tmp/dr-$cc && /tmp/dr-$cc
  $cc -m32 -static -std=gnu11 -Wall -Wextra -Werror \
      tests/netlink_transport.c -o /tmp/nlt-$cc && /tmp/nlt-$cc   # Linux reference
done
# rootfs: docker export of alpine:3.19 (linux/386) + /root/netlink_transport,
# converted with ./build/tools/fakefsify
for b in build build-asan build-clang; do ./$b/ish -f rootfs /root/netlink_transport; done
```

Results:

- Normal Linux build (`meson setup build -Dengine=asbestos -Dkernel=ish
  -Dlog=strace && ninja -C build`), plus GCC and clang ASan+UBSan builds.
- `meson test -C build float80`: pass.
- `tests/darwin_route_sockaddr.c` with gcc and clang, ASan+UBSan: pass.
- New `tests/netlink_transport.c` (gcc and clang, `-m32 -static -Werror`): 23/23
  on host Linux and on all three iSH builds. The original base fails the
  iovec-limit checks, and the first pushed head fails the negative-`iov_len`
  check. The test also runs clean as a 32-bit ASan+UBSan binary on Linux.
- `netlink-ci.yml` steps on an Alpine 3.19 x86 rootfs, run locally:
  built-in tools, Nmap wrapper, legacy ioctl, classic diagnostics and the
  20x stress loop all pass. The virtual `NETLINK_ROUTE` step passes with its
  IPv6 lines removed, because the audit host kernel has no IPv6 at all. Those
  lines fail the same way on the unpatched base.
- Every `netlink-ci.yml` step was also run unmodified against the full Alpine
  3.19 rootfs (BusyBox, iproute2 6.6.0, Nmap). Release, GCC-ASan and unpatched
  base builds were all tried, with zero ASan reports. Results were identical
  between patched and base builds. 8 of the 14 runnable steps pass, including
  iproute2 dumps, procfs/ss fallback, the Nmap wrapper and the default Nmap
  scan. The other 6 fail for environmental reasons only. Five need IPv6 `::1`:
  the BusyBox route step and its stress loop, the iproute2 step and its stress
  loop, and Nmap `--iflist`. The audit host kernel has no IPv6
  (`/proc/net/if_inet6` is absent). The Nmap stress step expects an sshd on
  local port 22, which GitHub runners have and the audit container does not.
  (The first version of this report said "10 pass, 4 fail", which was a
  miscount; the raw results were the same.)
- **Not run:** `tests/e2e` (it downloads its own Alpine 3.11 rootfs and builds
  guest toolchains); macOS/iOS builds; physical iPhone Wi-Fi/cellular.

## Review follow-up (after ChatGPT review)

- **Test robustness.** The scatter check in `tests/netlink_transport.c`
  computed `n - 12` for the final `memcpy` before validating `n`. A failed
  (`-1`) or short receive would then have copied out of bounds *in the test*.
  It now reassembles only when `n == REPLY_LEN` and the reply fits the buffer.
- **`recvmsg` aggregate length.** `want` summed up to 1024 32-bit guest
  `iov_len` values into `size_t`. This cannot wrap on the supported 64-bit hosts
  (the asbestos engine has only x86_64 and aarch64 backends; the maximum sum
  is about 2^42). On a 32-bit host it could wrap, though. A `MSG_PEEK` snapshot
  would then be smaller than the bytes scattered from it, an out-of-bounds host
  read. Repairs:
  - Reject any `iov_len > INT32_MAX` with `EINVAL`. Linux reads i386 lengths as
    `compat_ssize_t`, and the Linux reference run confirms the `EINVAL`.
  - Saturate the sum at `SIZE_MAX`.
  - Bound the scatter loop by the bytes actually held in the snapshot.
    `MSG_TRUNC` is still decided against the full datagram length.

  New checks cover the negative length and a peek/receive whose iovec lengths
  sum past 4 GiB (Linux accepts this).
- The generic host-socket `sendmsg`/`recvmsg` paths (pre-CJ-Netlink code) do
  not apply the negative-length check. They pass lengths to the host kernel,
  so that is left for a separate review.
- clang UBSan (`-fsanitize=function`) reports every syscall dispatched through
  the generic six-argument function pointer in `kernel/calls.c`. This predates
  CJ-Netlink and is not memory corruption.

## Assignment 2 — Linux-style datagram transport (status update)

Commits on `CJ-Netlink-claude` after `2cf2d88e`:

| Commit | Change | Findings |
| --- | --- | --- |
| `b9e855be` | Receive queue of datagrams, dump backlog, batching, control messages, malformed-input handling, blocking receive, full-request error echo | F3, F4, F5, F6, F7, F8 |
| `adfd305c` | Port ID autobind on first send; `getsockname` reports 0 until bound | F9 |
| `20186432` | `tests/netlink_transport.c` extended to 50 checks | coverage |

### Design

- `struct fd` holds a FIFO of `struct netlink_dgram` (head, tail and a
  byte "cost"), a dump backlog, and a pending socket error, all guarded by
  `fd->lock`. Guest memory is never touched with the lock held: receivers
  dequeue (or, for `MSG_PEEK`, copy) a datagram and copy it out afterwards.
- Each request message is built exactly as before. `netlink_split_reply()`
  then turns the built reply into datagrams:
  - non-multipart messages (doit replies, errors, ACKs) each get their own
    datagram;
  - `NLM_F_MULTI` messages are packed into datagrams of at most 4096 bytes;
  - `NLMSG_DONE` gets its own final datagram.
- For a successful `NLM_F_DUMP` request, the first datagram is queued and the
  rest go to the backlog. One backlog datagram is released after every
  successful receive (peek included) while the queue is at most half the
  budget. This mirrors the `netlink_dump()` call at the end of Linux
  `netlink_recvmsg()`. As on Linux, it means:
  - replies to requests sent during a dump arrive before its `NLMSG_DONE`;
  - a second dump started before the first finished gets
    `NLMSG_ERROR(-EBUSY)`;
  - an empty dump (only `NLMSG_DONE`) finishes immediately.
- Unicast datagrams are dropped once the queue cost exceeds 212992 bytes,
  the Linux `rmem_default`. Each datagram is charged its length plus 768
  bytes, approximating skb truesize. An overrun sets a pending `ENOBUFS`,
  which the next receive reports once, before the queued data.
- `netlink_handle_request()` walks every message in a send, as
  `netlink_rcv_skb()` does. Messages without `NLM_F_REQUEST`, and control
  types below 0x10, are only acknowledged when `NLM_F_ACK` asks. A successful
  dump is never acknowledged.
- Zero-length sends return `ENODATA`; sends over the 1 MiB cap return
  `EMSGSIZE`.

### Linux comparison

The same i386 probes ran against Linux 6.18 and iSH. They covered batching,
queued replies, the reply to a request without `NLM_F_REQUEST`, control
types, trailing, overlong and unaligned messages, a dump with ACK, two dumps,
a dump plus ACK, zero-length sends, `recvmsg` without iovecs, an `ENOBUFS`
flood, blocking receive and the port ID. The message sequence, datagram
boundaries, flags and errno values now match. The remaining differences are
outside the transport:

- Dump *content* differs (iSH reports host interfaces with fewer attributes),
  so datagram sizes differ.
- iSH accepts a dump request with no family payload (16-byte header only)
  and dumps all families; Linux ignores such a request. This leniency
  predates this work.
- A non-dump `RTM_GETLINK` returns the full link dump in iSH, where Linux
  returns a single link. This is link-reply fidelity, predates this work, and
  is not changed here.
- Overrun capacity is about 265 small replies in iSH against 256 on Linux
  (approximate truesize).
- Linux grows later dump datagrams toward the reader's largest receive buffer
  (up to 32 KiB). iSH uses a fixed 4 KiB, which fits page-sized buffers.
- Linux picks a random port ID when the thread group ID is already used by
  another socket. iSH does not track uniqueness across sockets, so two
  unbound sockets in one process both autobind to the thread group ID. Their
  replies never cross, because each socket has its own queue.
- On Linux the first dump datagram is generated lazily as well. Here the whole
  dump is built at request time, so host interface state is read once per
  dump rather than per chunk.

### Coordination note

The control-message (F6) and non-request handling is a short prologue at the
top of the request dispatcher, `netlink_handle_message()`. The
`switch (request->type)` body is byte-identical to the previous code. Only its
entry (`} else switch`) and the ACK/enqueue epilogue changed. ChatGPT's
current route-selector work inside `netlink_build_route_query()` does not
overlap.

### Tests (Assignment 2)

- `tests/netlink_transport.c`: 50/50 on Linux 6.18 (gcc and clang) and on
  the release, GCC-ASan and clang-ASan iSH builds. The previous head
  `2cf2d88e` fails 18 of the new checks.
- Private concurrency reproducer: clean in 3/3 GCC-ASan and 3/3 clang-ASan
  runs.
- `netlink-ci.yml`, all 14 runnable steps on the full Alpine 3.19 rootfs
  (BusyBox, iproute2 6.6.0, Nmap) with the release, GCC-ASan and clang-ASan
  builds: 8 pass unmodified and 6 hit the known IPv6/sshd environment limits,
  exactly as on the base. Those 6 steps were then rerun with only their
  IPv6-dependent lines removed, plus a local listener on port 22 for the Nmap
  stress step. All 6 pass on all three builds with zero ASan reports. That
  covers every BusyBox and iproute2 IPv4 assertion: link/address/route/rule
  dumps, ntable/netconf/nexthop/neigh empty dumps, `tc` views, local/main
  tables, constrained and source lookups, the 20x stress loops, Nmap
  `--iflist`, and TCP connect scans.
- Not run: IPv6 assertions (no IPv6 in the audit kernel), macOS/iOS builds,
  physical iPhone.

## Side observation (outside scope)

Static i386 glibc programs that call `pthread_join` abort inside iSH with "The
futex facility returned an unexpected error code", independent of Netlink and
of this branch. Likely a missing futex operation. Worth its own issue.

## Integration review — December 19, 2026

The contributor's Assignment 2 results above describe its original branch, not the integrated build. The integration replays the pinned queue, batch, framing, control-message and port-ID changes while preserving the stable route-query selectors. It deliberately defers F8 blocking receive: `f_get()` returns an unretained descriptor after dropping the file-table lock, so sleeping on its condition variable could extend the lifetime race with a concurrent last close. Empty guest receives therefore retain EAGAIN until an independently reviewed lifetime repair. Native regression tests still require EINTR for a blocking receive, and the guest test explicitly checks the deferred behavior. The integration also exposes and clears the pending queue-overrun error through SO_ERROR, with poll and queued-data regression coverage. Full integrated CI, Netlink E2E and iPhone Candidate are required before promotion. The original contributor branch is not modified.

## Assignment 3: non-dump RTM_GETLINK and unique port IDs

Branch `CJ-Netlink-claude-assignment3`, based on `CJ-Netlink-validation` at
`d0ffbad4`. It builds on the integration (blocking receive stays deferred) and
does not modify `CJ-Netlink-validation`, `CJ-Netlink` or `master`.

### F10: Medium: non-dump RTM_GETLINK returned the whole dump (FIXED)

Every `RTM_GETLINK` request returned the multipart link dump plus
`NLMSG_DONE`, even without `NLM_F_DUMP`. That included requests for unknown
links and malformed requests. User-visible effects: `ip link show dev eth0`
printed `lo` (the dump's first entry), and `ip link show dev nosuch0` printed
`lo` instead of `Device "nosuch0" does not exist.`.

The doit path now matches Linux 6.18 `rtnl_getlink()`, verified with a native
i386 probe whose output matches iSH line for line:

| Request | Linux and iSH now |
| --- | --- |
| `ifi_index > 0` | one `RTM_NEWLINK`, `nlmsg_flags == 0`, no `NLMSG_DONE` |
| `+ NLM_F_ACK` | the link, then a separate 36-byte ACK datagram |
| `IFLA_IFNAME` (with or without NUL) | same, looked up by name |
| index and name both given | the index wins (a bad name is ignored) |
| unknown index or name | `-ENODEV`, full request echoed |
| neither index nor name, or index < 0 | `-EINVAL` |
| empty `IFLA_IFNAME`, or name > 15 bytes | `-ERANGE` |
| `ifinfomsg` shorter than 16 bytes | `-EINVAL` |
| `IFLA_ALT_IFNAME` only | `-ENODEV` (hosts have no alternative names) |
| `ifi_family`, `IFLA_EXT_MASK` | ignored |

Like `rtnetlink_rcv_msg()`, iSH now also ignores a NETLINK_ROUTE message of
type ≤ `RTM_MAX` (123 on 6.18) that has no payload byte, dumps included. Only
`NLM_F_ACK` gets an answer. Types above `RTM_MAX` still get `-EOPNOTSUPP`. The
dump path is unchanged. Checked with iproute2 6.6.0 and BusyBox:
`ip link show dev eth0`, `ip -j link show dev eth0`, `ip -s link show dev lo`,
`ip addr show dev eth0`, `busybox ip link show eth0` and the unknown-device
errors (exit status 1).

### F11: Medium: Netlink port IDs were not unique (FIXED)

Every socket autobound to the thread group ID, so two sockets of one process
shared port ID 1. `bind()` never failed, and `connect()` did not autobind. A
global registry per protocol (as Linux `nl_table` does) now matches Linux
`netlink_bind()`, `netlink_autobind()` and `netlink_connect()`:

- Autobind takes the tgid if it is free. Otherwise it takes a negative port
  ID from a rover that starts at a random point in `[INT32_MIN, -4097]`.
- `bind()` to a port ID in use returns `EADDRINUSE`; `bind(0)` autobinds.
- A bound socket may rebind only to its own port ID; any other port ID,
  including 0, returns `EINVAL`.
- `connect(AF_NETLINK)` autobinds; `connect(AF_UNSPEC)` returns 0.
- A failed autobind now fails the send.
- `close` releases the port ID. ROUTE and SOCK_DIAG are separate namespaces;
  dup and fork share one port ID, and a child's new socket gets the child's
  tgid.

Locking: `netlink_pid` is written only with `netlink_ports_lock` and then
`fd->lock` held, so either lock is enough to read it. Nothing takes the
registry lock while holding `fd->lock`.

### Tests (Assignment 3)

- `tests/netlink_transport.c` adds `test_getlink_doit` and `test_port_ids`
  (49 checks). No guest-only flag is needed. The interface comes from a dump,
  so the test also works where loopback is `lo0`.
  - Linux 6.18: 106/106 (gcc and clang).
  - iSH with `--ish-nonblocking`: 148/148 on the release, GCC ASan+UBSan and
    clang ASan+UBSan builds, with no ASan reports and no UBSan reports other
    than the known `-fsanitize=function` syscall-table noise.
  - The previous head `d0ffbad4` fails 40 of the new checks.
- `tests/netlink_concurrency.c`: 3/3 GCC-ASan and 3/3 clang-ASan, with no ASan
  reports.
- `netlink-ci.yml` on the full Alpine 3.19 rootfs: the transport step and the
  8 environment-independent steps pass. The 6 IPv6/sshd-limited steps pass on
  all three builds after their IPv6 lines are removed and a local port-22
  listener is added, the same method as before.
- Not run: IPv6 assertions, macOS/iOS builds, physical iPhone. No device-level
  claim is made.

### Pre-existing issue seen while testing (not Netlink)

When pid 1 calls `_exit()` while a sibling thread is still running, iSH
sometimes crashes: `halt_system()` calls `deliver_signal()` on a task whose
sighand is already freed (SIGSEGV in `pthread_mutex_lock` from
`kernel/signal.c:95`). `netlink_concurrency` run directly as init hits it in
about 1 of 10 release runs, on `d0ffbad4` as well (2/20). An occasional exit
status of 1 after the PASS line comes from the same exit race. Worth its own
issue; this branch does not change it.
