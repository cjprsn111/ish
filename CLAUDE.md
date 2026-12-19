# CJ-Netlink — Claude development handoff

Repository: `cjprsn111/ish`. Initial validated base: `a146a5075da9ef8fe31dd9df0744d41726d1d543` (December 19, 2026). All three existing workflows passed on this commit. The stable branch may advance independently.

## Branch ownership

| Branch | Role |
| --- | --- |
| `master` | Upstream baseline. Leave untouched. |
| `CJ-Netlink` | Stable, validated iSH networking implementation. |
| `CJ-Netlink-validation` | ChatGPT's integration and validation branch. |
| `CJ-Netlink-claude` | Claude's independent changes and audit reports. |

Use only the Claude branch for changes. Fetch before beginning and report the exact base SHA. Do not force-push, merge stable branches, change repository permissions, CI triggers or secrets, or deploy anything. Keep small independently reviewable commits. This handoff file is for coordination; it need not be merged into the application.

## Assignment 1 — Netlink transport and memory-safety audit

Inspect `fs/sock.c`, related socket ABI definitions, descriptor lifecycle, syscall glue, and the existing Netlink E2E tests. Focus on the transport and buffer-handling paths; ChatGPT is currently working on routing policy selectors, address/route fidelity, and iPhone packaging. Avoid parallel changes to those routing-policy paths.

1. Trace virtual NETLINK_ROUTE and NETLINK_SOCK_DIAG requests through write, sendto, sendmsg, response construction, read, recvfrom, recvmsg, poll, and close.
2. Audit length and alignment arithmetic, allocation failure handling, pointer validity across realloc, guest memory copies, scatter/gather boundaries, response lifetime under concurrent use and dup/close, response overwrite, and behavior on malformed, batched, or truncated requests.
3. Verify flags and error handling for peek/truncation, nonblocking reads, ACK/DONE and request sequence/port IDs. Distinguish observable bugs from unsupported Linux features, and compare with Linux ABI behavior using source or a reproducible local comparison.
4. Produce a prioritized report at `docs/CJ_NETLINK_CLAUDE_AUDIT.md`. Each confirmed finding should include severity, file/function, precise reproduction, expected/actual result, proposed repair and coverage. Mark hypotheses separately.
5. Implement 1–2 verified low-risk fixes if the evidence supports them. Add focused regression tests, preferably isolated tests that can run independently of the route-policy changes. Keep the report, tests and fixes in separate commits where practical. Do not make sweeping rewrites or speculate about vulnerabilities. If reporting a potentially exploitable issue, keep sensitive reproduction detail out of public GitHub and tell CJ privately.
6. Run all locally available tests and the normal Linux build where feasible. Use GCC/Clang and sanitizers for relevant C test harnesses. Existing `.github/workflows/netlink-ci.yml` documents the Alpine 3.19 BusyBox and iproute2 E2E procedure; preserve its coverage. Test sockets only against local or explicitly authorized targets.
7. Commit and push only to `CJ-Netlink-claude` once work is reviewed locally. Report the base and head SHA, commit list, changed paths, exact tests/commands and their results, untested platforms, and any remaining issues. If no fix is justified, deliver the audit rather than invent changes.

## Validation and handoff

ChatGPT will independently review Claude's changes and reconcile them with the latest stable code. The existing hourly development task owns integration. It will stage selected reviewed commits on `CJ-Netlink-validation` and require Netlink E2E, full cross-platform CI, and an iPhone Candidate build for app-source changes on the integrated revision before promoting to `CJ-Netlink`.

The existing E2E workflow runs automatically on stable and validation branches. Claude's branch is deliberately separate; absence of automatic checks on it is not approval. No paid services or additional credentials are needed. Physical iPhone Wi-Fi/cellular tests remain outstanding. Do not claim device-level success without actual device evidence.

Preserve the current virtual read-only routing model, honest empty dumps for unsupported host state, Linux-style errors for unsupported operations, BusyBox/full iproute2 behavior, procfs/ss compatibility, and iOS-safe TCP-connect tool support.
