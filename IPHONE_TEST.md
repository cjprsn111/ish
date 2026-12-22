# CJ-Netlink iPhone Test Checklist

This checklist is for the unsigned CJ-Netlink iPhone candidate produced by `.github/workflows/ios-test-build.yml`.

## Before installation

The GitHub Actions artifact must contain:

- `CJ-Netlink-iSH-unsigned.ipa`
- `CJ-Netlink-iSH-unsigned.ipa.sha256`
- `CJ-Netlink-build-info.txt`
- `IPHONE_TEST.md`
- `CJ_KALI_SETUP.sh`
- `CJ_KALI_STATUS.sh`
- `CJ_NMAP_WRAPPER.sh`

The workflow verifies that both the main iSH executable and the File Provider extension are arm64-only and that the app is unsigned. The IPA must be signed with a valid Apple development/distribution identity before iOS will install it.

Before signing, verify the downloaded IPA against its companion checksum on a Mac:

```sh
shasum -a 256 -c CJ-Netlink-iSH-unsigned.ipa.sha256
```

On Windows, extract the artifact ZIP into a new directory, open PowerShell in
that directory, and verify the unsigned IPA before passing it to a signing tool:

```powershell
$ipa = 'CJ-Netlink-iSH-unsigned.ipa'
$expected = ((Get-Content -LiteralPath "$ipa.sha256" -Raw).Trim() -split '\s+')[0]
$actual = (Get-FileHash -LiteralPath $ipa -Algorithm SHA256).Hash
if ($expected -notmatch '^[0-9a-fA-F]{64}
Keep the build-info file with your test results. A successful historical workflow does not guarantee that its artifact is still downloadable: candidates are retained for 30 days. If expired, obtain a fresh successful iPhone Candidate run on the CJ-Netlink branch and record its commit. Green CI is not a substitute for physical iPhone validation.

## First launch

After signing and installing the candidate on an iPhone:

1. Launch iSH and confirm the Alpine shell reaches a prompt.
2. Confirm normal filesystem access and basic commands still work.
3. Run `cj-kali-status` and confirm the bundled compatibility helper starts normally.
4. Record the CJ-Netlink commit from `CJ-Netlink-build-info.txt` so results can be tied to the exact source revision.

## Networking smoke test

Inside iSH, run the one-time toolkit bootstrap first:

```sh
cj-kali-setup
```

The bootstrap installs iproute2, Nmap, the Nmap NSE script package, SSH, Git, Python, curl/wget, netcat, OpenSSL, and other common command-line tools. It also applies the official Alpine mirror workaround automatically when the bundled iSH repository is the active source.

For a broader user-space toolkit, run `cj-kali-setup --extended`. That adds utilities such as socat, tcpdump, tmux, tree, lsof, rsync, strace, mtr, and whois. Installation does not bypass iOS restrictions: raw ICMP, packet capture, ptrace, and other kernel-facing operations can still be limited on a stock iPhone.

Then run:

```sh
cj-kali-status
ip addr
ip link
ip -4 route
ip -6 route
ip -4 route show table local
ip -4 route show table main
ip -6 route show table local
ip -6 route show table main
ip -4 rule
ip -6 rule
ip neigh
ip route get 1.1.1.1
ip route get 127.0.0.1
ip -6 route get ::1
```

If the bundled `apk.ish.app` repository stalls at `APKINDEX.tar.gz` and the bootstrap cannot recover automatically, preserve the original repository list and use the matching official Alpine v3.19 repositories for the test session:

```sh
cp /etc/apk/repositories /etc/apk/repositories.cj-backup
printf '%s\n' \
  'https://dl-cdn.alpinelinux.org/alpine/v3.19/main' \
  'https://dl-cdn.alpinelinux.org/alpine/v3.19/community' \
  > /etc/apk/repositories
apk update
```

Expected behavior:

- `ip addr` and `ip link` complete without Netlink or ioctl compatibility errors.
- IPv4 and IPv6 route dumps do not mix address families.
- Route lookups return the queried destination plus a usable `dev` and `src` where a route exists.
- Loopback lookups resolve through the host loopback interface (typically `lo0` on Darwin/iOS or `lo` on Linux); loopback local routes belong to the local table, not the main table.
- Policy-rule dumps show the baseline local/main rules (and IPv4 default rule). Neighbor dumps may be empty because iOS does not expose a Linux neighbor table.
- Repeat the same commands on Wi-Fi and cellular; record failures separately rather than assuming both transports behave identically. Redact public IP addresses and other identifying network details before sharing logs.

## Nmap interface and TCP-connect smoke test

Run:

```sh
test -f /usr/share/nmap/nse_main.lua
nmap -d --iflist
nmap -sT -Pn -n -p 22,80,443 127.0.0.1
```

`nmap -d --iflist` should enumerate the real iPhone interfaces instead of reporting `getinterfaces_dnet: intf_loop() failed`. It should also show connected routes and a host-selected default route when the host has one.

The `nse_main.lua` check verifies that `-sC`/default NSE scripts are available instead of failing during script-engine initialization. After `cj-kali-setup`, CJ-Netlink installs an Nmap wrapper in `/usr/local/bin/nmap` that adds `-sT` only when root-mode Nmap would otherwise silently choose its raw SYN default. Explicit scan modes such as `-sS`, `-sU`, or `-sT` are left untouched. The TCP-connect scan must complete without `socket_bindtodevice` compatibility errors. Port state depends on services and iOS policy on the installed device, so the key device-test requirement is that the scan completes normally and reports the host.

## Validated cellular checkpoint

Validated on a non-jailbroken iPhone over cellular/5G:

- `ip route get 1.1.1.1` selects the active `pdp_ip0` cellular interface and a matching real source address.
- IPv4 and IPv6 default routes are exposed through the host-selected active interface without inventing gateway data.
- `nmap --iflist` enumerates the real iOS interfaces and sees the host-selected default route.
- `nmap -sT -sV -sC -Pn -n -p 22,80,443 127.0.0.1` completes successfully, confirming TCP-connect scanning, service detection, and NSE script loading together.
- `ss -ltnp` maps a guest BusyBox listener back to its guest PID and file descriptor through the CJ-Netlink procfs socket tables.

Subsequent candidates also remove the noisy `NETLINK_SOCK_DIAG` open warning, reports TCP listeners as `LISTEN`, and installs the CJ Nmap wrapper so commands that would otherwise silently choose root-mode SYN scanning default to `-sT` on stock iOS.

## Real-device observations to capture

The earlier cellular checkpoint above does not validate a newly built IPA. For each new candidate, record its commit, iOS version, iPhone model, transport (Wi-Fi or cellular), VPN state, and whether the device has working IPv4/IPv6 connectivity. Test without changing system network settings other than selecting the transport. When possible, use the same candidate for both tests.

Capture a separate read-only transcript for each transport after toolkit setup. Set `label=wifi` or `label=cellular` as appropriate and replace `REPLACE_WITH_BUILD_COMMIT` with the full commit from the candidate's build-info file (not the current GitHub branch head). Each report includes that revision and transport; timestamped filenames and no-clobber mode preserve earlier observations. Invalid transport labels or abbreviated/placeholder revisions are rejected before creating a report:

```sh
(
  label=wifi
  build_commit=REPLACE_WITH_BUILD_COMMIT
  case "$label" in
    wifi|cellular) ;;
    *) printf 'Invalid transport: use wifi or cellular.\n' >&2; exit 2 ;;
  esac
  case "$build_commit" in
    ''|*[!0123456789abcdefABCDEF]*) printf 'Use the full build commit from build-info.\n' >&2; exit 2 ;;
  esac
  if [ "${#build_commit}" -ne 40 ]; then
    printf 'Use the full 40-character build commit from build-info.\n' >&2
    exit 2
  fi
  stamp=$(date -u +%Y%m%dT%H%M%SZ) || exit 1
  report="cj-netlink-$label-$stamp.txt"
  set -C
  {
    printf 'transport=%s\nbuild_commit=%s\n' "$label" "$build_commit"
    run() {
      printf '\n$ %s\n' "$*"
      "$@"
      rc=$?
      printf 'exit=%s\n' "$rc"
    }
    date -u
    run ip -V
    run ip addr
    run ip link
    run ip -4 route show table main
    run ip -4 route show table local
    run ip -6 route show table main
    run ip -6 route show table local
    run ip -4 rule
    run ip -6 rule
    run ip neigh
    run ip -4 netconf show
    run ip -6 netconf show
    run ip nexthop list
    run ip -4 route show cache
    run ip -6 route show cache
    run ip -4 route show table main proto kernel
    run ip -6 route show table main proto kernel
    run ip route get 1.1.1.1
    run ip -6 route get 2606:4700:4700::1111
    run ip route get 127.0.0.1
    run ip -6 route get ::1
    run nmap --iflist
    run nmap -sT -Pn -n -p 22,80,443 127.0.0.1
  } > "$report" 2>&1 && printf 'Saved %s\n' "$report"
)
```

The route lookups select a source/interface without sending a scan to the public destination. An IPv6 public lookup can legitimately fail on an IPv4-only connection; note the error rather than treating it as a universal regression. The Nmap scan targets only loopback. Review the transcript locally and redact addresses, MAC addresses, hostnames, and other identifying information before sharing. Keep the original build-info and checksum with the private results.

Record:

- Output from each `ip` command above.
- Any warnings printed to stderr.
- Interface names and addresses exposed by iOS.
- Whether a default route/gateway is shown.
- Nmap completion and any socket errors.
- Whether behavior changes between Wi-Fi and cellular.

For a cellular-focused validation, turn Wi-Fi off and confirm:

```sh
ip route get 1.1.1.1
```

selects the active `pdp_ip*` interface and a matching source address. A point-to-point cellular route does not require a traditional `via <gateway>` value; do not treat a missing gateway as a failure unless iOS actually exposes one.

Do not use this test build to scan systems you do not own or have permission to test.
 -or $actual -ine $expected) {
    throw 'Invalid or mismatched IPA checksum; do not sign or install.'
}
Write-Host 'PASS: unsigned IPA checksum matches'
```

Check that the full `commit=` value in `CJ-Netlink-build-info.txt` matches the
revision in the GitHub artifact name and the workflow run's head commit.
Keep the original unsigned IPA and checksum unchanged; a signed copy will
have a different hash. A matching checksum verifies transfer integrity, not
the trustworthiness of the build or whether the device will accept its signature.

Keep the build-info file with your test results. A successful historical workflow does not guarantee that its artifact is still downloadable: candidates are retained for 30 days. If expired, obtain a fresh successful iPhone Candidate run on the CJ-Netlink branch and record its commit. Green CI is not a substitute for physical iPhone validation.

## First launch

After signing and installing the candidate on an iPhone:

1. Launch iSH and confirm the Alpine shell reaches a prompt.
2. Confirm normal filesystem access and basic commands still work.
3. Run `cj-kali-status` and confirm the bundled compatibility helper starts normally.
4. Record the CJ-Netlink commit from `CJ-Netlink-build-info.txt` so results can be tied to the exact source revision.

## Networking smoke test

Inside iSH, run the one-time toolkit bootstrap first:

```sh
cj-kali-setup
```

The bootstrap installs iproute2, Nmap, the Nmap NSE script package, SSH, Git, Python, curl/wget, netcat, OpenSSL, and other common command-line tools. It also applies the official Alpine mirror workaround automatically when the bundled iSH repository is the active source.

For a broader user-space toolkit, run `cj-kali-setup --extended`. That adds utilities such as socat, tcpdump, tmux, tree, lsof, rsync, strace, mtr, and whois. Installation does not bypass iOS restrictions: raw ICMP, packet capture, ptrace, and other kernel-facing operations can still be limited on a stock iPhone.

Then run:

```sh
cj-kali-status
ip addr
ip link
ip -4 route
ip -6 route
ip -4 route show table local
ip -4 route show table main
ip -6 route show table local
ip -6 route show table main
ip -4 rule
ip -6 rule
ip neigh
ip route get 1.1.1.1
ip route get 127.0.0.1
ip -6 route get ::1
```

If the bundled `apk.ish.app` repository stalls at `APKINDEX.tar.gz` and the bootstrap cannot recover automatically, preserve the original repository list and use the matching official Alpine v3.19 repositories for the test session:

```sh
cp /etc/apk/repositories /etc/apk/repositories.cj-backup
printf '%s\n' \
  'https://dl-cdn.alpinelinux.org/alpine/v3.19/main' \
  'https://dl-cdn.alpinelinux.org/alpine/v3.19/community' \
  > /etc/apk/repositories
apk update
```

Expected behavior:

- `ip addr` and `ip link` complete without Netlink or ioctl compatibility errors.
- IPv4 and IPv6 route dumps do not mix address families.
- Route lookups return the queried destination plus a usable `dev` and `src` where a route exists.
- Loopback lookups resolve through the host loopback interface (typically `lo0` on Darwin/iOS or `lo` on Linux); loopback local routes belong to the local table, not the main table.
- Policy-rule dumps show the baseline local/main rules (and IPv4 default rule). Neighbor dumps may be empty because iOS does not expose a Linux neighbor table.
- Repeat the same commands on Wi-Fi and cellular; record failures separately rather than assuming both transports behave identically. Redact public IP addresses and other identifying network details before sharing logs.

## Nmap interface and TCP-connect smoke test

Run:

```sh
test -f /usr/share/nmap/nse_main.lua
nmap -d --iflist
nmap -sT -Pn -n -p 22,80,443 127.0.0.1
```

`nmap -d --iflist` should enumerate the real iPhone interfaces instead of reporting `getinterfaces_dnet: intf_loop() failed`. It should also show connected routes and a host-selected default route when the host has one.

The `nse_main.lua` check verifies that `-sC`/default NSE scripts are available instead of failing during script-engine initialization. After `cj-kali-setup`, CJ-Netlink installs an Nmap wrapper in `/usr/local/bin/nmap` that adds `-sT` only when root-mode Nmap would otherwise silently choose its raw SYN default. Explicit scan modes such as `-sS`, `-sU`, or `-sT` are left untouched. The TCP-connect scan must complete without `socket_bindtodevice` compatibility errors. Port state depends on services and iOS policy on the installed device, so the key device-test requirement is that the scan completes normally and reports the host.

## Validated cellular checkpoint

Validated on a non-jailbroken iPhone over cellular/5G:

- `ip route get 1.1.1.1` selects the active `pdp_ip0` cellular interface and a matching real source address.
- IPv4 and IPv6 default routes are exposed through the host-selected active interface without inventing gateway data.
- `nmap --iflist` enumerates the real iOS interfaces and sees the host-selected default route.
- `nmap -sT -sV -sC -Pn -n -p 22,80,443 127.0.0.1` completes successfully, confirming TCP-connect scanning, service detection, and NSE script loading together.
- `ss -ltnp` maps a guest BusyBox listener back to its guest PID and file descriptor through the CJ-Netlink procfs socket tables.

Subsequent candidates also remove the noisy `NETLINK_SOCK_DIAG` open warning, reports TCP listeners as `LISTEN`, and installs the CJ Nmap wrapper so commands that would otherwise silently choose root-mode SYN scanning default to `-sT` on stock iOS.

## Real-device observations to capture

The earlier cellular checkpoint above does not validate a newly built IPA. For each new candidate, record its commit, iOS version, iPhone model, transport (Wi-Fi or cellular), VPN state, and whether the device has working IPv4/IPv6 connectivity. Test without changing system network settings other than selecting the transport. When possible, use the same candidate for both tests.

Capture a separate read-only transcript for each transport after toolkit setup. Set `label=wifi` or `label=cellular` as appropriate and replace `REPLACE_WITH_BUILD_COMMIT` with the full commit from the candidate's build-info file (not the current GitHub branch head). Each report includes that revision and transport; timestamped filenames and no-clobber mode preserve earlier observations. Invalid transport labels or abbreviated/placeholder revisions are rejected before creating a report:

```sh
(
  label=wifi
  build_commit=REPLACE_WITH_BUILD_COMMIT
  case "$label" in
    wifi|cellular) ;;
    *) printf 'Invalid transport: use wifi or cellular.\n' >&2; exit 2 ;;
  esac
  case "$build_commit" in
    ''|*[!0123456789abcdefABCDEF]*) printf 'Use the full build commit from build-info.\n' >&2; exit 2 ;;
  esac
  if [ "${#build_commit}" -ne 40 ]; then
    printf 'Use the full 40-character build commit from build-info.\n' >&2
    exit 2
  fi
  stamp=$(date -u +%Y%m%dT%H%M%SZ) || exit 1
  report="cj-netlink-$label-$stamp.txt"
  set -C
  {
    printf 'transport=%s\nbuild_commit=%s\n' "$label" "$build_commit"
    run() {
      printf '\n$ %s\n' "$*"
      "$@"
      rc=$?
      printf 'exit=%s\n' "$rc"
    }
    date -u
    run ip -V
    run ip addr
    run ip link
    run ip -4 route show table main
    run ip -4 route show table local
    run ip -6 route show table main
    run ip -6 route show table local
    run ip -4 rule
    run ip -6 rule
    run ip neigh
    run ip -4 netconf show
    run ip -6 netconf show
    run ip nexthop list
    run ip -4 route show cache
    run ip -6 route show cache
    run ip -4 route show table main proto kernel
    run ip -6 route show table main proto kernel
    run ip route get 1.1.1.1
    run ip -6 route get 2606:4700:4700::1111
    run ip route get 127.0.0.1
    run ip -6 route get ::1
    run nmap --iflist
    run nmap -sT -Pn -n -p 22,80,443 127.0.0.1
  } > "$report" 2>&1 && printf 'Saved %s\n' "$report"
)
```

The route lookups select a source/interface without sending a scan to the public destination. An IPv6 public lookup can legitimately fail on an IPv4-only connection; note the error rather than treating it as a universal regression. The Nmap scan targets only loopback. Review the transcript locally and redact addresses, MAC addresses, hostnames, and other identifying information before sharing. Keep the original build-info and checksum with the private results.

Record:

- Output from each `ip` command above.
- Any warnings printed to stderr.
- Interface names and addresses exposed by iOS.
- Whether a default route/gateway is shown.
- Nmap completion and any socket errors.
- Whether behavior changes between Wi-Fi and cellular.

For a cellular-focused validation, turn Wi-Fi off and confirm:

```sh
ip route get 1.1.1.1
```

selects the active `pdp_ip*` interface and a matching source address. A point-to-point cellular route does not require a traditional `via <gateway>` value; do not treat a missing gateway as a failure unless iOS actually exposes one.

Do not use this test build to scan systems you do not own or have permission to test.
