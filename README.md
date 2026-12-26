# FixMyInternet 0.2.0 — native C++17 port

[Русский](README.ru.md)

Diagnose a selected hostname and optional independent comparison hostname. Observe default routes, bounded gateway ICMP, DNS and verified HTTPS HEAD. Never reset network settings or automatically blame a provider.

## Build

C++17, CMake 3.16+, platform SDK and libcurl built with asynchronous DNS and TLS. For Windows obtain libcurl via a trusted package manager/toolchain (e.g. vcpkg with Schannel where available); configure CMake to use that toolchain. No Python runtime. Integration test script optionally uses Python.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
# Linux direct build:
g++ -std=c++17 -O2 -pthread src/main.cpp $(pkg-config --cflags --libs libcurl) -o fixmyinternet
./fixmyinternet --self-test
./fixmyinternet example.com --control example.org --timeout 6 --json
python tests/check_cli.py ./fixmyinternet
```

On Windows run built `FixMyInternetDesktop.exe` (native Win32, no .cmd) or `fixmyinternet.exe --gui`; CLI works from a console. GUI includes target/control, timeout, Diagnose, Cancel, copy redacted summary and new-only JSON export. UI is currently English; bilingual documentation. Linux CLI-only; macOS live route/gateway backend and previous Tk desktop interface are not included in this port.

## Evidence & limits

- Explicit ASCII hostname or IDNA A-label only, no URLs, credentials, paths or arbitrary ports. Optional comparison must differ. International names must be supplied as A-labels. DNS uses system getaddrinfo, HTTPS may resolve independently. DNS result wait is 1–20 seconds; one resolver worker can finish after timeout, and another DNS stage reports resolver busy until the previous worker finishes. HTTPS requires libcurl async DNS and TLS with standard certificate and hostname verification, direct TCP 443, no proxy, HEAD only, no redirects, 64 KiB header callback cap. Timeout 1–20 seconds per DNS/HTTPS stage.
- Linux local /proc routing table v4/v6, partial policy-table coverage; no-route result is unknown if table coverage incomplete. Windows native IP Helper forwarding table. Gateway ICMP Linux fixed system ping path or Windows IPv4 IcmpSendEcho; at most 3 known local gateways, bounded calls. Windows IPv6 gateway ping unavailable in this release. Failure to get ICMP reply is unknown, not outage proof.
- An authenticated HTTPS response establishes observed reachability, not service health (including HTTP errors). Certificate failure is reported without disabling verification. A successful independent control suggests a target-specific issue, not a proven cause. VPN/policy route/captive portal/device/browser proxy contexts may differ.
- Cancellation prevents next stages; current bounded OS query may finish first. Native desktop close waits for owned worker to finish; a timed-out DNS resolver may finish independently. No background collection or automatic startup.
- JSON uses generic check names, statuses, reason codes, durations; no selected hostnames, raw IP addresses, HTTP content/headers, machine ID or credentials. The selected hosts, system DNS resolver, and local gateway receive normal request metadata. Nothing is uploaded or shared. GUI save new-only.
- No speed test, network scanning, ISP attribution, browser session testing, Wi-Fi signal inspection or automatic repair. Do not equate any single test with overall internet status.

CLI exit 0 verified target HTTPS response, 1 otherwise, 2 invalid input/unsupported GUI; OS interrupt on POSIX terminates normally.

## Verification

Linux g++17/libcurl 8.14.1 compiled and passed 17 native assertions plus CLI input-validation integration checks (route fixtures, host validation, certificate/control/HTTP evidence, cancellation and redaction). No public host probes or user-network traffic sent during verification; no observed live HTTPS success asserted. Windows SDK/compiler and graphical display unavailable: Win32 code/GUI not built or run here. Native port does not yet claim parity for macOS or old Tk visuals.

MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](FixMyInternet-0.2.0-native-source.zip)
