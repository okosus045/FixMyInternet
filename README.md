# FixMyInternet

**Preview 0.1.0** — [Download the complete source tree (ZIP)](FixMyInternet-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


**Find where a connection fails, without resetting your network.**

[Русский README](README.ru.md)

FixMyInternet is a lightweight open-source network diagnostic for Windows, Linux and macOS. Enter a hostname and optionally an independent comparison hostname. The program checks the presence of a default IPv4/IPv6 route, attempts a bounded ICMP gateway probe, resolves DNS and requests the root of each selected HTTPS site. It shows the evidence and a cautious explanation, rather than automatically changing settings or blaming an internet provider.

## Run locally

Requires Python 3.10+ and its standard library. The graphical interface uses Tk; on Linux a distribution's `python3-tk` package may be needed. Route/gateway checks depend on the platform's built-in `route`/`ip` and `ping` commands. The CLI remains useful when those commands are absent.

From the source folder:

```sh
python -m fixmyinternet --gui
python -m fixmyinternet example.com --control example.org
python -m fixmyinternet example.com --control example.org --json > report.json
```

On Windows you may use `py -3` in place of `python`; double-click `FixMyInternet.pyw` if Python is associated with `.pyw`. If you want an installed console shortcut, `python -m pip install .` then `fixmyinternet --help`.

### Interface

- A native, dark Tk desktop interface (no bundled browser).
- Editable target and optional comparison host, **Diagnose**, **Cancel**, progress/status, evidence table, copy summary and save JSON.
- Cancellation prevents the next stage from starting; a current bounded route/DNS/HTTPS probe may need to finish first. Closing the window exits.
- Russian interface via `python -m fixmyinternet --gui --lang ru`.

### Interpret results

| Evidence | Meaning |
| --- | --- |
| Target HTTPS responded | Direct HTTPS reached a server with verified TLS; any HTTP code is reported, including 4xx/5xx. This does not prove that the service is healthy. |
| Control HTTPS works, target does not | Likely target-specific name, service or routing issue; test another device before changing settings. |
| Certificate verification failed | Possible clock, proxy, interception or site certificate problem. Verification stays enabled. |
| No default route observed | Check Wi-Fi/Ethernet/router. Policy routes and VPNs may complicate the evidence. |
| No ICMP reply | Unknown; gateways sometimes deliberately block ping. |
| No conclusive evidence | No diagnosis forced. Compare another device and alternative host. |

CLI exit code `0`: target HTTPS answered; `1`: target HTTPS did not answer; `2`: invalid arguments or GUI unavailable. `--timeout` controls DNS/HTTPS stage budget (1–20 seconds; defaults to 6), independently of bounded route and gateway checks. DNS runs in a timed child process. HTTPS uses standard certificate validation, explicit TLS hostname verification, bounded candidate address attempts and only a HEAD request; no redirects are followed.

## Privacy & safety

- The selected hostnames are resolved by the system DNS resolver, then directly contacted on TCP port 443. The gateway may receive an ICMP request. No other comparison host is contacted unless you enter one.
- No account, telemetry, upload, admin permission, registry change, firewall edit, or automatic fix. A support report contains generic check labels, status/reason codes and response durations, but no hostnames, raw IP addresses, HTTP bodies, headers, machine ID or credentials.
- Review any report before sharing. The DNS resolver, gateway and selected web server can see their normal request metadata. HTTPS checking is direct; it does not use proxies configured exclusively inside a browser. Captive portals, filtering, policy routes and VPNs can affect interpretation.
- Scope is intentionally limited: no speed test, network scanning, ISP attribution, Wi-Fi signal inspection, browser session testing or automatic repair. Hostname checks only; currently TCP 443/HTTPS over HTTP/1.x.

## Tests

```sh
python -m unittest discover -s tests -v
```

31 tests cover host validation, Windows/Linux/macOS route parser fixtures, conservative classification, cancellation, report redaction, mocked certificate/HTTP handling and actual CLI/localhost resolution. No public external test host is required. Linux CLI verified; native Tk UI code compiles, but no graphical display was available for a visual test. Windows and macOS live network/UI tests remain open. This initial release is a working diagnostic prototype, not proof of global connectivity or an automatic repair product.

MIT license.
