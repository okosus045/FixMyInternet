"""Small, dependency-free diagnostic engine. Never modifies network settings."""
from __future__ import annotations

from dataclasses import dataclass, asdict
import ipaddress
import json
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from typing import Callable


@dataclass(frozen=True)
class Check:
    name: str
    state: str
    reason: str
    milliseconds: int | None = None


@dataclass(frozen=True)
class Route:
    family: int
    gateway: str | None


@dataclass(frozen=True)
class Report:
    diagnosis: str
    confidence: str
    checks: tuple[Check, ...]

    def to_json(self) -> str:
        """Shareable report: no target names, addresses, headers or system IDs."""
        return json.dumps({"schema": 1, **asdict(self)}, indent=2)


_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


def normalize_host(host: str) -> str:
    """Only a hostname or DNS domain. Never paths, credentials or command flags."""
    host = host.strip().rstrip(".")
    if not host or len(host) > 253 or any(c in host for c in "/\\:@?#[]"):
        raise ValueError("Enter a hostname only, e.g. example.com")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid hostname") from exc
    if len(ascii_host) > 253 or not all(_DOMAIN_LABEL.fullmatch(l) for l in ascii_host.split('.')):
        raise ValueError("Invalid hostname")
    return ascii_host


def run_command(args: list[str], timeout: float = 3) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, errors="replace", timeout=timeout, shell=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _gateway(value: str) -> tuple[int, str] | None:
    # Scope IDs may be required by link-local IPv6 gateways on Windows/Linux.
    if not re.fullmatch(r"[0-9a-fA-F:.]+(?:%[0-9a-zA-Z_.-]+)?", value):
        return None
    try:
        address = ipaddress.ip_address(value.split('%')[0])
    except ValueError:
        return None
    if address.is_unspecified:
        return None
    return address.version, value


def parse_ip_routes(output: str, family: int) -> list[Route]:
    routes = []
    for line in output.splitlines():
        words = line.split()
        if not words or words[0] != 'default':
            continue
        gateway = words[words.index('via') + 1] if 'via' in words and words.index('via') + 1 < len(words) else None
        if gateway is not None and _gateway(gateway) is None:
            gateway = None
        # Linux link-local IPv6 address may need interface scope for ping.
        if gateway and family == 6 and '%' not in gateway and 'dev' in words and words.index('dev') + 1 < len(words):
            if ipaddress.ip_address(gateway).is_link_local:
                gateway += '%' + words[words.index('dev') + 1]
        routes.append(Route(family, gateway))
    return routes


def parse_windows_routes(output: str, family: int) -> list[Route]:
    routes = []
    for line in output.splitlines():
        words = line.split()
        if family == 4 and len(words) >= 5 and words[:2] == ['0.0.0.0', '0.0.0.0']:
            gateway = words[2] if _gateway(words[2]) else None
            routes.append(Route(4, gateway))
        elif family == 6 and len(words) >= 4 and words[2] == '::/0':
            gateway = words[3] if _gateway(words[3]) else None
            if gateway and '%' not in gateway and words[0].isdigit() and ipaddress.ip_address(gateway).is_link_local:
                gateway += '%' + words[0]
            routes.append(Route(6, gateway))
    return routes


def parse_macos_route(output: str, family: int) -> list[Route]:
    fields = dict((line.strip().split(':', 1)[0], line.strip().split(':', 1)[1].strip())
                  for line in output.splitlines() if ':' in line)
    if fields.get('destination') not in ('default', '0.0.0.0', '::'):
        return []
    gateway = fields.get('gateway')
    return [Route(family, gateway if gateway and _gateway(gateway) else None)]


def discover_routes() -> tuple[list[Route], bool]:
    system = platform.system()
    routes, successes = [], 0
    for family in (4, 6):
        if system == 'Windows':
            cmd = ['route', 'print', f'-{family}']
            parser = parse_windows_routes
        elif system == 'Linux':
            cmd = ['ip', f'-{family}', 'route', 'show', 'default']
            parser = parse_ip_routes
        elif system == 'Darwin':
            cmd = ['route', '-n', 'get', '-inet' if family == 4 else '-inet6', 'default']
            parser = parse_macos_route
        else:
            return [], False
        result = run_command(cmd)
        if result is not None and result.returncode == 0:
            successes += 1
            routes.extend(parser(result.stdout, family))
    return routes, successes == 2


def gateway_check(routes: list[Route], complete: bool) -> tuple[Check, Check]:
    if routes:
        route = Check('default_route', 'ok', 'route_present')
    elif complete:
        route = Check('default_route', 'failed', 'no_default_route')
    else:
        route = Check('default_route', 'unavailable', 'route_query_unavailable')
    candidates = [r for r in routes if r.gateway][:3]
    if not candidates or not shutil.which('ping'):
        return route, Check('gateway', 'unavailable', 'no_gateway_or_ping')
    start = time.monotonic()
    for candidate in candidates:
        if platform.system() == 'Windows':
            cmd = ['ping', f'-{candidate.family}', '-n', '1', '-w', '1200', candidate.gateway]
        elif platform.system() == 'Darwin':
            cmd = ['ping6' if candidate.family == 6 else 'ping', '-c', '1', candidate.gateway]
        else:
            cmd = ['ping', f'-{candidate.family}', '-c', '1', '-W', '1', candidate.gateway]
        result = run_command(cmd, 2)
        if result is not None and result.returncode == 0:
            return route, Check('gateway', 'ok', 'icmp_reply', _ms(start))
    return route, Check('gateway', 'unknown', 'no_icmp_reply', _ms(start))


def _ms(start: float) -> int:
    return int(round((time.monotonic() - start) * 1000))


def _resolve_child(host: str) -> None:
    """Internal subprocess entry. OS DNS can block; isolate it with parent timeout."""
    try:
        info = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(item[4][0] for item in info))[:12]
        print(json.dumps({'addresses': addresses}))
    except socket.gaierror as exc:
        print(json.dumps({'error': 'name_not_found' if exc.errno == socket.EAI_NONAME else 'dns_error'}))
    except OSError:
        print(json.dumps({'error': 'dns_error'}))


def resolve_host(host: str, timeout: float, name: str) -> tuple[Check, list[str]]:
    start = time.monotonic()
    result = run_command([sys.executable, '-m', 'fixmyinternet', '--_resolve', host], timeout)
    if not result or result.returncode != 0:
        return Check(name, 'unknown', 'resolver_unavailable_or_timeout', _ms(start)), []
    try:
        data = json.loads(result.stdout)
        addresses = [a for a in data.get('addresses', []) if _gateway(a)]
        reason = data.get('error', 'dns_no_addresses')
    except (ValueError, TypeError, AttributeError):
        return Check(name, 'unknown', 'resolver_unavailable_or_timeout', _ms(start)), []
    if addresses:
        return Check(name, 'ok', 'resolved', _ms(start)), addresses
    if reason not in ('name_not_found', 'dns_error', 'dns_no_addresses'):
        reason = 'dns_error'
    return Check(name, 'failed', reason, _ms(start)), []


def https_check(host: str, addresses: list[str], timeout: float, name: str) -> Check:
    if not addresses:
        return Check(name, 'skipped', 'needs_dns')
    # Prefer alternating IPv4 and IPv6, limit total time. Direct connection (no proxy).
    addresses = sorted(addresses, key=lambda a: ':' in a)
    v4, v6 = [a for a in addresses if ':' not in a], [a for a in addresses if ':' in a]
    candidates = []
    while v4 or v6:
        if v4: candidates.append(v4.pop(0))
        if v6: candidates.append(v6.pop(0))
    candidates = candidates[:4]
    start = time.monotonic()
    errors = []
    for index, address in enumerate(candidates):
        remaining = timeout - (time.monotonic() - start)
        if remaining <= 0:
            break
        deadline = time.monotonic() + remaining / (len(candidates) - index)
        try:
            with socket.create_connection((address, 443), timeout=max(.1, deadline-time.monotonic())) as raw:
                raw.settimeout(max(.1, deadline-time.monotonic()))
                with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                    tls.settimeout(max(.1, deadline-time.monotonic()))
                    tls.sendall(f'HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: FixMyInternet/0.1\r\n\r\n'.encode('ascii'))
                    status_line = bytearray()
                    while b'\r\n' not in status_line and len(status_line) < 4096:
                        if time.monotonic() >= deadline:
                            raise TimeoutError()
                        tls.settimeout(max(.05, deadline - time.monotonic()))
                        chunk = tls.recv(1024)
                        if not chunk:
                            break
                        status_line.extend(chunk)
                    match = re.fullmatch(rb'HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?', bytes(status_line).split(b'\r\n', 1)[0])
                    if not match or b'\r\n' not in status_line:
                        errors.append('connection_or_http_error')
                        continue
                    status = int(match.group(1))
                    return Check(name, 'ok', f'http_{status}', _ms(start))
        except ssl.SSLCertVerificationError:
            errors.append('certificate_error')
        except ssl.SSLError:
            errors.append('tls_error')
        except (socket.timeout, TimeoutError):
            errors.append('connect_timeout')
        except ConnectionRefusedError:
            errors.append('connection_refused')
        except OSError:
            errors.append('connection_or_http_error')
    reason = 'certificate_error' if 'certificate_error' in errors else 'tls_error' if 'tls_error' in errors else errors[-1] if errors else 'connect_timeout'
    return Check(name, 'failed', reason, _ms(start))


def classify(checks: tuple[Check, ...]) -> tuple[str, str]:
    lookup = {c.name: c for c in checks}
    target = lookup['target_https']
    dns = lookup['target_dns']
    control = lookup.get('control_https')
    route = lookup['default_route']
    if target.state == 'ok':
        return 'target_reachable', 'high'
    if target.reason == 'certificate_error':
        return 'certificate_problem', 'medium'
    if control and control.state == 'ok':
        return ('target_name_problem' if dns.state == 'failed' else 'target_specific_problem'), 'medium'
    if route.state == 'failed':
        return 'missing_default_route', 'medium'
    if dns.state == 'failed' and lookup.get('control_dns', dns).state == 'failed':
        return 'possible_dns_or_connection_problem', 'low'
    if control and control.reason == 'certificate_error':
        return 'possible_certificate_problem', 'low'
    return 'unresolved_connectivity_problem', 'low'


class Cancelled(Exception):
    """The caller cancelled a diagnosis before its next probe."""


def diagnose(target: str, control: str | None = None, timeout: float = 6,
             route_query: Callable = discover_routes, resolver: Callable = resolve_host,
             https_probe: Callable = https_check, gateway_probe: Callable = gateway_check,
             cancelled: Callable[[], bool] = lambda: False,
             progress: Callable[[str], None] = lambda stage: None) -> Report:
    target = normalize_host(target)
    control = normalize_host(control) if control else None
    if control == target:
        raise ValueError('Control host must be different from target')
    if not 1 <= timeout <= 20:
        raise ValueError('Timeout must be between 1 and 20 seconds')
    def checkpoint(stage: str) -> None:
        if cancelled():
            raise Cancelled()
        progress(stage)
    checkpoint('default_route')
    routes = route_query()
    checkpoint('gateway')
    checks = list(gateway_probe(*routes))
    for label, host in [('target', target), ('control', control)]:
        if host is None:
            continue
        checkpoint(label+'_dns')
        dns, addresses = resolver(host, timeout, label+'_dns')
        checkpoint(label+'_https')
        checks.extend((dns, https_probe(host, addresses, timeout, label+'_https')))
    checkpoint('completed')
    result = tuple(checks)
    diagnosis, confidence = classify(result)
    return Report(diagnosis, confidence, result)
