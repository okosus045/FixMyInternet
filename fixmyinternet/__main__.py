"""Command-line entrypoint and optional native Tkinter interface."""
from __future__ import annotations

import argparse
import sys
from . import __version__
from .core import _resolve_child, diagnose, normalize_host, Report

SUMMARIES = {
    'target_reachable': ('The selected site responded over HTTPS. This does not prove that every service works.', 'Выбранный сайт ответил по HTTPS. Это не доказывает доступность всех сервисов.'),
    'certificate_problem': ('The TLS certificate could not be verified. Check the system clock, proxy and site certificate. Do not ignore certificate warnings.', 'Не удалось проверить TLS-сертификат. Проверьте часы, прокси и сертификат сайта. Не игнорируйте предупреждения о сертификатах.'),
    'target_name_problem': ('The comparison site responded, but the selected name did not resolve. Check its spelling or DNS configuration.', 'Сайт сравнения ответил, но имя выбранного сайта не разрешилось. Проверьте адрес или DNS.'),
    'target_specific_problem': ('The comparison site responded but the selected site did not. The issue may be specific to the site, route, or service.', 'Сайт сравнения ответил, выбранный сайт недоступен. Возможна проблема с сайтом, маршрутом или сервисом.'),
    'missing_default_route': ('No default route was observed. Check your Wi-Fi/Ethernet connection and router; VPN or policy routing may affect this result.', 'Не обнаружен маршрут по умолчанию. Проверьте Wi-Fi/Ethernet и роутер. VPN и особые маршруты могут влиять на результат.'),
    'possible_dns_or_connection_problem': ('DNS failed. This can be caused by a resolver, network outage, or a nonexistent name. Compare another device before changing settings.', 'Ошибка DNS. Возможны неполадки резолвера, сети или неверное имя. Сначала сравните с другим устройством.'),
    'possible_certificate_problem': ('The comparison site had a TLS verification failure. Check clock, proxy and certificate settings.', 'Ошибка проверки TLS на сайте сравнения. Проверьте часы, прокси и сертификаты.'),
    'unresolved_connectivity_problem': ('The available evidence does not establish a cause. Check another device and try a different comparison site. Missing ICMP replies alone do not prove a router failure.', 'Данных недостаточно для установления причины. Проверьте другое устройство и сайт сравнения. Отсутствие ответа ICMP само по себе не доказывает неисправность роутера.'),
}


def format_report(report: Report, language: str) -> str:
    ru = language == 'ru'
    labels = {'default_route': 'Маршрут по умолчанию', 'gateway': 'Шлюз (ICMP)', 'target_dns': 'DNS сайта', 'target_https': 'HTTPS сайта', 'control_dns': 'DNS сравнения', 'control_https': 'HTTPS сравнения'}
    states = {'ok': 'успех', 'failed': 'ошибка', 'unknown': 'неясно', 'skipped': 'пропуск', 'unavailable': 'недоступно'}
    reasons = {'route_present':'маршрут найден','no_default_route':'маршрут не найден','route_query_unavailable':'не удалось полностью прочитать маршруты','icmp_reply':'получен ответ','no_icmp_reply':'нет ответа (ICMP может блокироваться)','no_gateway_or_ping':'нет шлюза или утилиты ping','resolved':'имя разрешено','resolver_unavailable_or_timeout':'резолвер недоступен или истёк тайм-аут','name_not_found':'имя не найдено','dns_error':'ошибка DNS','dns_no_addresses':'нет адресов','needs_dns':'нужен успешный DNS','certificate_error':'сертификат не проверен','tls_error':'ошибка TLS','connect_timeout':'тайм-аут','connection_refused':'соединение отклонено','connection_or_http_error':'ошибка соединения или HTTP'}
    lines = [SUMMARIES[report.diagnosis][int(ru)], ('Уверенность: ' if ru else 'Confidence: ') + ({'high':'высокая','medium':'средняя','low':'низкая'}[report.confidence] if ru else report.confidence), '']
    for check in report.checks:
        name = labels.get(check.name, check.name) if ru else check.name.replace('_', ' ')
        state = states.get(check.state, check.state) if ru else check.state
        reason = reasons.get(check.reason, check.reason.replace('_',' ')) if ru else check.reason.replace('_',' ')
        duration = f' ({check.milliseconds} ms)' if check.milliseconds is not None else ''
        lines.append(f'{name}: {state} — {reason}{duration}')
    lines.extend(['', 'Отчёт не содержит имён сайтов, IP-адресов или учётных данных.' if ru else 'Report omits site names, IP addresses and credentials.'])
    return '\n'.join(lines)


def launch_gui(language: str) -> int:
    from .gui import launch
    return launch(language)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == '--_resolve':
        try: _resolve_child(normalize_host(argv[1])); return 0
        except ValueError: return 2
    parser = argparse.ArgumentParser(description='Read-only internet diagnostic. It sends DNS and HTTPS requests to selected hosts; nothing is uploaded.')
    parser.add_argument('target',nargs='?',help='hostname to check (no URL path)')
    parser.add_argument('--control',help='optional independent comparison hostname')
    parser.add_argument('--timeout',type=float,default=6,help='seconds for each DNS/HTTPS stage, 1–20 (default: 6)')
    parser.add_argument('--lang',choices=['en','ru'],default='en')
    parser.add_argument('--json',action='store_true',help='print redacted JSON')
    parser.add_argument('--gui',action='store_true',help='open native Tk interface')
    parser.add_argument('--version',action='version',version=__version__)
    args = parser.parse_args(argv)
    if args.gui: return launch_gui(args.lang)
    if not args.target: parser.error('specify a hostname or --gui')
    try: report = diagnose(args.target,args.control,args.timeout)
    except ValueError as exc: parser.error(str(exc))
    print(report.to_json() if args.json else format_report(report,args.lang))
    return 0 if report.diagnosis == 'target_reachable' else 1


if __name__ == '__main__':
    raise SystemExit(main())
