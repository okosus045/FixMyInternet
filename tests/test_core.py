import json
import pathlib
import socket
import ssl
import subprocess
import sys
import unittest
from unittest.mock import patch, MagicMock

from fixmyinternet.core import (Cancelled, Check, Report, Route, classify, diagnose,
    discover_routes, gateway_check, https_check, normalize_host, parse_ip_routes,
    parse_macos_route, parse_windows_routes, resolve_host)
from fixmyinternet.__main__ import format_report


def basic(route='ok', dns='ok', https='failed', reason='connection_refused', control=None):
    checks=[Check('default_route',route,'route_present' if route=='ok' else 'no_default_route'), Check('gateway','unknown','no_icmp_reply'),Check('target_dns',dns,'resolved' if dns=='ok' else 'name_not_found'),Check('target_https',https,reason)]
    if control:
        checks.extend([Check('control_dns', control[0], 'resolved' if control[0]=='ok' else 'dns_error'),Check('control_https',control[1], control[2])])
    return tuple(checks)


class HostValidation(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_host(' EXAMPLE.COM. '),'example.com')
        self.assertEqual(normalize_host('пример.рф'),'xn--e1afmkfd.xn--p1ai')
    def test_reject_injection_or_invalid(self):
        for host in ('', 'https://x.com', 'user@host', 'host:444', '--help', 'x;foo', 'x..com', 'x\n.com','x y.com','a'*64+'.net','x.com/path','x.com?z'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                normalize_host(host)
    def test_compare_and_timeout(self):
        with self.assertRaises(ValueError): diagnose('example.com','EXAMPLE.com')
        with self.assertRaises(ValueError): diagnose('example.com',timeout=0)
        with self.assertRaises(ValueError): diagnose('example.com',timeout=float('nan'))


class RouteParsing(unittest.TestCase):
    def test_linux_v4(self):
        self.assertEqual(parse_ip_routes('default via 192.168.10.1 dev eth0 proto dhcp metric 100\n10.0.0.0/8 dev tun0',4),[Route(4,'192.168.10.1')])
    def test_linux_ipv6_and_scope(self):
        self.assertEqual(parse_ip_routes('default via fe80::1 dev eth0 proto ra metric 1\ndefault dev tun0',6),[Route(6,'fe80::1%eth0'), Route(6,None)])
    def test_windows_v4(self):
        data='''IPv4 Route Table\nNetwork Destination        Netmask          Gateway       Interface  Metric\n0.0.0.0        0.0.0.0      192.168.1.1     192.168.1.2    30\n0.0.0.0        0.0.0.0      On-link         10.1.1.1       5\n127.0.0.0   255.0.0.0      On-link         127.0.0.1      311'''
        self.assertEqual(parse_windows_routes(data,4),[Route(4,'192.168.1.1'),Route(4,None)])
    def test_windows_v6(self):
        self.assertEqual(parse_windows_routes('  17    281 ::/0                      fe80::a\n 1 331 ::1/128 On-link',6),[Route(6,'fe80::a%17')])
    def test_macos(self):
        self.assertEqual(parse_macos_route('route to: default\ndestination: default\ngateway: 10.0.0.1\ninterface: en0',4),[Route(4,'10.0.0.1')])
        self.assertEqual(parse_macos_route('route to: nowhere',4),[])
    @patch('fixmyinternet.core.shutil.which',return_value='/trusted/ping')
    @patch('fixmyinternet.core.run_command',return_value=subprocess.CompletedProcess([],1,'',''))
    def test_no_ping_reply_is_unknown(self,*_):
        route,gateway=gateway_check([Route(4,'192.168.1.1')],True)
        self.assertEqual(route.state,'ok');self.assertEqual(gateway.state,'unknown')
    def test_no_route_vs_partial_query(self):
        self.assertEqual(gateway_check([],True)[0].state,'failed')
        self.assertEqual(gateway_check([],False)[0].state,'unavailable')
    @patch('fixmyinternet.core.platform.system',return_value='Linux')
    @patch('fixmyinternet.core.run_command')
    def test_partial_route_query(self,run,*_):
        run.side_effect=[subprocess.CompletedProcess([],0,'default via 10.0.0.1 dev eth0',''),None]
        self.assertEqual(discover_routes(),([Route(4,'10.0.0.1')],False))


class Diagnosis(unittest.TestCase):
    def test_target_reachable_even_if_gateway_unavailable(self):
        self.assertEqual(classify(basic('failed','ok','ok','http_503')),('target_reachable','high'))
    def test_tls_failure_not_outage(self):
        self.assertEqual(classify(basic(https='failed',reason='certificate_error')),('certificate_problem','medium'))
    def test_control_works_target_dns_failed(self):
        self.assertEqual(classify(basic(dns='failed',https='skipped',reason='needs_dns', control=('ok','ok','http_200'))),('target_name_problem','medium'))
    def test_control_works_target_connect_failed(self):
        self.assertEqual(classify(basic(control=('ok','ok','http_401'))),('target_specific_problem','medium'))
    def test_default_route_missing(self):
        self.assertEqual(classify(basic(route='failed')),('missing_default_route','medium'))
    def test_dns_both_fail(self):
        self.assertEqual(classify(basic(dns='failed',https='skipped',reason='needs_dns',control=('failed','skipped','needs_dns'))),('possible_dns_or_connection_problem','low'))
    def test_cannot_blame_provider(self):
        self.assertEqual(classify(basic(control=('ok','failed','connect_timeout'))),('unresolved_connectivity_problem','low'))
    def test_full_fixture_and_redaction(self):
        seen=[]
        def resolver(host,timeout,name):
            seen.append(host);return Check(name,'ok','resolved'),['192.0.2.1']
        def https(host,addresses,timeout,name):
            return Check(name,'ok','http_204')
        def gateway(routes,complete):
            return Check('default_route','ok','route_present'),Check('gateway','unknown','no_icmp_reply')
        report=diagnose('private.example','comparison.invalid',route_query=lambda:([],False),resolver=resolver,https_probe=https,gateway_probe=gateway)
        self.assertEqual(seen,['private.example','comparison.invalid']);self.assertEqual(len(report.checks),6)
        raw=report.to_json();self.assertNotIn('private.example',raw);self.assertNotIn('192.0.2.1',raw)
        self.assertEqual(json.loads(raw)['schema'],1);self.assertIn('Выбранный сайт ответил',format_report(report,'ru'))
    def test_cancel_before_network(self):
        with self.assertRaises(Cancelled):
            diagnose('example.com',route_query=lambda:self.fail('unexpected route query'),cancelled=lambda:True)
    def test_cancel_after_dns(self):
        stopped=False
        def resolver(*args):
            nonlocal stopped;stopped=True;return Check('target_dns','ok','resolved'),['127.0.0.1']
        with self.assertRaises(Cancelled):
            diagnose('example.com',route_query=lambda:([],False),resolver=resolver,https_probe=lambda *args:self.fail('unexpected HTTPS'),cancelled=lambda:stopped)


class Probes(unittest.TestCase):
    def test_dns_localhost_actual(self):
        check,addresses=resolve_host('localhost',4,'target_dns');self.assertEqual(check.state,'ok');self.assertTrue({'127.0.0.1','::1'}.intersection(addresses))
    @patch('fixmyinternet.core.run_command',return_value=None)
    def test_dns_unavailable(self,*_):
        self.assertEqual(resolve_host('example.com',2,'target_dns')[0].state,'unknown')
    def test_skip_https_without_dns(self):
        self.assertEqual(https_check('example.com',[],1,'target_https').state,'skipped')
    @patch('fixmyinternet.core.socket.create_connection',side_effect=ConnectionRefusedError)
    def test_refused(self,*_):
        self.assertEqual(https_check('example.com',['192.0.2.1'],1,'target_https').reason,'connection_refused')
    @patch('fixmyinternet.core.socket.create_connection')
    @patch('fixmyinternet.core.ssl.create_default_context')
    def test_verified_http_status(self,context,sock):
        tls=context.return_value.wrap_socket.return_value.__enter__.return_value
        tls.recv.return_value=b'HTTP/1.1 403 Forbidden\r\n'
        result=https_check('example.com',['192.0.2.1'],1,'target_https')
        self.assertEqual(result.reason,'http_403');self.assertEqual(result.state,'ok')
        context.return_value.wrap_socket.assert_called_once_with(sock.return_value.__enter__.return_value,server_hostname='example.com')
        self.assertIn(b'HEAD / HTTP/1.1',tls.sendall.call_args.args[0])
    @patch('fixmyinternet.core.socket.create_connection')
    @patch('fixmyinternet.core.ssl.create_default_context')
    def test_tls_cert_rejected(self,context,sock):
        context.return_value.wrap_socket.side_effect=ssl.SSLCertVerificationError('invalid cert')
        self.assertEqual(https_check('example.com',['192.0.2.1'],1,'target_https').reason,'certificate_error')
    @patch('fixmyinternet.core.socket.create_connection')
    @patch('fixmyinternet.core.ssl.create_default_context')
    def test_not_http(self,context,sock):
        context.return_value.wrap_socket.return_value.__enter__.return_value.recv.side_effect=[b'not HTTP\r\n',b'']
        self.assertEqual(https_check('example.com',['192.0.2.1'],1,'target_https').state,'failed')


class EntryPoint(unittest.TestCase):
    def test_cli_version(self):
        proc=subprocess.run([sys.executable,'-m','fixmyinternet','--version'],capture_output=True,text=True,timeout=5)
        self.assertEqual(proc.returncode,0);self.assertEqual(proc.stdout.strip(),'0.1.0')
    def test_cli_invalid(self):
        proc=subprocess.run([sys.executable,'-m','fixmyinternet','https://invalid'],capture_output=True,text=True,timeout=5)
        self.assertEqual(proc.returncode,2)
    def test_cli_actual_dns_no_external_network(self):
        proc=subprocess.run([sys.executable,'-m','fixmyinternet','localhost','--timeout','1','--json'],capture_output=True,text=True,timeout=20)
        self.assertIn(proc.returncode,(0,1));payload=json.loads(proc.stdout)
        self.assertEqual(payload['checks'][2]['state'],'ok');self.assertNotIn('localhost',proc.stdout)


if __name__=='__main__':unittest.main()
