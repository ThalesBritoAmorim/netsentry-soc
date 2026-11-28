"""Testes basicos de seguranca da API do daemon (sem Scapy/PostgreSQL reais).

Rodar a partir da raiz do projeto:  python3 -m unittest discover -s tests -v
"""
import importlib.util
import json
import os
import sys
import threading
import types
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = "token-de-teste-123"


def _load_daemon():
    # Stubs para nao depender de scapy/psycopg2 nem de rede real
    scapy = types.ModuleType("scapy")
    scapy_all = types.ModuleType("scapy.all")
    for name in ("ARP", "IP", "TCP", "UDP", "DNS", "Ether", "BOOTP", "DHCP"):
        setattr(scapy_all, name, type(name, (), {}))
    scapy_all.sniff = lambda *a, **k: None
    sys.modules["scapy"] = scapy
    sys.modules["scapy.all"] = scapy_all
    psycopg2 = types.ModuleType("psycopg2")

    def _no_db(*a, **k):
        raise RuntimeError("sem banco nos testes")

    psycopg2.connect = _no_db
    sys.modules["psycopg2"] = psycopg2

    os.environ["NETSENTRY_API_TOKEN"] = TOKEN
    os.environ["ALLOWED_ORIGINS"] = "http://painel.permitido:3000"
    spec = importlib.util.spec_from_file_location("daemon_monitor", os.path.join(ROOT, "daemon_monitor.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


daemon = _load_daemon()


class ParserTests(unittest.TestCase):
    def test_mitigation_accepts_playbook_formats(self):
        steps = daemon.parse_mitigation_command(
            "sudo iptables -I INPUT -m mac --mac-source aa:bb:cc:dd:ee:ff -j DROP && "
            "sudo iptables -I FORWARD -m mac --mac-source aa:bb:cc:dd:ee:ff -j DROP")
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0][0], "iptables")
        self.assertEqual(daemon.parse_mitigation_command("ip route add blackhole 10.0.0.5/32"),
                         [["ip", "route", "add", "blackhole", "10.0.0.5/32"]])

    def test_mitigation_rejects_injection(self):
        for bad in ("iptables -L; rm -rf /", "iptables -L | sh", "iptables $(id)", "iptables `id`",
                    "iptables -L > /etc/passwd", "rm -rf /", "iptables -L && curl x", "echo iptables"):
            self.assertIsNone(daemon.parse_mitigation_command(bad), bad)

    def test_ip_and_mac_validation(self):
        self.assertTrue(daemon.is_valid_ip("192.168.0.10"))
        self.assertFalse(daemon.is_valid_ip("1.2.3.4; id"))
        self.assertTrue(daemon.is_valid_mac("AA:bb:cc:dd:ee:ff"))
        self.assertFalse(daemon.is_valid_mac("aa:bb:cc:dd:ee:ff;id"))

    def test_ssrf_guard(self):
        self.assertTrue(daemon.is_blocked_scan_host("127.0.0.1"))
        self.assertTrue(daemon.is_blocked_scan_host("169.254.169.254"))
        self.assertTrue(daemon.is_blocked_scan_host("0.0.0.0"))
        self.assertFalse(daemon.is_blocked_scan_host("192.168.0.20"))  # LAN continua permitida

    def test_alert_cooldown(self):
        self.assertTrue(daemon.should_alert(("t", 1)))
        self.assertFalse(daemon.should_alert(("t", 1)))


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.calls = []
        daemon.run_args = lambda args, timeout=30: (cls.calls.append(args) or
                                                    types.SimpleNamespace(returncode=1, stdout="", stderr=""))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), daemon.RestApiHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def req(self, path, body=None, headers=None, method=None):
        h = {"X-NetSentry-Token": TOKEN}
        h.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        r = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode()

    def test_requires_token(self):
        self.assertEqual(self.req("/api/status", headers={"X-NetSentry-Token": ""})[0], 401)
        self.assertEqual(self.req("/api/status", headers={"X-NetSentry-Token": "errado"})[0], 401)
        self.assertEqual(self.req("/api/exec", {"command": "id"}, headers={"X-NetSentry-Token": ""})[0], 401)
        self.assertEqual(self.req("/api/status")[0], 200)
        self.assertEqual(self.req("/api/status", headers={"X-NetSentry-Token": "", "Authorization": "Bearer " + TOKEN})[0], 200)

    def test_rejects_foreign_origin_and_no_wildcard_cors(self):
        code, headers, _ = self.req("/api/status", headers={"Origin": "http://site-malicioso.com"})
        self.assertEqual(code, 403)
        self.assertNotEqual(headers.get("Access-Control-Allow-Origin"), "*")
        code, headers, _ = self.req("/api/status", headers={"Origin": "http://painel.permitido:3000"})
        self.assertEqual(code, 200)
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://painel.permitido:3000")

    def test_same_origin_allowed(self):
        host = self.base.replace("http://", "")
        self.assertEqual(self.req("/api/status", headers={"Origin": self.base, "Host": host})[0], 200)

    def test_requires_json_content_type(self):
        r = urllib.request.Request(self.base + "/api/exec", data=b'{"command":"id"}',
                                   headers={"X-NetSentry-Token": TOKEN, "Content-Type": "text/plain"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(r, timeout=10)
        self.assertEqual(ctx.exception.code, 415)

    def test_unblock_rejects_injection(self):
        self.calls.clear()
        code, _, _ = self.req("/api/unblock", {"ip": "1.2.3.4; touch /tmp/pwned"})
        self.assertEqual(code, 400)
        self.assertEqual(self.calls, [])

    def test_unblock_valid_ip_uses_argv(self):
        self.calls.clear()
        code, _, body = self.req("/api/unblock", {"ip": "10.0.0.9"})
        self.assertEqual(code, 200)
        self.assertTrue(all(isinstance(c, list) for c in self.calls))
        self.assertIn(["iptables", "-D", "INPUT", "-s", "10.0.0.9", "-j", "DROP"], self.calls)

    def test_mitigate_rejects_chained_shell(self):
        self.calls.clear()
        code, _, _ = self.req("/api/mitigate", {"command": "iptables -L; id"})
        self.assertEqual(code, 400)
        self.assertEqual(self.calls, [])

    def test_mitigate_runs_without_shell(self):
        self.calls.clear()
        code, _, _ = self.req("/api/mitigate", {"command": "sudo iptables -A INPUT -s 10.9.9.9 -j DROP"})
        self.assertEqual(code, 200)
        self.assertEqual(self.calls[0][-7:], ["iptables", "-A", "INPUT", "-s", "10.9.9.9", "-j", "DROP"])

    def test_exec_still_works_for_authenticated_user(self):
        code, _, body = self.req("/api/exec", {"command": "echo netsentry-ok"})
        self.assertEqual(code, 200)
        self.assertIn("netsentry-ok", json.loads(body)["output"])

    def test_web_scan_blocks_metadata(self):
        code, _, _ = self.req("/api/web-scan", {"targetUrl": "http://169.254.169.254/latest/meta-data/"})
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
