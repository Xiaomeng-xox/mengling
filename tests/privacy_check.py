"""Local privacy regression checks. No connections or credentials required."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "android/app/src/main"
JAVA = APP / "java/com/example/mengling"
SERVER = ROOT / "server/src"


class PrivacyPolicy(unittest.TestCase):
    def test_tcp_ping_policy(self):
        ui = (JAVA / "MainActivity.java").read_text(encoding="utf-8")
        ping = ui.split("private void tcpPing()", 1)[1].split("pingBusy = true;", 1)[0]
        self.assertRegex(ping, r"if \(chosen\.echBlocked\)\s*\{[^{}]*return;\s*\}")
        self.assertNotRegex(ping, r"EncryptedDns|new Thread|\.connect\(|getByName\(")

    def test_log_export(self):
        script = (ROOT / "server/ML").read_text(encoding="utf-8")
        code = script.split("<<'LOG'\n", 1)[1].split("\nLOG\n", 1)[0]
        self.assertIn("'/var/log/mengling/'+node", code)
        code = code.replace("'/var/log/mengling/'+node", "'.'")
        with tempfile.TemporaryDirectory() as folder:
            def export():
                return subprocess.run([sys.executable, "-I", "-", "fixture", "5"],
                                      input=code.encode(), cwd=folder, capture_output=True, timeout=5)
            for name in ["critical.log"] + [f"critical.{i}.log" for i in range(1, 4)]:
                Path(folder, name).write_bytes(
                    b"ts_ms=120 WARN stage=h2_accept reason=h2_reset:private.test ms=7\n"
                    b"ts_ms=121 INFO flow=400 kind=udp outcome=error up=49 token=12345\n"
                    b"WARN critical_log_dropped=2\n"
                    b"ts_ms=122 WARN stage=private.test key=secret url=ml://private.test\n"
                    b"ts_ms=123 WARN stage=pressure host=private.test reason=secret http=401\n"
                    b"\xff\x1b[31mprivate.test\n"
                    b"ts_ms=124 WARN stage=pressure ms=987")
            result = export()
            self.assertEqual(result.returncode, 0)
            lines = [line for line in result.stdout.splitlines() if line and not line.startswith(b"===")]
            self.assertEqual(lines, [
                b"ts_ms=0 WARN stage=h2_accept reason=h2_reset ms=7",
                b"ts_ms=0 INFO kind=udp outcome=error up=49",
                b"WARN critical_log_dropped=2",
                b"ts_ms=0 WARN stage=pressure http=401"] * 4)
            Path(folder, "critical.log").write_bytes(b"x" * 16385)
            self.assertNotEqual(export().returncode, 0)

    def test_edit_guard(self):
        ui = (JAVA / "MainActivity.java").read_text(encoding="utf-8")
        edit = ui.split("next.validateImport();", 1)[1].split("nodes.set(index, next)", 1)[0]
        self.assertIn("next.echPolicy != n.echPolicy", edit)
        self.assertIn("n.id.equals(NodeTraffic.activeId())", edit)

    def test_public_response(self):
        from email.message import Message
        from site_check import check_public_response
        headers = Message()
        headers["Content-Type"] = "text/html"
        check_public_response(headers, b"<p>public page</p>")
        for marker in (b"ml://example.test", b"ML%3a%2f%2fexample.test", b"auth_id=123",
                       b"ech%255Fconfig%253D123", b"X-ML-Ticket: value", b"auth_id%3D42", b"-----BEGIN PRIVATE KEY-----", b"-----BEGIN EC PRIVATE KEY-----"):
            with self.assertRaisesRegex(ValueError, "^private material in public response$"):
                check_public_response(headers, marker)
        for key in ("X-ML-Ticket", "Authorization", "Set-Cookie"):
            headers[key] = "secret"
            with self.assertRaisesRegex(ValueError, "^private response header$"):
                check_public_response(headers, b"public")
            del headers[key]

    def test_h2_config(self):
        client = (JAVA / "AuthClient.java").read_text(encoding="utf-8")
        server = (SERVER / "main.rs").read_text(encoding="utf-8")
        self.assertIn(".tlsVersions(TlsVersion.TLS_1_3)", client)
        self.assertIn(".with_protocol_versions(&[&rustls::version::TLS13])", server)
        self.assertEqual(re.findall(r"tls\.max_early_data_size\s*=\s*([^;]+);", server), ["0"])
        self.assertRegex(server, r"if cfg\.require_hybrid_kem\s*\{\s*tls\.send_tls13_tickets = 0;")
        self.assertNotRegex(client, r"setUseEarlyData\([^;]*true\)")

    def test_h3_config(self):
        client = (APP / "cpp/mlh3.c").read_text(encoding="utf-8")
        server = (SERVER / "h3_listener.rs").read_text(encoding="utf-8")
        self.assertNotRegex(client, r"quiche_(?:config_enable_early_data|conn_set_session)\s*\(")
        self.assertNotRegex(server, r"\.(?:enable_early_data|set_session)\s*\(")
        self.assertLess(client.index("if (!quiche_conn_is_established(s->q))"),
                        client.index("quiche_h3_conn_new_with_transport("))
        self.assertLess(server.index("if !self.quic.is_established()"),
                        server.index("h3::Connection::with_transport("))


if __name__ == "__main__":
    unittest.main()
