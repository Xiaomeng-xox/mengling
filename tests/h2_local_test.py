"""Exercise the loopback observer against disposable TLS endpoints."""
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest


class HandshakeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.tmp = Path(directory.name)
        source = Path(__file__).resolve().with_name("h2_handshake.c")
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-O2", source, "-o",
                        "observe", "-lssl", "-lcrypto"], cwd=cls.tmp, check=True)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:prime256v1", "-keyout", "key", "-out", "cert",
                        "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-days", "1"], cwd=cls.tmp, check=True, capture_output=True)

    def run_case(self, tickets=2, alpn="h2", host="localhost"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.tmp / "cert", self.tmp / "key")
        ctx.num_tickets = tickets
        ctx.set_alpn_protocols([alpn])
        done = threading.Event()
        seen = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(0.2)

            def serve():
                while not done.is_set():
                    try:
                        conn, _ = listener.accept()
                        conn.settimeout(4)
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            seen.append(tls.session_reused)
                            tls.sendall(b"\0\0\0\x04\0\0\0\0\0")
                            tls.recv(1)
                    except OSError:
                        continue

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                result = subprocess.run(["./observe", str(listener.getsockname()[1]), "cert"],
                                        input=host + "\n", cwd=self.tmp, text=True,
                                        capture_output=True, timeout=12)
            finally:
                done.set()
                thread.join()
        self.assertNotIn(host, result.stdout + result.stderr)
        return result, seen

    def test_resume(self):
        result, seen = self.run_case()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(seen, [False, True])
        self.assertEqual(result.stdout.count("server_key_share=1"), 2)
        self.assertIn("ticket_early_data=disabled", result.stdout)

    def test_no_ticket(self):
        result, seen = self.run_case(tickets=0)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(seen, [False])
        self.assertIn("resumption=not_observed", result.stdout)

    def test_hostname(self):
        self.assertEqual(self.run_case(host="wrong.test")[0].returncode, 1)

    def test_alpn(self):
        self.assertEqual(self.run_case(alpn="http/1.1")[0].returncode, 1)


if __name__ == "__main__":
    unittest.main()
