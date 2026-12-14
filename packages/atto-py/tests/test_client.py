import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from atto import AttoClient, AttoError


class FakeAtto(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if self.headers.get("authorization") != "Bearer k":
            return self._send(401, {"error": "API key required"})
        if self.path == "/v1/verdict":
            return self._send(200, {"decision": "block" if body.get("action") == "install" else "allow", "echo": body})
        self._send(404, {"error": "not found"})

    def do_GET(self):
        if self.path.startswith("/v1/feed/lookup?"):
            return self._send(200, {"listed": False, "path": self.path})
        self._send(404, {"error": "not found"})


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = HTTPServer(("127.0.0.1", 0), FakeAtto)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_verdict(self):
        c = AttoClient(self.base, api_key="k")
        d = c.verdict(package="npm:lodahs", action="install", receipt=True)
        self.assertEqual(d["decision"], "block")
        self.assertEqual(d["echo"], {"package": "npm:lodahs", "action": "install", "receipt": True})

    def test_errors(self):
        with self.assertRaises(AttoError) as e:
            AttoClient(self.base, api_key="wrong").verdict(url="https://x.example")
        self.assertEqual(e.exception.status, 401)
        self.assertIn("API key", str(e.exception))

    def test_query(self):
        r = AttoClient(self.base).feed_lookup("https://x.example/a b")
        self.assertIn("url=https%3A%2F%2Fx.example%2Fa+b", r["path"])

    def test_unreachable(self):
        with self.assertRaises(AttoError):
            AttoClient("http://127.0.0.1:9", timeout=2).check("https://x.example")


if __name__ == "__main__":
    unittest.main()
