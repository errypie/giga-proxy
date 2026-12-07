"""Имитация бэкенда GigaCode для тестов: вход по device_code, config и чат.

Запуск вручную:  python3 tests/fake_backend.py --port 9900
Подтвердить вход: откройте ссылку /connect?code=... из прокси — имитация сразу считает вход выполненным.
"""
from __future__ import annotations

import argparse
import base64
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def fake_jwt(claims: dict) -> str:
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return "{}.{}.sig".format(part({"alg": "none"}), part(claims))


class FakeBackend(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int = 0, ttl: int = 600):
        super().__init__(("127.0.0.1", port), _Handler)
        self.ttl = ttl
        self.confirmed = set()       # подтверждённые device_code
        self.tokens = {}             # token -> expires_at
        self.auth_bodies = []        # тела запросов /auth/plugin
        self.chat_bodies = []
        self.revoke_next_chat = False
        self.lock = threading.Lock()

    @property
    def base(self) -> str:
        return "http://127.0.0.1:{}".format(self.server_port)

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self


class _Handler(BaseHTTPRequestHandler):
    server: FakeBackend

    def log_message(self, *args):
        pass

    def _json(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _token_ok(self) -> bool:
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        with self.server.lock:
            exp = self.server.tokens.get(token)
        return exp is not None and time.time() < exp

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/connect":
            code = urllib.parse.parse_qs(url.query).get("code", [""])[0]
            with self.server.lock:
                self.server.confirmed.add(code)
            return self._json(200, {"connected": True})
        if url.path == "/api/v2/config":
            if not self._token_ok():
                return self._json(401, {"error": "unauthorized"})
            return self._json(200, {"chat": {"url": self.server.base + "/api/v2/chat/completions",
                                             "models": [{"model": "Fake-1"}, {"model": "Fake-2"}]}})
        self._json(404, {"error": "not_found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        data = json.loads(raw or b"{}")
        if self.path == "/api/v2/auth/plugin":
            with self.server.lock:
                self.server.auth_bodies.append(data)
                ok = data.get("device_code") in self.server.confirmed
            if not ok:
                return self._json(401, {"error": "authorization_pending"})
            token = fake_jwt({"iss": self.server.base, "login": data.get("login"), "device_code": data["device_code"],
                              "exp": int(time.time()) + self.server.ttl, "n": time.time()})
            with self.server.lock:
                self.server.tokens[token] = time.time() + self.server.ttl
            return self._json(200, {"access_token": token, "token_type": "Bearer", "expires_in": self.server.ttl})
        if self.path == "/api/v2/chat/completions":
            with self.server.lock:
                revoke, self.server.revoke_next_chat = self.server.revoke_next_chat, False
                self.server.chat_bodies.append(data)
            if revoke or not self._token_ok():
                return self._json(401, {"error": "token_expired"})
            text = "echo: " + str((data.get("messages") or [{}])[-1].get("content", ""))
            if not data.get("stream"):
                return self._json(200, {"id": "x", "object": "chat.completion", "model": data.get("model"),
                                        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
                                                     "finish_reason": "stop"}]})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for piece in (text[:4], text[4:], None):
                payload = "[DONE]" if piece is None else json.dumps(
                    {"choices": [{"index": 0, "delta": {"content": piece}}]})
                chunk = "data: {}\n\n".format(payload).encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            return
        self._json(404, {"error": "not_found"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9900)
    ap.add_argument("--ttl", type=int, default=600)
    a = ap.parse_args()
    srv = FakeBackend(a.port, a.ttl)
    print("fake GigaCode backend:", srv.base, flush=True)
    srv.serve_forever()
