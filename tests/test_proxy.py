"""python3 -m unittest discover -s tests"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fake_backend import FakeBackend  # noqa: E402
from gigacode_proxy.auth import AuthError, Profile, StateFile, TokenManager, normalize_base  # noqa: E402
from gigacode_proxy.server import ProxyServer  # noqa: E402


def confirm(backend: FakeBackend, tm: TokenManager):
    """Имитация входа в браузере: открыть ссылку подтверждения."""
    url = tm.login_url()
    assert url and url.startswith(backend.base + "/connect?")
    urllib.request.urlopen(url).read()


class NormalizeTest(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(normalize_base("gigacode.sberbank.ru"), "https://gigacode.sberbank.ru")
        self.assertEqual(normalize_base("https://gigacode.sberbank.ru/api/v2/config"), "https://gigacode.sberbank.ru")
        self.assertEqual(normalize_base("https://gigacode.ru/connect/"), "https://gigacode.ru")
        self.assertEqual(normalize_base("http://127.0.0.1:9000"), "http://127.0.0.1:9000")
        for bad in ("", "http://example.com", "ftp://x", "https://u:p@host", "https://host/?a=1"):
            with self.assertRaises(ValueError, msg=bad):
                normalize_base(bad)

    def test_public_login_page(self):
        tm = TokenManager(Profile(base="https://gigacode.ru", login="me", device_code="ab" * 32, env_name="mac"))
        self.assertTrue(tm.login_url().startswith("https://gitverse.ru/services/gigacode/add-account?code="))
        self.assertIn("ide=cli%2Fmac", tm.login_url())


class AuthFlowTest(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend().start()
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "sub", "state.json")

    def tearDown(self):
        self.backend.shutdown()
        self.backend.server_close()

    def test_login_then_token_config_and_persist(self):
        tm = TokenManager.from_state_file(self.state)
        with self.assertRaises(AuthError) as cm:
            tm.token()
        self.assertFalse(cm.exception.needs_login)  # не настроен
        tm.configure(self.backend.base, "user@sigma.sbrf.ru")
        url = tm.start_login()
        self.assertEqual(tm.status()["state"], "needs_login")
        self.assertEqual(tm.status()["loginUrl"], url)
        with self.assertRaises(AuthError) as cm:
            tm.token()
        self.assertTrue(cm.exception.needs_login)
        confirm(self.backend, tm)
        self.assertTrue(tm.wait_for_login(5, poll=0.1))
        self.assertEqual(tm.models(), ["Fake-1", "Fake-2"])
        self.assertEqual(tm.chat_url(), self.backend.base + "/api/v2/chat/completions")
        st = tm.status()
        self.assertEqual(st["state"], "ready")
        self.assertIsNone(st["loginUrl"])
        self.assertNotIn(tm.profile.device_code, json.dumps(st))
        body = self.backend.auth_bodies[-1]
        self.assertEqual(body["login"], "user@sigma.sbrf.ru")
        self.assertEqual(body["plugin_name"], "cli")
        for key in ("env_name", "env_version", "plugin_version"):
            self.assertTrue(body[key], key)
        # файл состояния: только владелец, device_code сохранён, токена нет
        mode = stat.S_IMODE(os.stat(self.state).st_mode)
        self.assertEqual(mode, 0o600)
        with open(self.state) as f:
            saved = json.load(f)
        self.assertEqual(saved["device_code"], tm.profile.device_code)
        self.assertNotIn("token", json.dumps(saved).replace("device_code", ""))
        # новый процесс с тем же файлом входит без браузера
        tm2 = TokenManager.from_state_file(self.state)
        self.assertTrue(tm2.token())
        self.assertEqual(tm2.status()["state"], "ready")

    def test_refresh_before_expiry(self):
        self.backend.ttl = 3
        tm = TokenManager(Profile(base=self.backend.base, login="u"), refresh_buffer=2)
        tm.start_login()
        confirm(self.backend, tm)
        first = tm.token()
        import time
        time.sleep(1.2)
        self.assertNotEqual(tm.token(), first)  # осталось меньше буфера — обновил заранее

    def test_change_account_needs_new_login(self):
        tm = TokenManager(Profile())
        tm.configure(self.backend.base, "a@x")
        tm.start_login()
        code = tm.profile.device_code
        tm.configure(self.backend.base, "A@X")  # тот же логин другим регистром
        self.assertEqual(tm.profile.device_code, code)
        tm.configure(self.backend.base, "b@x")
        self.assertEqual(tm.profile.device_code, "")

    def test_background_catches_login(self):
        tm = TokenManager(Profile(base=self.backend.base, login="u"))
        import gigacode_proxy.auth as auth_mod
        old = auth_mod.LOGIN_POLL
        auth_mod.LOGIN_POLL = 0.1
        try:
            tm.start_login()
            tm.start_background()
            confirm(self.backend, tm)
            import time
            deadline = time.time() + 5
            while tm.status()["state"] != "ready" and time.time() < deadline:
                time.sleep(0.05)
            self.assertEqual(tm.status()["state"], "ready")
            self.assertEqual(tm.status()["models"], ["Fake-1", "Fake-2"])
        finally:
            auth_mod.LOGIN_POLL = old
            tm.stop()


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend().start()
        self.tm = TokenManager(Profile(base=self.backend.base, login="u@x"))
        self.tm.start_login()
        confirm(self.backend, self.tm)
        self.tm.token()
        self.start_proxy()

    def start_proxy(self, **kw):
        self.proxy = ProxyServer(("127.0.0.1", 0), self.tm, log=None, **kw)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:{}".format(self.proxy.server_port)

    def tearDown(self):
        for srv in (self.proxy, self.backend):
            srv.shutdown()
            srv.server_close()

    def req(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        r = urllib.request.Request(self.url + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def test_models(self):
        status, _, body = self.req("GET", "/v1/models")
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in json.loads(body)["data"]], ["Fake-1", "Fake-2"])
        status, _, _ = self.req("GET", "/proxy/v1/models")  # старый адрес из gigacode-serve
        self.assertEqual(status, 200)

    def test_chat_plain_and_default_model(self):
        status, _, body = self.req("POST", "/v1/chat/completions",
                                   {"messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["choices"][0]["message"]["content"], "echo: hi")
        self.assertEqual(self.backend.chat_bodies[-1]["model"], "Fake-1")
        self.req("POST", "/v1/chat/completions", {"model": "Fake-2", "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(self.backend.chat_bodies[-1]["model"], "Fake-2")

    def test_chat_stream(self):
        status, headers, body = self.req("POST", "/v1/chat/completions",
                                         {"model": "Fake-1", "stream": True,
                                          "messages": [{"role": "user", "content": "stream me"}]})
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", headers["Content-Type"])
        text = "".join(json.loads(line[6:])["choices"][0]["delta"]["content"]
                       for line in body.decode().splitlines() if line.startswith("data: {"))
        self.assertEqual(text, "echo: stream me")
        self.assertIn("data: [DONE]", body.decode())

    def test_retry_on_revoked_token(self):
        self.backend.revoke_next_chat = True
        before = len(self.backend.auth_bodies)
        status, _, body = self.req("POST", "/v1/chat/completions", {"messages": [{"role": "user", "content": "r"}]})
        self.assertEqual(status, 200, body)
        self.assertEqual(len(self.backend.auth_bodies), before + 1)

    def test_host_and_origin_checks(self):
        status, _, body = self.req("GET", "/v1/models", headers={"Host": "evil.example:80"})
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "forbidden_host")
        status, _, body = self.req("POST", "/v1/chat/completions", {"messages": []},
                                   headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.req("POST", "/auth/logout", {}, headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        self.assertTrue(self.tm.profile.device_code)

    def test_api_key(self):
        self.proxy.shutdown()
        self.proxy.server_close()
        self.start_proxy(api_key="s3cret")
        self.assertEqual(self.req("GET", "/v1/models")[0], 401)
        self.assertEqual(self.req("GET", "/v1/models", headers={"Authorization": "Bearer nope"})[0], 401)
        self.assertEqual(self.req("GET", "/v1/models", headers={"Authorization": "Bearer s3cret"})[0], 200)

    def test_needs_login_error_carries_link(self):
        self.tm.logout()
        status, _, body = self.req("GET", "/v1/models")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["error"]["code"], "needs_login")
        status, _, body = self.req("POST", "/auth/login", {"base": self.backend.base, "login": "u@x"})
        st = json.loads(body)
        self.assertEqual(st["state"], "needs_login")
        self.assertTrue(st["loginUrl"].startswith(self.backend.base + "/connect?code="))
        status, _, body = self.req("GET", "/v1/models")
        self.assertIn("loginUrl", json.loads(body)["error"])
        urllib.request.urlopen(st["loginUrl"]).read()
        self.assertEqual(self.req("GET", "/v1/models")[0], 200)

    def test_status_and_page(self):
        status, _, body = self.req("GET", "/auth/status")
        st = json.loads(body)
        self.assertEqual(st["state"], "ready")
        self.assertTrue(st["endpoint"].endswith("/v1"))
        status, headers, body = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"GigaCode Proxy", body)


class StateFileTest(unittest.TestCase):
    def test_missing_file_is_empty_profile(self):
        self.assertEqual(StateFile(os.path.join(tempfile.mkdtemp(), "none.json")).load(), Profile())


if __name__ == "__main__":
    unittest.main()
