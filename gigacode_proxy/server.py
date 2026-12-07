"""OpenAI-совместимый HTTP-прокси к модели GigaCode со свежим токеном.

Клиент берёт любой статический ключ, а прокси на каждый запрос подставляет действующий
токен GigaCode. Маршруты:

    GET  /v1/models               каталог моделей из конфигурации бэкенда
    POST /v1/chat/completions     запрос к модели как есть, с потоком (stream) и без
    GET  /auth/status             состояние входа без секретов
    POST /auth/login              {base, login} → ссылка для входа в браузере
    POST /auth/refresh            обновить токен сейчас
    POST /auth/logout             забыть вход
    GET  /health                  жив ли прокси и готов ли токен
    GET  /                        страница настройки
"""
from __future__ import annotations

import hmac
import json
import os
import re
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from .auth import LOOPBACK, AuthError, TokenManager

MAX_BODY = 10 * 1024 * 1024
UPSTREAM_TIMEOUT = 600
PAGE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "page.html")
# Имена, которые клиенты шлют «по умолчанию»: их заменяем на модель из каталога
ALIASES = ("", "default", "gigacode", "auto")


class ProxyError(Exception):
    def __init__(self, status: int, message: str, code: str = "proxy_error", **extra):
        super().__init__(message)
        self.status = status
        self.code = code
        self.extra = extra


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, manager: TokenManager, *, api_key: Optional[str] = None,
                 default_model: Optional[str] = None, log=print):
        self.manager = manager
        self.api_key = api_key or None
        self.default_model = default_model or None
        self.log = log
        super().__init__(address, Handler)

    @property
    def loopback_only(self) -> bool:
        return self.server_address[0] in ("127.0.0.1", "::1")


class Handler(BaseHTTPRequestHandler):
    server: ProxyServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if self.server.log:
            self.server.log("{} {}".format(self.address_string(), fmt % args))

    # --- ответы ---------------------------------------------------------------
    def _send(self, status: int, body: bytes, ctype: str, extra_headers: Optional[dict] = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _error(self, e: ProxyError):
        err = {"message": str(e), "type": "proxy_error", "code": e.code}
        err.update(e.extra)
        self._json(e.status, {"error": err})

    # --- разбор запроса -------------------------------------------------------
    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise ProxyError(411, "Нужен Content-Length", "length_required")
        length = self.headers.get("Content-Length") or "0"
        if not re.fullmatch(r"\d{1,10}", length):
            raise ProxyError(400, "Некорректный Content-Length")
        if int(length) > MAX_BODY:
            raise ProxyError(413, "Слишком большой запрос", "payload_too_large")
        return self.rfile.read(int(length))

    def _json_body(self) -> dict:
        raw = self._body()
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise ProxyError(400, "Некорректный JSON", "invalid_json")
        if not isinstance(data, dict):
            raise ProxyError(400, "Ожидается JSON-объект", "invalid_json")
        return data

    def _check_host(self):
        """Защита от DNS rebinding: на loopback принимаем только Host вида 127.0.0.1:порт."""
        if not self.server.loopback_only:
            return
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.server_port
        allowed = {"{}:{}".format(h, port) for h in ("127.0.0.1", "localhost", "[::1]")}
        if host not in allowed:
            raise ProxyError(403, "Прокси принимает запросы только на localhost", "forbidden_host")

    def _check_origin(self):
        """Браузер с чужого сайта не должен менять вход: Origin только свой."""
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + (self.headers.get("Host") or ""):
            raise ProxyError(403, "Запрос с чужой страницы отклонён", "forbidden_origin")

    def _check_api_key(self):
        key = self.server.api_key
        if not key:
            return
        auth = self.headers.get("Authorization") or ""
        given = auth[7:].strip() if auth[:7].lower() == "bearer " else (self.headers.get("x-api-key") or "")
        if not hmac.compare_digest(given.encode(), key.encode()):
            raise ProxyError(401, "Нужен ключ прокси: Authorization: Bearer <ключ>", "invalid_api_key")

    def _check_local_client(self):
        """Управление входом — только с этой машины, даже если прокси открыт в сеть."""
        if self.client_address[0] not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            raise ProxyError(403, "Управлять входом можно только с этой машины", "forbidden_client")

    # --- маршрутизация ----------------------------------------------------------
    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_OPTIONS(self):
        self._send(204, b"", "text/plain", {"Allow": "GET, POST"})

    def _dispatch(self):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        if path.startswith("/proxy/v1"):  # совместимость со старым адресом из gigacode-serve
            path = path[len("/proxy"):]
        try:
            self._check_host()
            route = ROUTES.get((self.command, path))
            if route is None:
                raise ProxyError(404, "Нет маршрута {} {}".format(self.command, path), "not_found")
            route(self)
        except ProxyError as e:
            self._error(e)
        except AuthError as e:
            extra = {}
            status = self.server.manager.status()
            if e.needs_login and status.get("loginUrl"):
                extra["loginUrl"] = status["loginUrl"]
            self._error(ProxyError(e.status, str(e), "needs_login" if e.needs_login else "token_unavailable", **extra))
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    # --- служебные --------------------------------------------------------------
    def page(self):
        try:
            with open(PAGE_FILE, "rb") as f:
                body = f.read()
        except OSError:
            raise ProxyError(500, "Нет файла страницы")
        self._send(200, body, "text/html; charset=utf-8",
                   {"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; "
                                               "style-src 'unsafe-inline'; frame-ancestors 'none'"})

    def health(self):
        st = self.server.manager.status()
        self._json(200, {"ok": True, "state": st["state"], "secondsLeft": st["secondsLeft"]})

    def auth_status(self):
        self._check_local_client()
        st = dict(self.server.manager.status())
        st["endpoint"] = "http://{}/v1".format(self.headers.get("Host") or "127.0.0.1")
        st["apiKeyRequired"] = bool(self.server.api_key)
        self._json(200, st)

    def auth_login(self):
        self._check_local_client()
        self._check_origin()
        data = self._json_body()
        mgr = self.server.manager
        extra = {k: data[k] for k in ("plugin_version", "env_name", "env_version", "ca_file")
                 if isinstance(data.get(k), str) and data[k].strip()}
        if isinstance(data.get("insecure"), bool):
            extra["insecure"] = data["insecure"]
        try:
            mgr.configure(data.get("base") or "", data.get("login") or "", **extra)
        except ValueError as e:
            raise ProxyError(400, str(e), "invalid_settings")
        # уже вошли этим device_code — проверим без новой ссылки
        if mgr.profile.device_code:
            try:
                mgr.token()
                mgr.config()
                return self._json(200, mgr.status())
            except AuthError as e:
                if not e.needs_login:
                    return self._json(200, mgr.status())
        mgr.start_login()
        self._json(200, mgr.status())

    def auth_refresh(self):
        self._check_local_client()
        self._check_origin()
        mgr = self.server.manager
        mgr.token(force=True)
        mgr.config(force=True)
        self._json(200, mgr.status())

    def auth_logout(self):
        self._check_local_client()
        self._check_origin()
        self.server.manager.logout()
        self._json(200, self.server.manager.status())

    # --- OpenAI-совместимые -----------------------------------------------------
    def models(self):
        self._check_api_key()
        ids = self.server.manager.models()
        self._json(200, {"object": "list", "data": [
            {"id": m, "object": "model", "created": 0, "owned_by": "gigacode"} for m in ids]})

    def chat(self):
        self._check_api_key()
        self._check_origin()
        data = self._json_body()
        mgr = self.server.manager
        model = data.get("model")
        if not isinstance(model, str) or model.strip().lower() in ALIASES:
            data["model"] = self.server.default_model or _first(mgr.models())
            if not data["model"]:
                raise ProxyError(502, "В каталоге GigaCode нет моделей", "no_models")
        stream = data.get("stream") is True
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        url = mgr.chat_url()
        accept = "text/event-stream" if stream else "application/json"
        upstream = None
        for attempt in (1, 2):
            token = mgr.token(force=attempt == 2)
            try:
                upstream = mgr.open(url, token=token, data=body, accept=accept, timeout=UPSTREAM_TIMEOUT)
                break
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 1:
                    e.close()
                    continue  # токен отозвали раньше срока: обновим и повторим один раз
                payload = e.read(MAX_BODY)
                ctype = e.headers.get("Content-Type") or "application/json"
                e.close()
                return self._send(e.code, payload, ctype)
            except (urllib.error.URLError, OSError) as e:
                raise ProxyError(502, "GigaCode недоступен: {}".format(getattr(e, "reason", e)), "backend_unreachable")
        assert upstream is not None
        with upstream:
            ctype = upstream.headers.get("Content-Type") or "application/json"
            if "event-stream" not in ctype:
                payload = upstream.read(MAX_BODY + 1)
                if len(payload) > MAX_BODY:
                    raise ProxyError(502, "Ответ GigaCode слишком большой", "response_too_large")
                return self._send(upstream.status, payload, ctype)
            # поток: отдаём куски как пришли, соединение закрываем в конце
            self.send_response(upstream.status)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            while True:
                chunk = upstream.read1(8192)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()


def _first(items):
    return items[0] if items else None


ROUTES = {
    ("GET", "/"): Handler.page,
    ("GET", "/health"): Handler.health,
    ("GET", "/auth/status"): Handler.auth_status,
    ("POST", "/auth/login"): Handler.auth_login,
    ("POST", "/auth/refresh"): Handler.auth_refresh,
    ("POST", "/auth/logout"): Handler.auth_logout,
    ("GET", "/v1/models"): Handler.models,
    ("POST", "/v1/chat/completions"): Handler.chat,
}


def is_loopback(host: str) -> bool:
    return host in LOOPBACK
