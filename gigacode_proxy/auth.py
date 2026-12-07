"""Токен GigaCode без CLI и десктопа.

Поток тот же, что у официальных клиентов:

1. Клиент сам создаёт ``device_code`` (64 hex) и открывает в браузере страницу подтверждения
   ``{base}/connect?code=<device_code>&ide=cli/<os>``. Пользователь входит доменной учёткой.
2. После подтверждения ``POST {base}/api/v2/auth/plugin`` с этим ``device_code`` отдаёт JWT,
   который живёт около 10 минут. Тот же ``device_code`` даёт свежий токен без браузера.
3. ``GET {base}/api/v2/config`` с токеном отдаёт адрес чата и каталог моделей.

От пользователя нужны только адрес контура и логин. Всё остальное модуль выводит сам
и хранит ``device_code`` в файле состояния с правами 0600. Токен и ``device_code`` не
попадают ни в логи, ни в статус.
"""
from __future__ import annotations

import base64
import json
import os
import platform
import secrets
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field, fields, replace
from typing import Callable, Dict, List, Optional

PUBLIC_HOST = "gigacode.ru"
PUBLIC_LOGIN_PAGE = "https://gitverse.ru/services/gigacode/add-account"
DEFAULT_PLUGIN_NAME = "cli"            # как в ссылке входа ide=cli/<os>
DEFAULT_PLUGIN_VERSION = "26.11.141"
DEFAULT_ENV_VERSION = "1.0"            # config требует непустой claim env_version
DEFAULT_STATE_FILE = "~/.gigacode-proxy/state.json"
REFRESH_BUFFER = 120                   # обновлять токен за столько секунд до истечения
FALLBACK_TTL = 600                     # если сервер не сказал срок, считаем 10 минут
LOGIN_POLL = 5                         # как часто проверять подтверждение входа, с
LOGIN_FAST_WINDOW = 15 * 60            # первые 15 минут после ссылки проверяем часто
USER_AGENT = "gigacode-proxy"
LOOPBACK = ("127.0.0.1", "localhost", "::1")


class AuthError(Exception):
    """Нет пригодного токена. Текст можно показывать пользователю."""

    def __init__(self, message: str, *, needs_login: bool = False, status: int = 502):
        super().__init__(message)
        self.needs_login = needs_login
        self.status = status


def default_env_name() -> str:
    return {"Darwin": "mac", "Windows": "win"}.get(platform.system(), "linux")


def normalize_base(value: str) -> str:
    """``gigacode.sberbank.ru`` или любой URL контура → ``https://gigacode.sberbank.ru``.

    Обычный http разрешён только для loopback: так проверяется прокси на тестовом бэкенде.
    """
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Укажите адрес контура, например gigacode.sberbank.ru")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urllib.parse.urlsplit(raw)
        host = parts.hostname
    except ValueError:
        raise ValueError("Некорректный адрес контура: {}".format(value))
    if parts.scheme not in ("https", "http") or not host or parts.username or parts.password \
            or parts.query or parts.fragment:
        raise ValueError("Нужен адрес вида gigacode.sberbank.ru или https://gigacode.sberbank.ru")
    if parts.scheme == "http" and host not in LOOPBACK:
        raise ValueError("Без HTTPS можно только к localhost")
    path = parts.path.rstrip("/")
    for suffix in ("/api/v2/config", "/api/v2/auth/plugin", "/api/v2/chat/completions", "/connect"):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
    return "{}://{}{}".format(parts.scheme, parts.netloc, path).rstrip("/")


def decode_jwt_payload(token: str) -> dict:
    """Claims JWT без проверки подписи: нужны только exp, iss, login."""
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    try:
        data = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _unix_seconds(value) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return value / 1000.0 if value > 1e11 else float(value)


@dataclass(frozen=True)
class Profile:
    """Всё, что нужно для входа. Пользователь задаёт только ``base`` и ``login``."""
    base: str = ""
    login: str = ""
    device_code: str = field(default="", repr=False)
    plugin_name: str = DEFAULT_PLUGIN_NAME
    plugin_version: str = DEFAULT_PLUGIN_VERSION
    env_name: str = field(default_factory=default_env_name)
    env_version: str = DEFAULT_ENV_VERSION
    locale: str = "ru"
    ca_file: str = ""
    insecure: bool = False

    @property
    def configured(self) -> bool:
        return bool(self.base and self.login)

    @classmethod
    def from_dict(cls, data: dict) -> "Profile":
        known = {f.name for f in fields(cls)}
        values = {k: v for k, v in (data or {}).items() if k in known and v is not None}
        return cls(**values)

    def to_dict(self) -> dict:
        return asdict(self)


class StateFile:
    """Профиль на диске: каталог 0700, файл 0600, запись атомарная."""

    def __init__(self, path: str = DEFAULT_STATE_FILE):
        self.path = os.path.expanduser(path)

    def load(self) -> Profile:
        try:
            with open(self.path, encoding="utf-8") as f:
                return Profile.from_dict(json.load(f))
        except FileNotFoundError:
            return Profile()
        except (OSError, ValueError, TypeError) as e:
            raise AuthError("Не прочитать файл состояния {}: {}".format(self.path, e), status=500)

    def save(self, profile: Profile) -> None:
        folder = os.path.dirname(self.path) or "."
        os.makedirs(folder, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".state-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(profile.to_dict(), f, ensure_ascii=False, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Токен не должен уйти на другой хост по редиректу."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _error_detail(e: urllib.error.HTTPError) -> str:
    """Короткое описание ошибки из тела ответа (OAuth-поле ``error`` и подобные)."""
    try:
        raw = e.read(4096).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return " ".join(raw.split())[:160]
    if not isinstance(data, dict):
        return ""
    parts = []
    for key in ("error", "code", "error_description", "message", "detail"):
        value = data.get(key)
        if isinstance(value, (str, int)) and str(value) not in parts:
            parts.append(str(value)[:120])
    return "; ".join(parts)[:200]


class TokenManager:
    """Держит свежий токен и конфигурацию бэкенда. Потокобезопасен.

    Пример без HTTP-сервера::

        tm = TokenManager.from_state_file()
        token, url = tm.token(), tm.chat_url()
    """

    def __init__(self, profile: Optional[Profile] = None, *,
                 on_profile_change: Optional[Callable[[Profile], None]] = None,
                 log: Optional[Callable[[str], None]] = None,
                 refresh_buffer: float = REFRESH_BUFFER, timeout: float = 30):
        self._profile = profile or Profile()
        self._on_profile_change = on_profile_change
        self._log = log or (lambda _text: None)
        self.refresh_buffer = refresh_buffer
        self.timeout = timeout
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._watcher: Optional[threading.Thread] = None
        self._reset_runtime()

    @classmethod
    def from_state_file(cls, path: str = DEFAULT_STATE_FILE, **kwargs) -> "TokenManager":
        store = StateFile(path)
        return cls(store.load(), on_profile_change=store.save, **kwargs)

    def _reset_runtime(self):
        self._token: Optional[str] = None
        self._claims: dict = {}
        self._expires_at: float = 0.0
        self._config: Optional[dict] = None
        self._last_error: Optional[str] = None
        self._needs_login = False
        self._login_started_at: Optional[float] = None
        self._refreshed_at: Optional[float] = None
        self._ctx: Optional[ssl.SSLContext] = None
        self._opener = None

    # --- профиль и вход -------------------------------------------------
    @property
    def profile(self) -> Profile:
        return self._profile

    def configure(self, base: str, login: str, *, device_code: Optional[str] = None,
                  **extra) -> Profile:
        """Задать контур и логин. Если они поменялись, нужен новый вход в браузере."""
        base = normalize_base(base)
        login = (login or "").strip()
        if not login:
            raise ValueError("Укажите логин, например user@sigma.sbrf.ru")
        with self._lock:
            old = self._profile
            same_account = old.base == base and old.login.lower() == login.lower()
            code = device_code if device_code is not None else (old.device_code if same_account else "")
            updates = {k: v for k, v in extra.items() if v is not None}
            profile = replace(old, base=base, login=login, device_code=(code or "").strip(), **updates)
            if profile != old:
                self._set_profile(profile, reset=not same_account or profile.device_code != old.device_code
                                  or any(getattr(old, k) != v for k, v in updates.items()))
            return profile

    def start_login(self) -> str:
        """Создаёт device_code, если его ещё нет, и возвращает ссылку для входа в браузере."""
        with self._lock:
            if not self._profile.configured:
                raise AuthError("Сначала укажите контур и логин", status=400)
            if not self._profile.device_code:
                self._set_profile(replace(self._profile, device_code=secrets.token_hex(32)), reset=True)
            self._needs_login = True
            self._login_started_at = time.time()
            self._wake.set()
            return self.login_url()

    def logout(self) -> None:
        """Забыть device_code и токен. Дальше нужен новый вход."""
        with self._lock:
            self._set_profile(replace(self._profile, device_code=""), reset=True)

    def login_url(self) -> Optional[str]:
        p = self._profile
        if not (p.base and p.device_code):
            return None
        ide = "{}/{}".format(p.plugin_name, p.env_name)
        query = urllib.parse.urlencode({"code": p.device_code, "ide": ide})
        if urllib.parse.urlsplit(p.base).hostname == PUBLIC_HOST:
            return "{}?{}".format(PUBLIC_LOGIN_PAGE, query)
        return "{}/connect?{}".format(p.base, query)

    def wait_for_login(self, timeout: float, poll: float = LOGIN_POLL) -> bool:
        """Ждать, пока пользователь подтвердит вход. True — токен получен."""
        deadline = time.time() + timeout
        while True:
            try:
                self.token()
                return True
            except AuthError as e:
                if not e.needs_login or time.time() >= deadline:
                    return False
            time.sleep(min(poll, max(0.0, deadline - time.time())))

    def _set_profile(self, profile: Profile, reset: bool):
        self._profile = profile
        if reset:
            self._reset_runtime()
        if self._on_profile_change:
            self._on_profile_change(profile)
        self._wake.set()

    # --- токен --------------------------------------------------------------
    def token(self, force: bool = False) -> str:
        """Действующий токен. Бросает AuthError; needs_login=True — ждём входа в браузере."""
        with self._lock:
            if not force and self._token and time.time() < self._expires_at - self.refresh_buffer:
                return self._token
            try:
                self._refresh()
            except AuthError as e:
                self._last_error = str(e)
                # не истёкший токен лучше ошибки: бэкенд его ещё примет
                if not force and self._token and time.time() < self._expires_at and not e.needs_login:
                    self._log("обновить токен не удалось, отдаю текущий: {}".format(e))
                    return self._token
                raise
            return self._token  # type: ignore[return-value]

    def _refresh(self):
        p = self._profile
        if not p.configured:
            raise AuthError("Прокси не настроен: укажите контур и логин", status=503)
        if not p.device_code:
            self._needs_login = True
            raise AuthError("Вход не выполнен: получите ссылку и войдите в браузере",
                            needs_login=True, status=401)
        body = {
            "device_code": p.device_code,
            "login": self._claims.get("login") or p.login,
            "plugin_name": p.plugin_name,
            "plugin_version": p.plugin_version,
            "env_name": p.env_name,
            "env_version": p.env_version or DEFAULT_ENV_VERSION,
            "locale": p.locale,
        }
        url = p.base + "/api/v2/auth/plugin"
        try:
            data = self._request_json(url, body=body)
        except urllib.error.HTTPError as e:
            detail = _error_detail(e)
            low = detail.lower()
            pending = ("authorization_pending" in low or "slow_down" in low or e.code in (401, 403)
                       or (e.code == 400 and (not low or "invalid_grant" in low or "access_denied" in low)))
            self._needs_login = pending
            raise AuthError("Выдача токена: HTTP {}{}{}".format(
                e.code, " ({})".format(detail) if detail else "",
                ". Подтвердите вход по ссылке" if pending else ""), needs_login=pending,
                status=401 if pending else 502)
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise AuthError("Выдача токена: {} недоступен ({})".format(url, _reason(e)))
        token = data.get("access_token")
        if not isinstance(token, str) or not token.strip():
            err = data.get("error")
            pending = err in ("authorization_pending", "slow_down")
            self._needs_login = pending
            raise AuthError("Выдача токена: в ответе нет access_token{}".format(
                " ({})".format(err) if err else ""), needs_login=pending, status=401 if pending else 502)
        self._token = token.strip()
        self._claims = decode_jwt_payload(self._token)
        now = time.time()
        expires_in = data.get("expires_in")
        if isinstance(expires_in, (int, float)) and not isinstance(expires_in, bool) and expires_in > 0:
            self._expires_at = now + float(expires_in)
        else:
            self._expires_at = _unix_seconds(self._claims.get("exp")) or now + FALLBACK_TTL
        self._config = None
        self._needs_login = False
        self._login_started_at = None
        self._last_error = None
        self._refreshed_at = now
        self._log("получен токен, живёт {} с".format(int(self._expires_at - now)))

    # --- конфигурация бэкенда ---------------------------------------------
    def config(self, force: bool = False) -> dict:
        """Конфигурация бэкенда под текущий токен: chat.url, chat.models и прочее."""
        with self._lock:
            token = self.token()
            if self._config is not None and not force:
                return self._config
            url = self._profile.base + "/api/v2/config"
            for attempt in (1, 2):
                try:
                    data = self._request_json(url, token=token)
                    break
                except urllib.error.HTTPError as e:
                    if e.code == 401 and attempt == 1:
                        token = self.token(force=True)
                        continue
                    detail = _error_detail(e)
                    raise AuthError("Конфигурация: HTTP {}{}".format(e.code, " ({})".format(detail) if detail else ""))
                except (urllib.error.URLError, OSError, ValueError) as e:
                    raise AuthError("Конфигурация: {} недоступен ({})".format(url, _reason(e)))
            config = _unwrap_config(data)
            if config is None:
                raise AuthError("Конфигурация: в ответе нет раздела chat")
            self._config = config
            return config

    def chat_url(self) -> str:
        chat = self.config().get("chat") or {}
        url = chat.get("url") if isinstance(chat, dict) else None
        if isinstance(url, str) and _same_scheme_ok(url, self._profile.base):
            return url
        return self._profile.base + "/api/v2/chat/completions"

    def models(self) -> List[str]:
        chat = self.config().get("chat") or {}
        rows = chat.get("models") if isinstance(chat, dict) else None
        return [r["model"] for r in rows or [] if isinstance(r, dict) and isinstance(r.get("model"), str)]

    # --- статус и фон ---------------------------------------------------------
    def status(self) -> Dict[str, object]:
        """Сводка без секретов: можно показывать в интерфейсе и логах."""
        with self._lock:
            p = self._profile
            now = time.time()
            if not p.configured:
                state = "not_configured"
            elif self._token and now < self._expires_at:
                state = "ready"
            elif self._needs_login or not p.device_code:
                state = "needs_login"
            else:
                state = "error" if self._last_error else "idle"
            models = None
            if self._config is not None:
                chat = self._config.get("chat") or {}
                models = [r.get("model") for r in chat.get("models") or [] if isinstance(r, dict)]
            return {
                "state": state,
                "base": p.base or None,
                "login": self._claims.get("login") or p.login or None,
                "envName": p.env_name,
                "deviceCodePresent": bool(p.device_code),
                "secondsLeft": int(self._expires_at - now) if self._token else None,
                "refreshedAt": int(self._refreshed_at) if self._refreshed_at else None,
                "issuer": self._claims.get("iss"),
                "models": models,
                "loginUrl": self.login_url() if state == "needs_login" else None,
                "lastError": self._last_error,
                "insecure": p.insecure,
            }

    def start_background(self) -> None:
        """Фоновое обновление: ловит подтверждение входа и обновляет токен заранее."""
        if self._watcher is None:
            self._watcher = threading.Thread(target=self._watch, name="gigacode-token", daemon=True)
            self._watcher.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _next_wait(self) -> float:
        with self._lock:
            p = self._profile
            if not (p.configured and p.device_code):
                return 3600
            if self._needs_login or not self._token:
                started = self._login_started_at
                fast = started is not None and time.time() - started < LOGIN_FAST_WINDOW
                return LOGIN_POLL if fast else 60
            left = self._expires_at - self.refresh_buffer - time.time()
            return max(1.0, min(left, 60.0))

    def _watch(self):
        while not self._stop.is_set():
            self._wake.wait(self._next_wait())
            self._wake.clear()
            if self._stop.is_set():
                return
            p = self._profile
            if not (p.configured and p.device_code):
                continue
            try:
                self.token()
                self.config()
            except AuthError as e:
                if not e.needs_login:
                    self._log("фоновое обновление: {}".format(e))
            except Exception as e:  # noqa: BLE001
                self._log("фоновое обновление упало: {!r}".format(e))

    # --- HTTP -----------------------------------------------------------------
    def ssl_context(self) -> Optional[ssl.SSLContext]:
        p = self._profile
        if self._ctx is None and (p.insecure or p.ca_file):
            ctx = ssl.create_default_context(cafile=os.path.expanduser(p.ca_file) if p.ca_file else None)
            if p.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._ctx = ctx
        return self._ctx

    def open(self, url: str, *, token: Optional[str] = None, data: Optional[bytes] = None,
             accept: str = "application/json", timeout: Optional[float] = None):
        """Запрос к бэкенду без редиректов. Прокси из окружения (HTTPS_PROXY) учитывается."""
        with self._lock:
            if self._opener is None:
                self._opener = urllib.request.build_opener(
                    urllib.request.HTTPSHandler(context=self.ssl_context()), _NoRedirect())
            opener = self._opener
        headers = {"Accept": accept, "User-Agent": USER_AGENT}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        return opener.open(req, timeout=timeout or self.timeout)

    def _request_json(self, url: str, *, body: Optional[dict] = None, token: Optional[str] = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        with self.open(url, token=token, data=data) as r:
            raw = r.read(10 * 1024 * 1024 + 1)
        if len(raw) > 10 * 1024 * 1024:
            raise ValueError("ответ слишком большой")
        parsed = json.loads(raw.decode("utf-8", "replace") or "{}")
        if not isinstance(parsed, dict):
            raise ValueError("ответ не JSON-объект")
        return parsed


def _unwrap_config(data: dict) -> Optional[dict]:
    if isinstance(data.get("chat"), dict):
        return data
    for key in ("config", "data", "result"):
        inner = data.get(key)
        if isinstance(inner, dict) and isinstance(inner.get("chat"), dict):
            return inner
    return None


def _same_scheme_ok(url: str, base: str) -> bool:
    """Адрес чата из конфигурации: только https (или http к loopback, если и сам контур такой)."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme == "https" and parts.hostname:
        return True
    return parts.scheme == "http" and parts.hostname in LOOPBACK and base.startswith("http://")


def _reason(e: Exception) -> str:
    reason = getattr(e, "reason", None)
    return str(reason or e)[:200]
