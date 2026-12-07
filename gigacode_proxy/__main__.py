"""Запуск:  python3 -m gigacode_proxy [serve|login|status|logout] ..."""
from __future__ import annotations

import argparse
import os
import socket
import sys
import time

from . import __version__
from .auth import DEFAULT_STATE_FILE, LOOPBACK, AuthError, StateFile, TokenManager
from .server import ProxyServer

env = os.environ.get


def _log(text: str):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def _manager(args) -> TokenManager:
    store = StateFile(args.state_file)
    tm = TokenManager(store.load(), on_profile_change=store.save, log=lambda t: _log("[auth] " + t))
    extra = {}
    if getattr(args, "ca_file", None):
        extra["ca_file"] = args.ca_file
    if getattr(args, "insecure", False):
        extra["insecure"] = True
    if extra and tm.profile.configured:
        tm.configure(tm.profile.base, tm.profile.login, **extra)
    return tm


def cmd_serve(args) -> int:
    if args.host not in LOOPBACK and not args.api_key:
        print("Прокси в сеть открывается только с ключом: --api-key или GIGACODE_PROXY_API_KEY",
              file=sys.stderr)
        return 2
    tm = _manager(args)
    if args.base or args.login:
        if not (args.base and args.login):
            print("--base и --login задаются вместе", file=sys.stderr)
            return 2
        tm.configure(args.base, args.login)
    if tm.profile.configured and not tm.profile.device_code:
        url = tm.start_login()
        _log("войдите в браузере: " + url)
    tm.start_background()

    family = socket.AF_INET6 if ":" in args.host else socket.AF_INET

    class Server(ProxyServer):
        address_family = family

    host = "127.0.0.1" if args.host == "localhost" else args.host
    httpd = Server((host, args.port), tm, api_key=args.api_key, default_model=args.default_model,
                   log=_log if args.verbose else None)
    shown = "[{}]".format(host) if ":" in host else host
    _log("GigaCode Proxy {}: http://{}:{}/  (OpenAI: http://{}:{}/v1, состояние: {})".format(
        __version__, shown, httpd.server_port, shown, httpd.server_port, os.path.expanduser(args.state_file)))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        _log("остановлен")
    finally:
        tm.stop()
    return 0


def cmd_login(args) -> int:
    tm = _manager(args)
    device_code = None
    if args.import_device_code:
        try:
            with open(os.path.expanduser(args.import_device_code), encoding="utf-8") as f:
                device_code = f.read().strip()
        except OSError as e:
            print("Не прочитать {}: {}".format(args.import_device_code, e), file=sys.stderr)
            return 1
    try:
        tm.configure(args.base, args.login, device_code=device_code)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    if tm.profile.device_code:
        try:
            tm.token()
            print("Вход уже выполнен. Модели:", ", ".join(tm.models()) or "—")
            return 0
        except AuthError as e:
            if not e.needs_login:
                print("Ошибка:", e, file=sys.stderr)
                return 1
    print("Откройте ссылку и войдите:\n  " + tm.start_login(), flush=True)
    print("Жду подтверждения до {} с…".format(args.wait), flush=True)
    if not tm.wait_for_login(args.wait):
        print("Вход не подтверждён:", tm.status().get("lastError") or "время вышло", file=sys.stderr)
        print("Ссылка останется той же: повторите команду после входа.", file=sys.stderr)
        return 1
    print("Готово. Модели:", ", ".join(tm.models()) or "—")
    return 0


def cmd_status(args) -> int:
    tm = _manager(args)
    if tm.profile.configured and tm.profile.device_code:
        try:
            tm.token()
            tm.config()
        except AuthError:
            pass
    st = tm.status()
    for key in ("state", "base", "login", "secondsLeft", "models", "loginUrl", "lastError"):
        value = st.get(key)
        if isinstance(value, list):
            value = ", ".join(value)
        print("{:12} {}".format(key, "—" if value in (None, "") else value))
    return 0 if st["state"] == "ready" else 1


def cmd_logout(args) -> int:
    _manager(args).logout()
    print("Вход забыт. Для работы снова выполните login.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python3 -m gigacode_proxy",
                                 description="OpenAI-совместимый прокси к модели GigaCode без CLI")
    ap.add_argument("--version", action="version", version=__version__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--state-file", default=env("GIGACODE_PROXY_STATE", DEFAULT_STATE_FILE),
                        help="где хранить контур, логин и device_code (по умолчанию %(default)s)")
    common.add_argument("--ca-file", default=env("GIGACODE_PROXY_CA_FILE"),
                        help="корневой сертификат компании (.pem)")
    common.add_argument("--insecure", action="store_true", default=env("GIGACODE_PROXY_INSECURE") == "1",
                        help="не проверять TLS-сертификат бэкенда")
    sub = ap.add_subparsers(dest="cmd")

    serve = sub.add_parser("serve", parents=[common], help="запустить прокси (по умолчанию)")
    serve.add_argument("--host", default=env("GIGACODE_PROXY_HOST", "127.0.0.1"))
    serve.add_argument("--port", type=int, default=int(env("GIGACODE_PROXY_PORT", "8766")))
    serve.add_argument("--api-key", default=env("GIGACODE_PROXY_API_KEY"),
                       help="требовать этот ключ от клиентов (обязателен, если прокси открыт в сеть)")
    serve.add_argument("--default-model", default=env("GIGACODE_PROXY_MODEL"),
                       help="модель, если клиент не указал свою (иначе первая из каталога)")
    serve.add_argument("--base", default=env("GIGACODE_PROXY_BASE"), help="контур, напр. gigacode.sberbank.ru")
    serve.add_argument("--login", default=env("GIGACODE_PROXY_LOGIN"), help="логин, напр. user@sigma.sbrf.ru")
    serve.add_argument("-v", "--verbose", action="store_true", help="писать каждый запрос")
    serve.set_defaults(func=cmd_serve)

    login = sub.add_parser("login", parents=[common], help="войти из терминала")
    login.add_argument("--base", required=True, help="контур, напр. gigacode.sberbank.ru")
    login.add_argument("--login", required=True, help="логин, напр. user@sigma.sbrf.ru")
    login.add_argument("--wait", type=int, default=600, help="сколько ждать подтверждения, с")
    login.add_argument("--import-device-code", metavar="FILE",
                       help="взять device_code уже выполненного входа, напр. ~/.gigacode/device_id")
    login.set_defaults(func=cmd_login)

    status = sub.add_parser("status", parents=[common], help="состояние входа")
    status.set_defaults(func=cmd_status)
    logout = sub.add_parser("logout", parents=[common], help="забыть вход")
    logout.set_defaults(func=cmd_logout)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "serve")
    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except AuthError as e:
        print("Ошибка:", e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
