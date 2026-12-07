# gigacode-proxy

Это OpenAI-совместимая прослойка к модели GigaCode. Её можно подключить к любой программе, которой нужна сама модель, без агента и без CLI `gigacode`:
qwen-code, openai SDK, LangChain, плагины IDE, свои сервисы.

Прокси сам входит в GigaCode, держит токен свежим (он живёт около 10 минут), подтягивает адрес чата и каталог
моделей. От вас нужны только адрес контура и логин. Вход выполняется один раз в браузере доменной учёткой.

Используется только стандартная библиотека Python 3.8+. Не нужны pip, CLI `gigacode` и десктоп.

> Проверено на имитации бэкенда из `tests/`. С настоящим контуром GigaCode этот проект ещё не запускался.
> Поля запроса токена (`plugin_name=cli`, `env_name`, непустой `env_version`, `plugin_version`) взяты из
> рабочей схемы `gigacode-serve`. Если сервер их не примет, смотрите раздел [Если не входит](#если-не-входит).

## Как это работает

```text
клиент (OpenAI API) ──> gigacode-proxy :8766 ──> https://<контур>/api/v2/chat/completions
  ключ любой              подставляет свежий токен,
                          подтягивает каталог моделей
```

1. Прокси создаёт `device_code` и показывает ссылку `https://<контур>/connect?code=…`.
2. Вы открываете ссылку и входите доменной учёткой. Прокси сам замечает, что вход подтверждён.
3. Дальше прокси получает свежий токен по тому же `device_code` (`/api/v2/auth/plugin`) и
   конфигурацию бэкенда (`/api/v2/config`). Браузер больше не нужен.

`device_code` хранится в `~/.gigacode-proxy/state.json` с правами 0600. Токен хранится только в памяти.
В логах, статусе и ответах API нет ни токена, ни `device_code`.

## Запуск

```bash
python3 -m gigacode_proxy
```

Откройте http://127.0.0.1:8766, укажите контур (`gigacode.sberbank.ru`) и логин (`user@sigma.sbrf.ru`) и нажмите
«Войти», затем пройдите по ссылке. Когда состояние станет «готов», прокси можно использовать.

Войти можно и из терминала, без страницы:

```bash
python3 -m gigacode_proxy login --base gigacode.sberbank.ru --login user@sigma.sbrf.ru
```

Если на машине уже выполнен вход в CLI `gigacode`, его `device_code` можно взять, не входя заново:

```bash
python3 -m gigacode_proxy login --base gigacode.sberbank.ru --login user@sigma.sbrf.ru --import-device-code ~/.gigacode/device_id
```

Остальные команды: `status` (состояние входа, код выхода 0, если токен есть) и `logout` (забыть вход).

## Подключение клиентов

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8766/v1
export OPENAI_API_KEY=local          # любой, если прокси запущен без --api-key
export OPENAI_MODEL=<имя из /v1/models>
qwen
```

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8766/v1", api_key="local")
r = client.chat.completions.create(model="default", messages=[{"role": "user", "content": "Привет"}])
print(r.choices[0].message.content)
```

Если модель не указана или указана как `default`, `gigacode` или `auto`, прокси подставит первую модель из каталога
или ту, что задана в `--default-model`. Старый адрес `/proxy/v1/...` из `gigacode-serve` тоже работает.

### Встраивание в свой код без HTTP

```python
from gigacode_proxy import TokenManager

tm = TokenManager.from_state_file()      # тот же ~/.gigacode-proxy/state.json
token = tm.token()                       # свежий токен, обновляется сам
url = tm.chat_url()                      # адрес чата из конфигурации
models = tm.models()
```

## Маршруты

| Метод | Путь | |
|---|---|---|
| GET | `/v1/models` | каталог моделей контура |
| POST | `/v1/chat/completions` | запрос к модели как есть, `stream: true` поддерживается |
| GET | `/health` | `{ok, state, secondsLeft}` |
| GET | `/auth/status` | состояние входа без секретов, ссылка для входа, если она нужна |
| POST | `/auth/login` | `{base, login}` — задать контур и логин, получить ссылку |
| POST | `/auth/refresh` | обновить токен сейчас |
| POST | `/auth/logout` | забыть вход |
| GET | `/` | страница настройки |

Ошибки возвращаются в формате OpenAI: `{"error": {"message", "type", "code"}}`. Пока вход не подтверждён,
`code` равен `needs_login`, а в ошибке есть `loginUrl`. Если бэкенд отозвал токен раньше срока (401),
прокси один раз обновляет токен и повторяет запрос.

## Параметры

| Флаг | Env | По умолчанию | |
|---|---|---|---|
| `--port` | `GIGACODE_PROXY_PORT` | 8766 | |
| `--host` | `GIGACODE_PROXY_HOST` | 127.0.0.1 | другой адрес работает только вместе с `--api-key` |
| `--api-key` | `GIGACODE_PROXY_API_KEY` | — | требовать от клиентов `Authorization: Bearer <ключ>` |
| `--default-model` | `GIGACODE_PROXY_MODEL` | первая из каталога | |
| `--base`, `--login` | `GIGACODE_PROXY_BASE`, `GIGACODE_PROXY_LOGIN` | — | задать контур и логин без страницы |
| `--state-file` | `GIGACODE_PROXY_STATE` | `~/.gigacode-proxy/state.json` | |
| `--ca-file` | `GIGACODE_PROXY_CA_FILE` | — | корневой сертификат компании |
| `--insecure` | `GIGACODE_PROXY_INSECURE=1` | выкл | не проверять TLS-сертификат |
| `-v` | | | писать каждый запрос |

Прокси из окружения (`HTTPS_PROXY`, `NO_PROXY`) учитывается.

## Безопасность

- По умолчанию прокси слушает только `127.0.0.1` и принимает только `Host: 127.0.0.1` или `localhost`.
  Это защищает от DNS rebinding.
- Запросы из браузера с чужих страниц (чужой `Origin`) отклоняются: сайт не сможет пользоваться вашим токеном.
- Вход, выход и обновление токена принимаются только с этой машины, даже если прокси открыт в сеть.
- Редиректы от бэкенда не выполняются, поэтому токен не уйдёт на другой хост.

## Если не входит

- `needs_login` не проходит после входа в браузере: проверьте, что вход был в том же контуре,
  и посмотрите `lastError` в `python3 -m gigacode_proxy status`.
- `HTTP 400 missing required claims` от конфигурации: сервер не принял поля запроса токена.
  Их можно задать в файле состояния: `plugin_version`, `env_name`, `env_version`.
- `CERTIFICATE_VERIFY_FAILED`: укажите корневой сертификат через `--ca-file`.

## Проверка

```bash
python3 -m unittest discover -s tests
```

`tests/fake_backend.py` имитирует вход, конфигурацию и чат GigaCode. Его можно запустить вручную на порту 9900
и указать в прокси контур `http://127.0.0.1:9900`.
