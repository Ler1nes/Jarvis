# Тестовые учётные записи Jarvis

Локальный API-сервер: `server/jarvis-api.mjs` (порт 8080, без внешних зависимостей).
Аккаунты создаются автоматически при первом запуске в `server/data/accounts.json`
(пароли хранятся только как scrypt-хеши с индивидуальной солью).

| Роль | Email | Пароль | Права |
|------|-------|--------|-------|
| admin | `admin@jarvis.local` | `Jarvis#Admin2026!` | все действия (чтение/создание инцидентов, угрозы) |
| analyst | `analyst@jarvis.local` | `Jarvis#Analyst2026!` | чтение и создание инцидентов, чтение угроз |
| viewer | `viewer@jarvis.local` | `Jarvis#Viewer2026!` | только чтение инцидентов и угроз |

Пароли соответствуют политике из `config/jarvis.yaml`
(`security.authentication.password_policy`: минимум 12 символов, заглавные/строчные,
цифры, спецсимволы).

## Запуск

```powershell
# 1. API (из корня проекта)
node server/jarvis-api.mjs

# 2. Фронтенд
cd web
npm run dev
```

Опциональные переменные окружения API:
- `PORT` — порт (по умолчанию `8080`);
- `JARVIS_JWT_SECRET` — секрет подписи HS256-токенов (по умолчанию генерируется один раз и хранится в `server/data/.jwt-secret`);
- `JARVIS_TOKEN_TTL_SECONDS` — время жизни токена (по умолчанию `1800`, как `session_timeout` в конфиге).

## Защита API

- Пароли: scrypt (N=32768, r=8, p=1, keylen=64), сравнение через `timingSafeEqual`.
- Токены: JWT HS256 с `exp`, `jti`; отзыв при logout; проверка подписи и срока.
- Rate limiting: не более 10 неудачных попыток входа за 5 минут на IP; блокировка аккаунта на 5 минут после 5 неудач.
- RBAC: `admin`, `analyst`, `viewer` — согласно `security.rbac` в `config/jarvis.yaml`.
- Ограничение размера тела запроса (16 КБ), проверка `Content-Type: application/json`.
- CORS только для `http://localhost:3000` и `http://127.0.0.1:3000`.

## Threat intelligence: загрузка фидов в папку

Коллектор `server/threat-intel/collector.mjs` скачивает публичные фиды и складывает их в
`Jarvis/data/threat-intel/`:

```
Jarvis/data/threat-intel/
  raw/                       # исходные ответы источников
  normalized/threats.json    # единая схема для API и UI
  manifest.json              # статусы, время, checksum, лицензии
```

Запуск:

```powershell
# один раз
node server/threat-intel/collector.mjs

# по расписанию (по умолчанию каждые 15 минут)
node server/threat-intel/collector.mjs --watch --interval-minutes=15

# только выбранные источники
node server/threat-intel/collector.mjs --source=cisa-kev,urlhaus
```

Источники:

| Ключ | Что загружает | Условие |
|------|---------------|---------|
| `cisa-kev` | CISA Known Exploited Vulnerabilities (JSON) | без ключа |
| `urlhaus` | abuse.ch URLhaus, последние вредоносные URL (API) | `ABUSECH_AUTH_KEY` |
| `otx` | AlienVault OTX pulses (JSON) | `OTX_API_KEY` |

API-сервер читает `normalized/threats.json` на каждый запрос (с кэшем по mtime) и отдаёт:

- `GET /api/v1/threats` — список с фильтрами `severity`, `type`, `source`, `country`, `search`, `limit`;
- `GET /api/v1/threats/stats` — агрегаты по severity/type/source/country, время обновления и статусы источников.

Если снимка нет или все источники недоступны, API отдаёт встроенный демо-список и помечает ответ
заголовком `X-Threats-Fallback: 1`. Коллектор при полном сбое не перезаписывает последний удачный снимок.

Ограничения безопасности: allowlist доменов, таймаут 45 с, лимит ответа 30 МБ, запрет редиректов,
атомарная запись файлов, скачанные данные только парсятся и никогда не исполняются.
Учитывайте лицензии источников и требования к персональным данным (IP-адреса).
