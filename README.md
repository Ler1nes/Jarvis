# Jarvis — AI-powered cybersecurity platform

Платформа мониторинга и реагирования на киберугрозы: C++-ядро (сенсоры, ML, криптография),
веб-консоль на Next.js и локальный API-сервер с тестовыми учётными записями.

## Возможности

- Сенсоры сети, логов, конечных точек, облака и identity (C++).
- ML-модели: anomaly detector, malware classifier, phishing/DDoS/UEBA.
- Криптография: AES-256-GCM, ChaCha20, RSA, ECIES, HKDF, Argon2id.
- Веб-консоль: dashboard, инциденты, угрозы, RBAC, JWT-аутентификация.
- Загрузка глобальных threat intelligence фидов в `Jarvis/data/threat-intel/`.
- Локальный API для разработки и тестов (без внешних зависимостей).

## Структура

```
Jarvis/            C++-ядро (core, sensors, features, ml)
web/               Next.js 14 frontend
server/            локальный API + коллектор threat intelligence
config/            jarvis.yaml
deploy/            Docker Compose / Kubernetes
```

## Быстрый старт

```powershell
# 1. API (порт 8080)
node server/jarvis-api.mjs

# 2. Threat intelligence (CISA KEV, опционально URLhaus/OTX)
node server/threat-intel/collector.mjs

# 3. Frontend (порт 3000)
cd web
npm install
npm run dev
```

Откройте http://localhost:3000.

### Тестовые аккаунты (только для локальной разработки)

| Роль | Email | Пароль |
|------|-------|--------|
| admin | `admin@jarvis.local` | `Jarvis#Admin2026!` |
| analyst | `analyst@jarvis.local` | `Jarvis#Analyst2026!` |
| viewer | `viewer@jarvis.local` | `Jarvis#Viewer2026!` |

Пароли хранятся как scrypt-хеши в `server/data/accounts.json` (каталог не коммитится).

### Threat intelligence

```powershell
node server/threat-intel/collector.mjs --watch --interval-minutes=15
```

Источники: CISA KEV (без ключа), abuse.ch URLhaus (`ABUSECH_AUTH_KEY`), AlienVault OTX (`OTX_API_KEY`).
Подробности — в [server/README.md](server/README.md).

## Совместная разработка

- Публичный репозиторий: https://github.com/Ler1nes/Jarvis
- Открыть облачную среду разработки (GitHub Codespaces): https://codespaces.new/Ler1nes/Jarvis
- Сделать форк: https://github.com/Ler1nes/Jarvis/fork

Для прямого доступа на запись добавьте коллаборатора в
`Settings → Collaborators` репозитория (нужен GitHub-username).

## Безопасность

- JWT HS256 с истечением и отзывом, scrypt-пароли, RBAC.
- Rate limiting и блокировка аккаунта после неудачных попыток.
- Защитные HTTP-заголовки и CSP на фронтенде.
- Секреты — только через переменные окружения.
- Демо-аккаунты и пароли по умолчанию **не предназначены для production**.

## Статус

Учебный/демонстрационный проект. C++-ядро содержит рабочие модули, но точка входа
(`Jarvis/src/main.cpp`) пока не связывает их в единый сервис; для локального запуска
используется API-сервер из `server/`.
