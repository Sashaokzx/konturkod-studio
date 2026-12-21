# КонтурКод — Защищённая витрина IT и digital-услуг на чистом Go

![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Zero External Dependencies](https://img.shields.io/badge/dependencies-0-1b5a38)
![Red-Team Hardened](https://img.shields.io/badge/security-Red--Team%20Hardened-1e4d8c)
![License: MIT](https://img.shields.io/badge/license-MIT-5a606e)

**КонтурКод** — полноценный веб-сервис продуктовой IT-студии с корзиной услуг, интерактивными превью-стендами, 5-шаговым трекером заказов, скрытой защищённой админ-панелью и пройденным внутренним Red-Team аудитом безопасности.

Проект написан на **чистой стандартной библиотеке Go** (**0 внешних зависимостей**), со встроенным через `embed.FS` фронтендом (HTML5 + CSS3 + vanilla JS без сторонних CDN).

---

## Визуальная галерея карточек услуг

| Сайты и лендинги | Боты и автоматизация | Дизайн и интерфейсы |
| :---: | :---: | :---: |
| ![Лендинг под запуск продукта](./web/static/cards/lending-pod-klyuch.jpg) | ![Telegram-бот для заявок и записи](./web/static/cards/telegram-bot-zayavok.jpg) | ![Дизайн-система и макеты](./web/static/cards/dizayn-sistema-i-makety.jpg) |
| **Лендинг под ключ** | **Telegram-бот заявок** | **Дизайн-система и UI** |
| ![ИИ-ассистент по базе знаний](./web/static/cards/ii-agent-po-baze-znaniy.jpg) | ![Развёртывание на VPS и HTTPS](./web/static/cards/deploy-vps-i-ssl.jpg) | ![Red-Team аудит безопасности](./web/static/cards/audit-bezopasnosti-web.jpg) |
| **ИИ-ассистент** | **VPS, HTTPS и бэкапы** | **Red-Team аудит сайта** |

---

## Ключевые возможности

### Витрина и пользовательский опыт
- **8-секционная структура IT-витрины:** главный экран, фильтруемый каталог, готовые комплекты с добавлением в корзину в 1 клик, интерактивная витрина результатов, этапы работы, таблица сравнения форматов, инженерные стандарты и FAQ.
- **12 пакетов услуг с кастомными иллюстрациями** в 4 направлениях:
  - *Сайты и лендинги* (`websites`)
  - *Боты и ИИ-агенты* (`bots-ai`)
  - *Дизайн и интерфейсы* (`design-ui`)
  - *Серверы и защита* (`infra-security`)
- **Интерактивные превью-стенды внутри каждой карточки (`/products/{slug}`):**
  - Переключатель **Десктоп / Телефон (375px)** и тест отклика формы для сайтов;
  - **Живой симулятор Telegram-бота** (шапка, обои чата, inline-кнопки под сообщениями, поле ввода текста и карточка уведомления менеджеру);
  - **Переключатель палитр дизайн-системы** (`Бумага` / `Белый` / `Графит`);
  - **Интерактивный чекер защиты VPS**.
- **Серверная корзина и атомарное оформление заказа:** авторитетный серверный пересчёт цен и слотов, бесплатный онбординг от `5 000 ₽`, защита от дублей через `Idempotency-Key`, выдача одноразового приватного `lookup_token`.
- **Визуальный 5-шаговый трекер заказов (`/orders/lookup`):** шкала прогресса (`Новый` → `Подтверждён` → `В работе` → `На проверке` → `Сдан` или `Отменён`), карточка состава заказа и хронология этапов.

### Безопасность и Red-Team аудит
Подробный отчёт внутреннего пентеста: [`security/RED_TEAM_REPORT.md`](./security/RED_TEAM_REPORT.md) (**0 Open Critical / High / Medium / Low**).

- **Скрытый hash-адрес админки + honeypot:** путь настраивается через `ROASTCRAFT_ADMIN_PATH`; предсказуемые `/admin*` всегда возвращают **`404 Not Found`** и фиксируются в журнале безопасности.
- **Изоляция админского JS:** вся логика `/api/admin/*` вынесена в отдельный `/static/admin.js`, а публичный `/static/app.js` не содержит ни одного упоминания админ-эндпоинтов.
- **Аутентификация и 2FA:** PBKDF2-SHA256 (`600 000` итераций) + семафор параллельности против CPU DoS, опциональный **TOTP 2FA (RFC 6238)** с защитой от повторного использования кода (`ROASTCRAFT_ADMIN_TOTP_SECRET`), лимит активных сессий и кнопка **«Выйти со всех устройств»** (`POST /api/admin/logout-all`).
- **Защита периметра:** CSRF с изоляцией `ScopeCart` / `ScopeAdmin`, проверка `Origin`/`Referer` и `Sec-Fetch-Site: cross-site`, строгий `CSP` (`default-src 'self'; script-src 'self'; style-src 'self'`), `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, `COOP: same-origin`, `HSTS` (при HTTPS), запрет вытеснения активных блокировок в `RateLimiter`.
- **Журнал безопасности и тест-заказ:** встроенная лента событий безопасности на дашборде админки + кнопка **«+ Создать тест-заказ»** (`POST /api/admin/orders/test`) для мгновенной проверки трекера и смены статусов.
- **Надёжность хранения:** целочисленная арифметика с защитой от переполнения, атомарная запись JSON-хранилища с SHA-256 контрольной суммой и fail-closed проверкой при повреждении.

---

## Архитектура

```mermaid
flowchart LR
    Browser["Браузер (витрина / трекер / админка)"] --> MW["Security Middleware (CSP, HSTS, Origin, Audit)"]
    MW --> SF["Storefront & Order Handlers"]
    MW --> AH["Hidden Admin Handlers"]
    SF --> Auth["Auth (PBKDF2, TOTP 2FA, CSRF, RateLimit)"]
    AH --> Auth
    SF --> Store["Atomic SHA-256 JSON Store"]
    AH --> Store
```

---

## Быстрый запуск локально

Требуется Go `1.22+`.

### Windows (PowerShell)
```powershell
$env:ROASTCRAFT_ADMIN_USER="admin"
$env:ROASTCRAFT_ADMIN_PASSWORD="ChangeMe!StrongPass2026"
go run ./cmd/server
```

### Linux / macOS
```bash
ROASTCRAFT_ADMIN_USER=admin \
ROASTCRAFT_ADMIN_PASSWORD="ChangeMe!StrongPass2026" \
go run ./cmd/server
```

После запуска:
- **Витрина:** `http://127.0.0.1:8080/`
- **Трекер заказов:** `http://127.0.0.1:8080/orders/lookup`
- **Скрытая админ-панель:** точный URL печатается в `stderr` при старте (в dev по умолчанию `http://127.0.0.1:8080/ops-9c4e7a2b8f1d/login`).

---

## Проверка качества и тесты

```bash
go build ./...
go vet ./...
go test -v -count=1 ./...
```

Набор тестов покрывает аутентификацию, TOTP 2FA, хранилище и конкурентные гонки, интеграционный цикл заказа, Red-Team атаки (OWASP / CSRF / XSS / IDOR / rate-limit / hidden admin) и целостность всех статических ассетов (включая 12 кастомных карточек услуг).

---

## Переменные окружения

Полный шаблон доступен в [`.env.example`](./.env.example).

| Переменная | По умолчанию | Описание |
| --- | --- | --- |
| `ROASTCRAFT_ENV` | `development` | `development` или `production` |
| `ROASTCRAFT_ADDR` | `127.0.0.1:8080` | Адрес и порт HTTP-сервера |
| `ROASTCRAFT_DATA_FILE` | `data/store.json` | Путь к файлу атомарного хранилища |
| `ROASTCRAFT_ADMIN_USER` | `admin` | Логин администратора |
| `ROASTCRAFT_ADMIN_PATH` | `/ops-9c4e7a2b8f1d` | Скрытый hash-путь панели (запрещены предсказуемые `/admin`, `/login` и т.д.) |
| `ROASTCRAFT_ADMIN_PASSWORD` | *(генерируется в dev)* | Пароль админа (в `production` >= 12 символов либо задайте hash) |
| `ROASTCRAFT_ADMIN_PASSWORD_HASH` | *(не задан)* | Предвычисленный PHC PBKDF2-SHA256 хэш |
| `ROASTCRAFT_ADMIN_TOTP_SECRET` | *(не задан)* | Base32-секрет для включения 2FA (Google Authenticator / RFC 6238) |
| `ROASTCRAFT_SESSION_SECRET` | *(эфемерен в dev)* | 32+ байт ключ HMAC для CSRF (обязателен в `production`) |
| `ROASTCRAFT_COOKIE_SECURE` | `false` (dev) / `true` (prod) | Флаг `Secure` на cookies и включение `HSTS` |
| `ROASTCRAFT_PBKDF2_ITERS` | `600000` | Число итераций PBKDF2-SHA256 (`>= 600000` в `production`) |

---

## Структура проекта

```text
cmd/server/         — точка входа, конфиг, graceful shutdown
internal/auth/      — PBKDF2, TOTP 2FA (RFC 6238), сессии, CSRF, rate-limiter
internal/config/    — fail-closed загрузка конфигурации и валидация AdminPath
internal/domain/    — модели, безопасная арифметика, валидация, FSM заказов
internal/httpapi/   — роутер, middleware безопасности, audit log, HTML/JSON хэндлеры
internal/store/     — атомарное JSON-хранилище с SHA-256 и сид 12 услуг
web/                — embed.FS: шаблоны, app.js, изолированный admin.js, CSS, 12 карточек
security/           — отчёт Red-Team аудита (Phase 1 & Phase 2)
tests/              — интеграционные, нагрузочные, Red-Team и hardening автотесты
```

---

## Лицензия

Проект распространяется под лицензией [MIT](./LICENSE).
