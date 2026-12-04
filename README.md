# 🛡 PERSPECTIVA ANTI-SPAM

Бесплатная интеллектуальная система защиты Telegram-сообществ от спама,
мошенничества, рекламы, флуда и оскорблений.

Первый продукт экосистемы **PERSPECTIVA**. Бюджет на старте — **0 €**:
открытые технологии, собственные алгоритмы фильтрации, отсутствие
обязательных платных ИИ API. Основные фильтры работают даже без ИИ.

---

## Что умеет система

- **Автоматические фильтры** — запрещённые слова/фразы, рекламные и
  подозрительные ссылки, домены, повторяющиеся сообщения, флуд.
- **Искусственный интеллект** (дополнительно) — завуалированная реклама,
  попытки мошенничества, обход фильтров через пробелы/символы/опечатки.
  По умолчанию используется локальный эвристический «ИИ» (без сети).
  Опционально — любой OpenAI-совместимый API (например, локальный Ollama).
- **Конструктор правил** — админы сами добавляют слова, фразы, ссылки,
  домены и условия, не трогая код. Для каждого правила — своя реакция.
- **Система наказаний** — предупреждение → мут → длительный мут → бан,
  с историей нарушений каждого участника.
- **Защита от атак** — массовое вступление, координированная рассылка
  одинаковых сообщений, усиленный режим модерации.
- **Админ-панель** — Telegram Mini App с разделами: Главная, Правила/Фильтры,
  Нарушения, Наказания, Проверка (ИИ), Исключения, Аналитика,
  Администраторы, Журнал.

---

## Архитектура

```
perspectiva/
├── config.py        # настройки из .env
├── database.py      # SQLite (схема + доступ, без внешнего сервера)
├── utils.py         # нормализация текста (обход фильтров: пробелы, литспик)
├── filters.py       # извлечение ссылок/телефонов + оценка «спам-сигналов»
├── rules.py         # движок правил (contains/exact/regex/link/domain/…)
├── ai.py            # провайдер ИИ: local (офлайн) | openai_compat | none
├── monitor.py       # в памяти: флуд, повторы, коорд. атаки, массовые входы
├── punishments.py   # план наказания + лестница эскалации
├── presets.py       # дефолтные правила (seed при первом запуске)
├── bot.py           # Telegram-бот (python-telegram-bot v20+, async)
├── admin.py         # Flask-бэкенд Mini App + JSON API
└── templates/
    └── index.html   # SPA админ-панели
run_bot.py           # запуск бота
run_admin.py         # запуск веб-панели
start.sh             # запустить и бота, и панель
```

---

## Быстрый старт (локально)

```bash
# 1. Клонируйте и зайдите в каталог
git clone https://github.com/andreyiliaev9-oss/WB.git
cd WB

# 2. Создайте виртуальное окружение и установите зависимости
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3. Настройте переменные окружения
cp .env.example .env
# отредактируйте .env: BOT_TOKEN, ADMIN_IDS, MINI_APP_URL (для панели)

# 4. Запустите бота (и панель)
python run_bot.py          # только бот
python run_admin.py        # только веб-панель (порт 8080)
# или вместе:
sh start.sh
```

⚠️ **Никогда не коммитьте `.env`** — он в `.gitignore`.

---

## Настройка админ-панели (Mini App)

Telegram Mini App требует **HTTPS** и публичный URL. Варианты:

1. **Локально для теста** — пробросить порт 8080 через туннель
   (например, `cloudflared tunnel --url http://localhost:8080` или ngrok)
   и указать полученный `https://…` в `MINI_APP_URL` в `.env`.
2. **На сервере** — запустите `run_admin.py` за обратным прокси
   (nginx/Caddy) с TLS, укажите `MINI_APP_URL=https://ваш-домен`.

Затем в @BotFather → ваш бот → Menu Button / Mini App укажите тот же URL.
Админы открывают панель командой **/admin** в боте (или по кнопке меню).
Каждый запрос к API проверяет `initData` через HMAC с `BOT_TOKEN`.

---

## Конфигурация (`.env`)

| Переменная | Назначение |
|---|---|
| `BOT_TOKEN` | токен от @BotFather |
| `ADMIN_IDS` | id суперадминов через запятую |
| `TARGET_CHATS` | ограничить модерацию конкретными группами (пусто = везде) |
| `AI_PROVIDER` | `local` (офлайн) / `openai_compat` / `none` |
| `AI_BASE_URL`, `AI_MODEL`, `AI_API_KEY` | для `openai_compat` (напр. Ollama) |
| `FLOOD_MESSAGES` / `FLOOD_WINDOW` | порог флуда |
| `REPEAT_LIMIT` / `REPEAT_WINDOW` | повторы одного сообщения |
| `MASS_JOIN_LIMIT` / `MASS_JOIN_WINDOW` | массовое вступление |
| `COORD_SPAM_USERS` / `COORD_SPAM_WINDOW` | координированная атака |
| `ADMIN_HOST` / `ADMIN_PORT` / `ADMIN_SECRET` / `MINI_APP_URL` | веб-панель |

---

## ИИ без затрат

- `AI_PROVIDER=local` (по умолчанию) — эвристики на сигналах спама,
  **без интернета и без платных API**. Сообщения с уверенностью ≥ 0.55
  удаляются автоматически; пограничные попадают в раздел «Проверка».
- `AI_PROVIDER=openai_compat` — подключите локальную бесплатную модель
  (Ollama, LM Studio) через `AI_BASE_URL` (например `http://localhost:11434/v1`).
  При сбое сети система безопасно откатывается на локальные эвристики.

---

## 🚀 Быстрая установка (бесплатно, 5 минут — Google Apps Script)

1. Откройте [`downloads/PERSPECTIVA-Code.gs`](downloads/PERSPECTIVA-Code.gs), скопируйте весь текст.
2. [script.google.com](https://script.google.com) → «Новый проект» → вставьте в `Код.gs` → Сохранить.
3. Вставьте токен бота в строку `CONFIG_BOT_TOKEN` (или добавьте Script Property `BOT_TOKEN` в настройках проекта).
4. **Развернуть → Веб-приложение** («как: я», «доступ: все») → скопируйте ссылку `…/exec`.
5. Откройте ссылку один раз — webhook и токен настроятся сами. BotFather → Menu Button → та же ссылка.

Подробности и диагностика: [`google-apps-script/README_google.md`](google-apps-script/README_google.md).

## Развёртывание (бесплатно)

Подробно — в [DEPLOY.md](DEPLOY.md). Коротко:

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/andreyiliaev9-oss/WB)

- **Render** — one-click по кнопке выше (web-панель + бот-worker, бесплатно).
- **Hugging Face Spaces** — бесплатно, персистентный диск, запускает `start.sh`.
- **Oracle Cloud Free VM** — Always-Free, навсегда (через `docker compose`).
- **Локально** — `sh start.sh`.

Для Mini App нужен публичный HTTPS-URL панели (`MINI_APP_URL` + @BotFather).

---

## Docker

```bash
cp .env.example .env   # заполните BOT_TOKEN, ADMIN_IDS, MINI_APP_URL
docker compose up -d --build
```

Панель доступна на `:8080` (выведите за HTTPS). База хранится в `./data`.

---

## Безопасность

- Токен бота и секреты хранятся только в `.env` (git-ignored).
- Доступ к панели — по Telegram `initData` (HMAC) + проверке прав админа.
- Бот не модерирует админов и пользователей из белого списка.
- **Если токен когда-либо попал в чат/репозиторий — сразу перегенерируйте
  его в @BotFather.**

---

## Дорожная карта

- PERSPECTIVA KNOWLEDGE — база знаний и поиск.
- PERSPECTIVA COMMUNITY — профили участников.
- PERSPECTIVA CONTROL — централизованное управление всеми ботами.
