# Развёртывание PERSPECTIVA ANTI-SPAM (бесплатно)

Бот написан на Python, хранит данные в SQLite и не требует платных сервисов.
Его можно поднять на любой бесплатной платформе. Ниже — три проверенных
варианта. Везде нужны три переменные окружения:

| Переменная | Где взять |
|---|---|
| `BOT_TOKEN` | @BotFather → ваш бот → API Token |
| `ADMIN_IDS` | ваш Telegram user-id (через @userinfobot), через запятую |
| `MINI_APP_URL` | публичный **HTTPS**-URL админ-панели (раздел «Проверка/Правила») |

> ⚠️ Если вы уже выкладывали токен в чат — **перегенерируйте** его в @BotFather.

---

## Вариант A. Render (рекомендуемый, одна кнопка)

1. Форкните/пушните этот репозиторий к себе на GitHub.
2. Нажмите **Deploy to Render** (нужен аккаунт Render, бесплатный тариф):

   [![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/andreyiliaev9-oss/WB)

3. Render прочитает `render.yaml` и создаст две службы:
   - `perspectiva-admin` (web, порт + healthcheck `/api/health`)
   - `perspectiva-bot` (background worker, polling)
4. В настройках служб укажите секреты `BOT_TOKEN`, `ADMIN_IDS`,
   `MINI_APP_URL`, `ADMIN_SECRET` (Render спросит при деплое).
5. Когда `perspectiva-admin` получит URL (например `https://perspectiva-admin.onrender.com`),
   впишите его в `MINI_APP_URL` (и в @BotFather → Mini App).
6. Откройте бота в Telegram и нажмите **/admin**.

> 💾 Хранилище на бесплатном тарифе Render эфемерное: база сбрасывается при
> редеплое (дефолтные правила пересоздаются автоматически). Для сохранности
> примонтируйте Render Disk к `/app/data` на обеих службах либо используйте
> вариант B (Hugging Face Spaces, диск персистентный).

---

## Вариант B. Hugging Face Spaces (бесплатно, диск персистентный)

1. В Hugging Face → **New Space** → тип **Docker** → выберите репозиторий
   (или создайте и запушьте этот Dockerfile).
2. В **Settings → Variables** добавьте `BOT_TOKEN`, `ADMIN_IDS`, `MINI_APP_URL`,
   `ADMIN_SECRET`.
3. Space запускает `start.sh`: админ-панель на `$PORT` (HF задаёт порт),
   бот — в фоне. Диск Space сохраняет `data/perspectiva.db` между перезапусками.
4. URL панели (`https://<user>-<space>.hf.space`) впишите в `MINI_APP_URL`
   и в @BotFather (Mini App).

---

## Вариант C. Свой сервер / Oracle Cloud Free VM (Always-Free, навсегда)

1. Создайте Always-Free VM (Ubuntu, 4 vCPU / 24 GB RAM бесплатно).
2. Установите Docker и скопируйте репозиторий.
3. `cp .env.example .env` и заполните `BOT_TOKEN`, `ADMIN_IDS`, `MINI_APP_URL`.
4. `docker compose up -d --build`.
5. Для панели поставьте обратный прокси (Caddy/nginx) с TLS, чтобы
   `MINI_APP_URL` был по HTTPS.

---

## Локально (для теста)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # заполните BOT_TOKEN, ADMIN_IDS, MINI_APP_URL
sh start.sh            # бот + панель (:8080)
```

Mini App требует HTTPS. Для локального теста пробросьте порт 8080 через
туннель (`cloudflared tunnel --url http://localhost:8080` или ngrok) и
укажите полученный `https://…` в `MINI_APP_URL` и @BotFather.

---

## Webhook vs Polling

По умолчанию бот работает в режиме **polling** (сам опрашивает Telegram) —
подходит для всех бесплатных хостов. Если хост даёт публичный URL и вы
хотите webhook, это добавляется отдельным флагом в `perspectiva/bot.py`
(через `set_webhook`) — скажите, если нужно.

## ИИ без затрат

`AI_PROVIDER=local` (по умолчанию) — эвристики офлайн, без сети.
Чтобы подключить бесплатную локальную модель (Ollama/LM Studio):
`AI_PROVIDER=openai_compat`, `AI_BASE_URL=http://localhost:11434/v1`,
`AI_MODEL=llama3`. При сбое сети система откатывается на локальные эвристики.
