"""
PERSPECTIVA ANTI-SPAM — Telegram bot core.
Moderates group chats with configurable rules + offline/optional AI,
tracks punishment history, and detects flood / repetition / coordinated attacks.
"""
import asyncio
from datetime import datetime, timedelta, timezone
from telegram import (
    Update, ChatPermissions, InlineKeyboardButton, InlineKeyboardMarkup,
)
from telegram.ext import (
    Application, ApplicationBuilder, MessageHandler, CommandHandler,
    ChatMemberHandler, ContextTypes, filters,
)
from telegram.error import TelegramError

from . import config, log, database as db, utils, filters as fmod, rules as rmod
from . import ai as ai_mod, monitor as mon, punishments as pun

UTC = timezone.utc


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------
def _msg_text(message) -> str:
    return message.text or message.caption or ""


async def notify_admins(context: ContextTypes.DEFAULT_TYPE, text: str):
    ids = set(config.ADMIN_IDS)
    for a in db.list_admins():
        ids.add(a["user_id"])
    for uid in ids:
        try:
            await context.bot.send_message(uid, text, parse_mode="HTML")
        except TelegramError:
            pass


async def _delete(context, chat_id, message_id):
    try:
        await context.bot.delete_message(chat_id, message_id)
    except TelegramError:
        pass


def _until(minutes: int) -> datetime:
    return datetime.now(UTC) + timedelta(minutes=minutes)


async def execute_plan(context, chat_id, user_id, plan: dict, reason: str):
    if plan.get("ban"):
        try:
            await context.bot.ban_chat_member(chat_id, user_id)
            db.add_punishment(user_id, "ban", reason=reason)
        except TelegramError as e:
            log.warning("ban failed for %s: %s", user_id, e)
    if plan.get("mute_min"):
        perms = ChatPermissions(
            can_send_messages=False, can_send_media_messages=False,
            can_send_other_messages=False, can_add_web_page_previews=False,
        )
        try:
            await context.bot.restrict_chat_member(
                chat_id, user_id, permissions=perms, until_date=_until(plan["mute_min"]))
            db.add_punishment(user_id, "mute", reason=reason, duration_min=plan["mute_min"])
        except TelegramError as e:
            log.warning("mute failed for %s: %s", user_id, e)
    if plan.get("warn"):
        db.add_punishment(user_id, "warning", reason=reason)
    if plan.get("notify"):
        await notify_admins(context, f"⚠️ <b>Уведомление:</b> {reason}")


# ----------------------------------------------------------------------
# message moderation
# ----------------------------------------------------------------------
async def check_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.effective_message
    if not message or not message.from_user:
        return
    # Ignore service messages (join/leave notifications etc.) — those are
    # handled by the ChatMemberHandler for attack detection.
    if getattr(message, "new_chat_members", None) or getattr(message, "left_chat_member", None):
        return
    user = message.from_user
    chat = update.effective_chat
    if not chat or chat.type not in ("group", "supergroup"):
        return
    if user.is_bot:
        return
    if db.is_admin(user.id):
        return  # never moderate admins
    if db.is_whitelisted(user.id):
        return

    chat_id = chat.id
    user_id = user.id
    text = _msg_text(message)
    db.upsert_user(user_id, user.username, user.full_name)

    # Already banned / muted users: just remove their messages.
    if db.is_banned(user_id):
        await _delete(context, chat_id, message.id)
        return
    if db.is_muted(user_id):
        await _delete(context, chat_id, message.id)
        return

    analysis = fmod.analyze_text(text)
    condensed = analysis["condensed"]
    ctx = rmod.MessageContext(text, analysis)

    # --- monitor: flood / repetition / coordinated spam ---
    events = mon.monitor.record_message(chat_id, user_id, text, condensed)
    await handle_monitor_events(update, context, events, text)

    # --- rule evaluation ---
    active_rules = db.list_rules(enabled_only=True)
    hits = rmod.evaluate_rules(active_rules, ctx)
    if hits:
        best = max(hits, key=lambda r: r["severity"])
        prior = db.get_user(user_id)["violations"]
        plan = pun.build_plan(best, prior)
        await _delete(context, chat_id, message.id)
        await execute_plan(context, chat_id, user_id, plan,
                            reason=f"Правило: {best['name']}")
        db.add_violation(user_id, best["id"], chat_id, message.id, text[:500],
                         pun.describe_plan(plan))
        db.log_event("rule_hit", chat_id, user_id,
                     {"rule": best["name"], "plan": pun.describe_plan(plan)})
        if plan.get("warn"):
            await context.bot.send_message(
                chat_id, f"⚠️ @{user.username or user.full_name}, нарушение правила «{best['name']}». "
                         f"Действие: {pun.describe_plan(plan)}",
                reply_to_message_id=message.id)
        return

    # --- AI supplementary check (no hard dependency) ---
    provider = ai_mod.get_ai_provider()
    if provider and text.strip():
        verdict = provider.analyze(text, analysis)
        db.add_ai_review(user_id, chat_id, text[:500], verdict.is_spam,
                         verdict.confidence, verdict.reasons)
        if verdict.is_spam and verdict.confidence >= 0.55:
            await _delete(context, chat_id, message.id)
            prior = db.get_user(user_id)["violations"]
            plan = pun.build_plan(
                {"action": "delete", "extra_action": "warn", "severity": 3, "timeout_min": 0}, prior)
            await execute_plan(context, chat_id, user_id, plan,
                               reason=f"ИИ ({verdict.provider}, conf={verdict.confidence})")
            db.add_violation(user_id, None, chat_id, message.id, text[:500],
                             f"ИИ: {verdict.reasons}")
        elif verdict.is_spam:
            # Borderline -> queue for human review, notify admins, keep message.
            await notify_admins(
                context,
                f"🤖 <b>ИИ: подозрение на спам</b> (conf={verdict.confidence})\n"
                f"От: @{user.username or user.full_name} (id {user_id})\n"
                f"Текст: {text[:300]}\nПричины: {', '.join(verdict.reasons)}")


async def handle_monitor_events(update, context, events, text):
    message = update.effective_message
    chat = update.effective_chat
    user = message.from_user
    chat_id, user_id = chat.id, user.id
    if events.get("flood"):
        plan = {"delete": True, "warn": True, "mute_min": 30, "ban": False, "notify": False}
        await _delete(context, chat_id, message.id)
        await execute_plan(context, chat_id, user_id, plan, "Флуд")
        db.add_violation(user_id, None, chat_id, message.id, text[:200], "Флуд")
    if events.get("repeat"):
        plan = {"delete": True, "warn": True, "mute_min": 30, "ban": False, "notify": False}
        await _delete(context, chat_id, message.id)
        await execute_plan(context, chat_id, user_id, plan, "Повторяющиеся сообщения")
        db.add_violation(user_id, None, chat_id, message.id, text[:200], "Повтор")
    if events.get("coord"):
        await _delete(context, chat_id, message.id)
        await notify_admins(
            context,
            f"🚨 <b>Координированная спам-атака</b> в чате <code>{chat_id}</code>.\n"
            f"Обнаружены одинаковые сообщения от нескольких пользователей.")


# ----------------------------------------------------------------------
# chat member (join) attacks
# ----------------------------------------------------------------------
async def on_chat_member(update: Update, context: ContextTypes.DEFAULT_TYPE):
    cmu = update.chat_member
    if cmu is None:
        return
    new = cmu.new_chat_member
    old = cmu.old_chat_member
    chat_id = cmu.chat.id
    if new and old and new.status == "member" and old.status != "member":
        if mon.monitor.record_join(chat_id, new.user.id):
            await notify_admins(
                context,
                f"🚨 <b>Массовое вступление</b> в чате <code>{chat_id}</code>.\n"
                f"Включён усиленный режим модерации. Проверьте новых участников.")


# ----------------------------------------------------------------------
# admin commands
# ----------------------------------------------------------------------
def _target_from(update, context) -> int | None:
    # target = replied user, else user_id/username argument
    msg = update.effective_message
    if msg.reply_to_message and msg.reply_to_message.from_user:
        return msg.reply_to_message.from_user.id
    if context.args:
        arg = context.args[0].lstrip("@")
        if arg.lstrip("-").isdigit():
            return int(arg)
        row = db.q_one("SELECT user_id FROM users WHERE username=?", (arg,))
        return row["user_id"] if row else None
    return None


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.effective_message.reply_text(
        "🛡 PERSPECTIVA ANTI-SPAM\n\n"
        "Бот модерирует группу автоматически по настроенным правилам.\n"
        "Админ-панель доступна через Mini App (команда /admin).")


async def cmd_admin(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    if not db.is_admin(user_id):
        await update.effective_message.reply_text("⛔ Нет доступа.")
        return
    if not config.MINI_APP_URL:
        await update.effective_message.reply_text(
            "Mini App не настроен. Укажите MINI_APP_URL в .env и запустите "
            "веб-панель (run_admin.py).")
        return
    kb = InlineKeyboardMarkup([[
        InlineKeyboardButton("🛡 Открыть панель", web_app={"url": config.MINI_APP_URL})]])
    await update.effective_message.reply_text("Открыть административную панель:", reply_markup=kb)


async def cmd_rules(update: Update, context: ContextTypes.DEFAULT_TYPE):
    rules = db.list_rules()
    if not rules:
        await update.effective_message.reply_text("Правил пока нет.")
        return
    lines = [f"{r['id']}. {r['name']} [{r['match_type']}] "
             f"{'✅' if r['enabled'] else '⛔'}" for r in rules[:50]]
    await update.effective_message.reply_text("📋 Правила:\n" + "\n".join(lines))


async def cmd_addrule(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    # usage: /addrule Название | contains | казино | delete | warn | 3 | 0
    try:
        parts = " ".join(context.args).split("|")
        name = parts[0].strip()
        mtype = parts[1].strip()
        pattern = parts[2].strip()
        action = parts[3].strip() if len(parts) > 3 else "delete"
        extra = parts[4].strip() if len(parts) > 4 else "warn"
        severity = int(parts[5].strip()) if len(parts) > 5 else 1
        timeout = int(parts[6].strip()) if len(parts) > 6 else 0
    except Exception:
        await update.effective_message.reply_text(
            "Формат: /addrule Название | contains | паттерн | delete | warn | 3 | 0")
        return
    rid = db.add_rule(name=name, match_type=mtype, pattern=pattern, action=action,
                      extra_action=extra, severity=severity, timeout_min=timeout, enabled=1)
    await update.effective_message.reply_text(f"✅ Правило #{rid} добавлено.")


async def cmd_delrule(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    if not context.args:
        await update.effective_message.reply_text("Использование: /delrule <id>")
        return
    rid = int(context.args[0])
    db.delete_rule(rid)
    await update.effective_message.reply_text(f"🗑 Правило #{rid} удалено.")


async def cmd_warn(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    tid = _target_from(update, context)
    if tid:
        db.add_punishment(tid, "warning", reason="ручное предупреждение")
        await update.effective_message.reply_text(f"⚠️ Предупреждение выдано {tid}.")


async def cmd_mute(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    tid = _target_from(update, context)
    if not tid:
        return
    mins = int(context.args[1]) if len(context.args) > 1 and context.args[1].isdigit() else 60
    perms = ChatPermissions(can_send_messages=False, can_send_media_messages=False,
                            can_send_other_messages=False, can_add_web_page_previews=False)
    try:
        await context.bot.restrict_chat_member(update.effective_chat.id, tid,
                                               permissions=perms, until_date=_until(mins))
        db.add_punishment(tid, "mute", reason="ручной мут", duration_min=mins)
        await update.effective_message.reply_text(f"🔇 Мут {tid} на {mins} мин.")
    except TelegramError as e:
        await update.effective_message.reply_text(f"Ошибка: {e}")


async def cmd_ban(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    tid = _target_from(update, context)
    if not tid:
        return
    try:
        await context.bot.ban_chat_member(update.effective_chat.id, tid)
        db.add_punishment(tid, "ban", reason="ручной бан")
        await update.effective_message.reply_text(f"🚫 Бан {tid}.")
    except TelegramError as e:
        await update.effective_message.reply_text(f"Ошибка: {e}")


async def cmd_unban(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    tid = _target_from(update, context)
    if tid:
        await context.bot.unban_chat_member(update.effective_chat.id, tid,
                                            only_if_banned=True)
        db._execute("UPDATE users SET is_banned=0, banned_until=NULL WHERE user_id=?", (tid,))
        await update.effective_message.reply_text(f"✅ Разбан {tid}.")


async def cmd_whitelist(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    tid = _target_from(update, context)
    if tid:
        db.add_whitelist(tid, added_by=update.effective_user.id)
        await update.effective_message.reply_text(f"🤍 {tid} в белом списке.")


async def cmd_unwhitelist(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    tid = _target_from(update, context)
    if tid:
        db.remove_whitelist(tid)
        await update.effective_message.reply_text(f"🤍 {tid} удалён из белого списка.")


async def cmd_stats(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    s = db.stats_summary()
    await update.effective_message.reply_text(
        "📊 Статистика:\n"
        f"Участники: {s['users']}\n"
        f"Активные правила: {s['rules']}\n"
        f"Нарушений (24ч / всего): {s['violations_24h']} / {s['violations_total']}\n"
        f"Активные наказания: {s['punishments_active']}\n"
        f"Забанено сейчас: {s['banned_now']}\n"
        f"В муте сейчас: {s['muted_now']}")


async def cmd_enhanced(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not db.is_admin(update.effective_user.id):
        return
    chat_id = update.effective_chat.id
    arg = context.args[0] if context.args else None
    if arg == "off":
        mon.monitor.clear_enhanced(chat_id)
        await update.effective_message.reply_text("Усиленный режим выключен.")
    else:
        mon.monitor.enhanced[chat_id] = True
        await update.effective_message.reply_text("🚨 Усиленный режим модерации ВКЛ.")


async def error_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    log.warning("Update error: %s", context.error)


# ----------------------------------------------------------------------
# application builder / runner
# ----------------------------------------------------------------------
def build_application() -> Application:
    app = ApplicationBuilder().token(config.BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("admin", cmd_admin))
    app.add_handler(CommandHandler("rules", cmd_rules))
    app.add_handler(CommandHandler("addrule", cmd_addrule))
    app.add_handler(CommandHandler("delrule", cmd_delrule))
    app.add_handler(CommandHandler("warn", cmd_warn))
    app.add_handler(CommandHandler("mute", cmd_mute))
    app.add_handler(CommandHandler("ban", cmd_ban))
    app.add_handler(CommandHandler("unban", cmd_unban))
    app.add_handler(CommandHandler("whitelist", cmd_whitelist))
    app.add_handler(CommandHandler("unwhitelist", cmd_unwhitelist))
    app.add_handler(CommandHandler("stats", cmd_stats))
    app.add_handler(CommandHandler("enhanced", cmd_enhanced))

    app.add_handler(ChatMemberHandler(on_chat_member, ChatMemberHandler.CHAT_MEMBER))
    # Catch all group messages (text, captions, media) for moderation.
    app.add_handler(MessageHandler(
        filters.ChatType.GROUPS & ~filters.COMMAND,
        check_message))

    app.add_error_handler(error_handler)
    return app


def main():
    db.init_db()
    from . import presets
    seeded = presets.seed_defaults()
    if seeded:
        log.info("Seeded %d default rules.", seeded)
    # register the configured super-admins
    for uid in config.ADMIN_IDS:
        db.ensure_admin(uid, role="superadmin")
    log.info("Starting PERSPECTIVA ANTI-SPAM bot...")
    app = build_application()
    app.run_polling(allowed_updates=["message", "chat_member", "edited_message"])


if __name__ == "__main__":
    main()
