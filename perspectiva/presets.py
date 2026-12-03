"""
Default moderation rules seeded on first launch. Admins can edit/disable
these from the Mini App; they are only inserted once (when rules table is empty).
"""
from . import database as db

DEFAULT_RULES = [
    # name, match_type, pattern, action, extra_action, category, description, severity, timeout
    ("Казино и азартные игры", "contains", "казино", "delete", "warn", "gambling",
     "Азартные игры, ставки, букмекеры", 4, 0),
    ("Криптовалюты и инвестиции", "contains", "крипт", "delete", "warn", "scam",
     "Крипта, биржа, инвестиции без вложений", 3, 0),
    ("Предложения заработка", "contains", "заработок", "delete", "warn", "scam",
     "Обещания лёгкого заработка", 3, 0),
    ("Рекламные/укоротители ссылки", "domain", "bit.ly", "delete", "warn", "links",
     "Подозрительные укоротители ссылок", 3, 0),
    ("Мошенничество (переводы)", "contains", "перевед", "delete", "mute", "scam",
     "Просьбы перевести деньги/на счёт", 5, 0),
    ("Qiwi / кошельки", "contains", "qiwi", "delete", "warn", "scam",
     "Реклама платёжных кошельков", 3, 0),
    ("Срочность / манипуляция", "contains", "только сегодня", "delete", "warn", "manipulation",
     "Манипулятивная срочность", 2, 0),
    ("Спам-рассылка (t.me ссылки)", "link", "t.me", "delete", "warn", "links",
     "Приглашения в сторонние каналы", 3, 0),
    # Critical category: immediate ban on clearly malicious patterns.
    ("Явный мошеннический развод", "contains", "ваш аккаунт заблок", "ban", "none", "scam",
     "Фишинг / развод под блокировку", 5, 0),
]


def seed_defaults():
    existing = db.q_one("SELECT COUNT(*) c FROM rules")
    if existing and existing["c"] > 0:
        return 0
    count = 0
    for name, mtype, pattern, action, extra, cat, desc, sev, timeout in DEFAULT_RULES:
        db.add_rule(
            name=name, match_type=mtype, pattern=pattern, action=action,
            extra_action=extra, category=cat, description=desc,
            severity=sev, timeout_min=timeout, enabled=1,
        )
        count += 1
    return count
