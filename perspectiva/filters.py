"""
Static text analysis: link/domain extraction, phone detection, and a
lightweight spam-signal scorer. The signal scorer is reused by the local
(free, offline) AI provider so the system works with zero paid APIs.
"""
import re
from . import utils

PHONE_RE = re.compile(r"(?:\+?\d[\d\-\s()]{7,}\d)")
MULTI_LINK_RE = re.compile(r"https?://", re.IGNORECASE)

# Cheap "does this look like spam/ads/scam" keyword signals (Russian + common).
SIGNAL_WORDS = {
    "casino": ["казино", "казино", "кэшбэк", "ставк", "букмек", "лотере", "розыгрыш", "джекпот"],
    "earn": ["заработок", "заработа", "заработа", "без вложен", "пассивны", "доход", "инвестици",
             "инвестир", "крипт", "бирж", "трейдинг", "финансист", "процент", "прибыль"],
    "ads": ["скидк", "акци", "распродаж", "купить", "продам", "продаю", "куплю", "дешев", "недорог",
            "заказать", "магазин", "доставк"],
    "scam": ["перевед", "перевод", "qiwi", "кошелек", "карт", "счет", "срочно", "только сегодня",
             "ограниченн", "бесплатн", "подар", "выигрыш", "бонус", "кредит", "займ"],
}

ALL_SIGNALS = {w for grp in SIGNAL_WORDS.values() for w in grp}


def analyze_text(text: str) -> dict:
    condensed = utils.condense(text)
    urls = utils.extract_urls(text)
    domains = [d for _, d in urls]
    tg_links = utils.looks_like_tg_link(text)
    phones = PHONE_RE.findall(text)
    has_link = len(urls) > 0
    has_phone = len(phones) > 0
    return {
        "condensed": condensed,
        "urls": urls,
        "domains": domains,
        "tg_links": tg_links,
        "phones": phones,
        "has_link": has_link,
        "has_phone": has_phone,
        "link_count": len(urls),
    }


def signal_score(text: str, analysis: dict | None = None) -> tuple[float, list[str]]:
    """
    Returns (confidence 0..1, reasons[]). Pure heuristics, no network.
    """
    analysis = analysis or analyze_text(text)
    condensed = analysis["condensed"]
    reasons = []
    score = 0.0

    lowered = text.lower()

    # Keyword signals — each category that fires adds weight, and several
    # different categories together strongly imply spam.
    hit_groups = 0
    for grp, words in SIGNAL_WORDS.items():
        hit = [w for w in words if w in lowered]
        if hit:
            score += 0.2
            hit_groups += 1
            reasons.append(f"spam-ключевые слова ({grp}): {', '.join(hit[:3])}")
    if hit_groups >= 2:
        score += 0.15
        reasons.append(f"несколько категорий спама ({hit_groups})")

    # Links / domains
    if analysis["link_count"] >= 2:
        score += 0.2
        reasons.append(f"несколько ссылок: {analysis['link_count']}")
    if analysis["has_link"]:
        score += 0.08
        reasons.append("содержит внешнюю ссылку")
    # Suspicious TLDs / shortening
    susp = [d for d in analysis["domains"] if any(t in d for t in
             ["bit.ly", "tinyurl", "cutt.ly", "cfn", ".ru.com", "t.me/joinchat", "t.me/+"])]
    if susp:
        score += 0.2
        reasons.append(f"подозрительные домены: {', '.join(susp[:3])}")

    # Telegram invites to unknown channels
    if analysis["tg_links"]:
        score += 0.1
        reasons.append(f"telegram-ссылки: {', '.join(analysis['tg_links'][:3])}")

    # Phone numbers
    if analysis["has_phone"]:
        score += 0.12
        reasons.append("номер телефона в тексте")

    # Excessive punctuation / caps (shouting)
    if text and (sum(1 for c in text if c in "!?") >= 5):
        score += 0.08
        reasons.append("много восклицательных/вопросительных знаков")
    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 10:
        caps = sum(1 for c in letters if c.isupper())
        if caps / len(letters) > 0.6:
            score += 0.1
            reasons.append("преимущественно ЗАГЛАВНЫЕ буквы")

    # Repeated letters (evasion / shouting)
    if utils._REPEAT_RE.search(condensed):
        score += 0.06
        reasons.append("повторяющиеся символы (обход фильтров)")

    return min(score, 1.0), reasons
