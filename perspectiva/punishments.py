"""
Punishment planning. Maps a matched rule + the offender's history onto a
concrete reaction plan. Execution (deleting messages, muting, banning) is
performed by bot.py, which holds the Telegram Bot object.

Escalation ladder (for rules whose primary action is just "delete"):
  offense 0 -> warn
  offense 1 -> mute 60 min
  offense 2 -> mute 360 min
  offense 3+ -> ban
A rule with severity >= 5 (critical) bans immediately and warns.
"""
from . import log

CRITICAL_SEVERITY = 5
_LADDER = [("warn", 0), ("mute", 60), ("mute", 360), ("ban", 0)]


def _apply(plan: dict, action: str, timeout: int, prior: int):
    if action == "warn":
        plan["warn"] = True
    elif action == "notify":
        plan["notify"] = True
    elif action == "mute":
        base = timeout if timeout and timeout > 0 else 60
        if prior > 0:
            base = max(base, 60 * (prior + 1))
        plan["mute_min"] = max(plan["mute_min"], base)
    elif action == "ban":
        plan["ban"] = True


def build_plan(rule: dict, prior_violations: int) -> dict:
    plan = {"delete": True, "warn": False, "mute_min": 0, "ban": False, "notify": False}
    critical = rule.get("severity", 1) >= CRITICAL_SEVERITY

    if critical:
        plan["ban"] = True
        plan["warn"] = True
        return plan

    action = rule.get("action", "delete")
    extra = rule.get("extra_action", "none")
    timeout = rule.get("timeout_min", 0) or 0

    if action in ("warn", "mute", "ban", "notify"):
        _apply(plan, action, timeout, prior_violations)
    elif action == "delete":
        act, dur = _LADDER[min(prior_violations, len(_LADDER) - 1)]
        _apply(plan, act, dur, prior_violations)

    if extra in ("warn", "mute", "ban"):
        _apply(plan, extra, timeout, prior_violations)

    return plan


def describe_plan(plan: dict) -> str:
    parts = []
    if plan["ban"]:
        parts.append("бан")
    if plan["mute_min"]:
        parts.append(f"мут на {plan['mute_min']} мин")
    if plan["warn"]:
        parts.append("предупреждение")
    if plan["notify"]:
        parts.append("уведомление админам")
    if plan["delete"]:
        parts.append("удаление сообщения")
    return ", ".join(parts) if parts else "без действия"
