"""
SQLite persistence layer for PERSPECTIVA ANTI-SPAM.
No external database server required (0 € hosting friendly).
"""
import os
import sqlite3
import json
import threading
from datetime import datetime, timezone
from typing import Optional

from . import config

_local = threading.local()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_conn() -> sqlite3.Connection:
    db_dir = os.path.dirname(config.DB_PATH)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    conn = get_conn()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
    user_id     INTEGER PRIMARY KEY,
    username    TEXT,
    full_name   TEXT,
    role        TEXT NOT NULL DEFAULT 'admin',
    added_by    INTEGER,
    added_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    user_id        INTEGER PRIMARY KEY,
    username       TEXT,
    full_name      TEXT,
    warnings       INTEGER NOT NULL DEFAULT 0,
    violations     INTEGER NOT NULL DEFAULT 0,
    is_whitelisted INTEGER NOT NULL DEFAULT 0,
    is_banned      INTEGER NOT NULL DEFAULT 0,
    banned_until   TEXT,
    mute_until     TEXT,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    description  TEXT,
    category     TEXT NOT NULL DEFAULT 'general',
    enabled      INTEGER NOT NULL DEFAULT 1,
    match_type   TEXT NOT NULL,   -- contains | exact | starts | regex | link | domain | repetition | flood
    pattern      TEXT NOT NULL,
    action       TEXT NOT NULL,   -- delete | warn | mute | ban | notify | none
    extra_action TEXT NOT NULL DEFAULT 'none', -- warn | mute | ban | none
    severity     INTEGER NOT NULL DEFAULT 1,
    timeout_min  INTEGER NOT NULL DEFAULT 0,  -- mute/ban duration in minutes (0 = permanent/until-removed)
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS violations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    rule_id       INTEGER,
    chat_id       INTEGER,
    message_id    INTEGER,
    message_text  TEXT,
    action_taken  TEXT,
    ai_verdict    TEXT,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS punishments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL,
    type          TEXT NOT NULL,  -- warning | mute | ban
    reason        TEXT,
    duration_min  INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    expires_at    TEXT,
    active        INTEGER NOT NULL DEFAULT 1,
    revoked       INTEGER NOT NULL DEFAULT 0,
    revoked_by    INTEGER,
    revoked_at    TEXT
);

CREATE TABLE IF NOT EXISTS whitelist (
    user_id    INTEGER PRIMARY KEY,
    added_by   INTEGER,
    added_at   TEXT NOT NULL,
    note       TEXT
);

CREATE TABLE IF NOT EXISTS event_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    type       TEXT NOT NULL,
    chat_id    INTEGER,
    user_id    INTEGER,
    details    TEXT
);

CREATE TABLE IF NOT EXISTS ai_review (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    chat_id     INTEGER,
    message_text TEXT,
    is_spam     INTEGER,
    confidence  REAL,
    reasons     TEXT,
    reviewed_by INTEGER,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE INDEX IF NOT EXISTS idx_violations_user ON violations(user_id);
CREATE INDEX IF NOT EXISTS idx_violations_created ON violations(created_at);
CREATE INDEX IF NOT EXISTS idx_punishments_user ON punishments(user_id);
CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled);
CREATE INDEX IF NOT EXISTS idx_event_log_ts ON event_log(ts);
"""


# ----------------------------- helpers ---------------------------------
def _execute(sql, params=()):
    conn = get_conn()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur
    finally:
        conn.close()


def q_one(sql, params=()):
    conn = get_conn()
    try:
        cur = conn.execute(sql, params)
        return cur.fetchone()
    finally:
        conn.close()


def q_all(sql, params=()):
    conn = get_conn()
    try:
        cur = conn.execute(sql, params)
        return cur.fetchall()
    finally:
        conn.close()


# ----------------------------- admins ----------------------------------
def ensure_admin(user_id: int, username=None, full_name=None, role="admin", added_by=None):
    existing = q_one("SELECT 1 FROM admins WHERE user_id=?", (user_id,))
    if not existing:
        _execute(
            "INSERT INTO admins(user_id,username,full_name,role,added_by,added_at) VALUES(?,?,?,?,?,?)",
            (user_id, username, full_name, role, added_by, _now()),
        )


def is_admin(user_id: int) -> bool:
    if user_id in config.ADMIN_IDS:
        return True
    row = q_one("SELECT 1 FROM admins WHERE user_id=?", (user_id,))
    return row is not None


def list_admins():
    return q_all("SELECT * FROM admins ORDER BY added_at")


# ----------------------------- users -----------------------------------
def upsert_user(user_id: int, username=None, full_name=None):
    existing = q_one("SELECT 1 FROM users WHERE user_id=?", (user_id,))
    now = _now()
    if existing:
        _execute(
            "UPDATE users SET username=COALESCE(?,username), full_name=COALESCE(?,full_name), last_seen=? WHERE user_id=?",
            (username, full_name, now, user_id),
        )
    else:
        _execute(
            "INSERT INTO users(user_id,username,full_name,first_seen,last_seen) VALUES(?,?,?,?,?)",
            (user_id, username, full_name, now, now),
        )


def get_user(user_id: int):
    return q_one("SELECT * FROM users WHERE user_id=?", (user_id,))


def is_whitelisted(user_id: int) -> bool:
    row = q_one("SELECT 1 FROM whitelist WHERE user_id=?", (user_id,))
    return row is not None


def is_muted(user_id: int) -> bool:
    row = get_user(user_id)
    if not row or not row["mute_until"]:
        return False
    return row["mute_until"] > _now()


def is_banned(user_id: int) -> bool:
    row = get_user(user_id)
    if not row:
        return False
    if row["is_banned"]:
        if row["banned_until"] and row["banned_until"] <= _now():
            _execute("UPDATE users SET is_banned=0, banned_until=NULL WHERE user_id=?", (user_id,))
            return False
        return True
    return False


# ----------------------------- rules ------------------------------------
def add_rule(name, match_type, pattern, action="delete", extra_action="none",
             category="general", description="", severity=1, timeout_min=0, enabled=1):
    now = _now()
    cur = _execute(
        """INSERT INTO rules(name,description,category,enabled,match_type,pattern,
           action,extra_action,severity,timeout_min,created_at,updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (name, description, category, int(enabled), match_type, pattern,
         action, extra_action, severity, timeout_min, now, now),
    )
    return cur.lastrowid


def list_rules(enabled_only=False):
    if enabled_only:
        return q_all("SELECT * FROM rules WHERE enabled=1 ORDER BY category, severity DESC, id")
    return q_all("SELECT * FROM rules ORDER BY category, severity DESC, id")


def get_rule(rule_id: int):
    return q_one("SELECT * FROM rules WHERE id=?", (rule_id,))


def update_rule(rule_id: int, **fields):
    allowed = {"name", "description", "category", "enabled", "match_type",
               "pattern", "action", "extra_action", "severity", "timeout_min"}
    sets = []
    params = []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?")
            params.append(v)
    if not sets:
        return
    sets.append("updated_at=?")
    params.append(_now())
    params.append(rule_id)
    _execute(f"UPDATE rules SET {', '.join(sets)} WHERE id=?", params)


def delete_rule(rule_id: int):
    _execute("DELETE FROM rules WHERE id=?", (rule_id,))


def set_rule_enabled(rule_id: int, enabled: bool):
    _execute("UPDATE rules SET enabled=?, updated_at=? WHERE id=?",
             (int(enabled), _now(), rule_id))


# --------------------------- violations ---------------------------------
def add_violation(user_id, rule_id, chat_id, message_id, message_text,
                  action_taken, ai_verdict=None):
    _execute(
        """INSERT INTO violations(user_id,rule_id,chat_id,message_id,message_text,
           action_taken,ai_verdict,created_at) VALUES(?,?,?,?,?,?,?,?)""",
        (user_id, rule_id, chat_id, message_id, message_text, action_taken,
         ai_verdict, _now()),
    )
    _execute("UPDATE users SET violations=violations+1 WHERE user_id=?", (user_id,))


def recent_violations(user_id: int, limit=50):
    return q_all("SELECT * FROM violations WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
                 (user_id, limit))


# --------------------------- punishments --------------------------------
def add_punishment(user_id, ptype, reason="", duration_min=0, created_at=None):
    now = created_at or _now()
    expires = None
    if duration_min and duration_min > 0:
        from datetime import timedelta
        dt = datetime.fromisoformat(now) + timedelta(minutes=duration_min)
        expires = dt.isoformat()
    cur = _execute(
        "INSERT INTO punishments(user_id,type,reason,duration_min,created_at,expires_at) VALUES(?,?,?,?,?,?)",
        (user_id, ptype, reason, duration_min, now, expires),
    )
    if ptype == "warning":
        _execute("UPDATE users SET warnings=warnings+1 WHERE user_id=?", (user_id,))
    elif ptype == "mute":
        _execute("UPDATE users SET mute_until=? WHERE user_id=?", (expires or "9999-12-31T00:00:00+00:00", user_id))
    elif ptype == "ban":
        _execute("UPDATE users SET is_banned=1, banned_until=? WHERE user_id=?", (expires, user_id))
    return cur.lastrowid


def revoke_punishment(pun_id: int, by: int):
    row = q_one("SELECT * FROM punishments WHERE id=?", (pun_id,))
    if not row or row["revoked"]:
        return False
    _execute("UPDATE punishments SET revoked=1, revoked_by=?, revoked_at=? WHERE id=?",
             (by, _now(), pun_id))
    if row["type"] == "mute":
        _execute("UPDATE users SET mute_until=NULL WHERE user_id=?", (row["user_id"],))
    elif row["type"] == "ban":
        _execute("UPDATE users SET is_banned=0, banned_until=NULL WHERE user_id=?", (row["user_id"],))
    elif row["type"] == "warning":
        _execute("UPDATE users SET warnings=MAX(0, warnings-1) WHERE user_id=?", (row["user_id"],))
    return True


def list_punishments(active_only=False, limit=100):
    if active_only:
        return q_all("SELECT * FROM punishments WHERE active=1 AND revoked=0 ORDER BY created_at DESC LIMIT ?", (limit,))
    return q_all("SELECT * FROM punishments ORDER BY created_at DESC LIMIT ?", (limit,))


# ----------------------------- whitelist --------------------------------
def add_whitelist(user_id, added_by=None, note=""):
    _execute("INSERT OR REPLACE INTO whitelist(user_id,added_by,added_at,note) VALUES(?,?,?,?)",
             (user_id, added_by, _now(), note))
    _execute("UPDATE users SET is_whitelisted=1 WHERE user_id=?", (user_id,))


def remove_whitelist(user_id):
    _execute("DELETE FROM whitelist WHERE user_id=?", (user_id,))
    _execute("UPDATE users SET is_whitelisted=0 WHERE user_id=?", (user_id,))


# ----------------------------- event log --------------------------------
def log_event(etype: str, chat_id=None, user_id=None, details=None):
    _execute(
        "INSERT INTO event_log(ts,type,chat_id,user_id,details) VALUES(?,?,?,?,?)",
        (_now(), etype, chat_id, user_id, json.dumps(details) if details is not None else None),
    )


def recent_events(limit=100):
    return q_all("SELECT * FROM event_log ORDER BY ts DESC LIMIT ?", (limit,))


# ----------------------------- AI review --------------------------------
def add_ai_review(user_id, chat_id, message_text, is_spam, confidence, reasons):
    _execute(
        """INSERT INTO ai_review(user_id,chat_id,message_text,is_spam,confidence,reasons,created_at)
           VALUES(?,?,?,?,?,?,?)""",
        (user_id, chat_id, message_text, int(bool(is_spam)), confidence,
         json.dumps(reasons), _now()),
    )


# ----------------------------- settings ----------------------------------
def get_setting(key: str, default=None):
    row = q_one("SELECT value FROM settings WHERE key=?", (key,))
    return row["value"] if row else default


def set_setting(key: str, value):
    _execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
             (key, str(value)))


def stats_summary():
    s = {}
    s["users"] = q_one("SELECT COUNT(*) c FROM users")["c"]
    s["rules"] = q_one("SELECT COUNT(*) c FROM rules WHERE enabled=1")["c"]
    s["violations_24h"] = q_one(
        "SELECT COUNT(*) c FROM violations WHERE created_at > datetime('now','-1 day')")["c"]
    s["violations_total"] = q_one("SELECT COUNT(*) c FROM violations")["c"]
    s["punishments_active"] = q_one(
        "SELECT COUNT(*) c FROM punishments WHERE revoked=0 AND (expires_at IS NULL OR expires_at > ?)",
        (_now(),))["c"]
    s["banned_now"] = q_one("SELECT COUNT(*) c FROM users WHERE is_banned=1")["c"]
    s["muted_now"] = q_one("SELECT COUNT(*) c FROM users WHERE mute_until IS NOT NULL AND mute_until > ?",
                           (_now(),))["c"]
    return s
