"""
Admin Mini App backend (Flask).
Serves the web panel and a JSON API. Every API call is authenticated by
validating Telegram WebApp `initData` (HMAC with BOT_TOKEN) and checking
that the caller is an admin.
"""
import os
import time
import hmac
import hashlib
import urllib.parse
import json
from functools import wraps

from flask import Flask, request, jsonify, send_from_directory, Response

from . import config, log, database as db

app = Flask(__name__, static_folder=None)


# ----------------------------------------------------------------------
# Telegram WebApp initData validation
# ----------------------------------------------------------------------
def validate_init_data(init_data: str):
    if not init_data:
        return None
    # ВАЖНО: data_check_string строится из СЫРЫХ (URL-кодированных) значений,
    # как их присылает Telegram (официальный пример: user=%7B%22id%22...%7D).
    raw = {}
    for part in init_data.split("&"):
        if "=" not in part:
            continue
        k, _, v = part.partition("=")
        raw[k] = v
    hash_str = raw.pop("hash", None)
    if not hash_str:
        return None
    data_check = "\n".join(f"{k}={raw[k]}" for k in sorted(raw))
    secret = hmac.new(b"WebAppData", config.BOT_TOKEN.encode(), hashlib.sha256).digest()
    calc = hmac.new(secret, data_check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc, hash_str):
        return None
    auth_date = int(raw.get("auth_date", 0))
    if time.time() - auth_date > 86400 * 2:  # ~2 days stale
        return None
    return {k: urllib.parse.unquote(v) for k, v in raw.items()}


def current_user_id():
    init = (request.headers.get("X-Telegram-InitData")
            or request.args.get("initData")
            or (request.get_json(silent=True) or {}).get("initData"))
    parsed = validate_init_data(init)
    if not parsed:
        return None, None
    try:
        user = json.loads(parsed.get("user", "{}"))
        return int(user.get("id")), user
    except Exception:
        return None, None


def require_admin(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        uid, user = current_user_id()
        if uid is None:
            return jsonify(ok=False, error="invalid initData"), 401
        if not db.is_admin(uid):
            return jsonify(ok=False, error="forbidden"), 403
        request._admin_id = uid
        return fn(*a, **k)
    return wrapper


@app.after_request
def cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Telegram-InitData"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
    return resp


@app.route("/api/health")
def health():
    return jsonify(ok=True, ai=config.AI_PROVIDER, enhanced=False)


@app.route("/api/auth", methods=["POST"])
def auth():
    init = (request.get_json(silent=True) or {}).get("initData", "")
    parsed = validate_init_data(init)
    if not parsed:
        return jsonify(ok=False, error="invalid"), 401
    user = json.loads(parsed.get("user", "{}"))
    uid = int(user.get("id", 0))
    return jsonify(ok=True, user=user, is_admin=db.is_admin(uid))


# ----------------------------- rules -----------------------------------
@app.route("/api/rules")
@require_admin
def api_rules():
    rules = db.list_rules()
    return jsonify(ok=True, rules=[dict(r) for r in rules])


@app.route("/api/rules", methods=["POST"])
@require_admin
def api_add_rule():
    d = request.get_json(silent=True) or {}
    rid = db.add_rule(
        name=d.get("name", "Новое правило"),
        match_type=d.get("match_type", "contains"),
        pattern=d.get("pattern", ""),
        action=d.get("action", "delete"),
        extra_action=d.get("extra_action", "warn"),
        category=d.get("category", "general"),
        description=d.get("description", ""),
        severity=int(d.get("severity", 1)),
        timeout_min=int(d.get("timeout_min", 0)),
        enabled=1 if d.get("enabled", True) else 0,
    )
    return jsonify(ok=True, id=rid)


@app.route("/api/rules/<int:rid>", methods=["PATCH"])
@require_admin
def api_patch_rule(rid):
    d = request.get_json(silent=True) or {}
    db.update_rule(rid, **d)
    return jsonify(ok=True)


@app.route("/api/rules/<int:rid>/toggle", methods=["POST"])
@require_admin
def api_toggle_rule(rid):
    enabled = bool((request.get_json(silent=True) or {}).get("enabled", True))
    db.set_rule_enabled(rid, enabled)
    return jsonify(ok=True, enabled=enabled)


@app.route("/api/rules/<int:rid>", methods=["DELETE"])
@require_admin
def api_del_rule(rid):
    db.delete_rule(rid)
    return jsonify(ok=True)


# --------------------------- violations ---------------------------------
@app.route("/api/violations")
@require_admin
def api_violations():
    uid = request.args.get("user_id")
    if uid:
        rows = db.recent_violations(int(uid))
    else:
        rows = db.q_all("SELECT * FROM violations ORDER BY created_at DESC LIMIT 200")
    return jsonify(ok=True, violations=[dict(r) for r in rows])


# --------------------------- punishments --------------------------------
@app.route("/api/punishments")
@require_admin
def api_punishments():
    rows = db.list_punishments(active_only=False, limit=200)
    return jsonify(ok=True, punishments=[dict(r) for r in rows])


@app.route("/api/punishments/<int:pid>/revoke", methods=["POST"])
@require_admin
def api_revoke(pid):
    ok = db.revoke_punishment(pid, request._admin_id)
    return jsonify(ok=ok)


# ----------------------------- whitelist --------------------------------
@app.route("/api/whitelist")
@require_admin
def api_whitelist():
    rows = db.q_all("SELECT * FROM whitelist ORDER BY added_at DESC")
    return jsonify(ok=True, whitelist=[dict(r) for r in rows])


@app.route("/api/whitelist", methods=["POST"])
@require_admin
def api_add_whitelist():
    d = request.get_json(silent=True) or {}
    uid = int(d.get("user_id"))
    db.add_whitelist(uid, added_by=request._admin_id, note=d.get("note", ""))
    return jsonify(ok=True)


@app.route("/api/whitelist/<int:uid>", methods=["DELETE"])
@require_admin
def api_del_whitelist(uid):
    db.remove_whitelist(uid)
    return jsonify(ok=True)


# ----------------------------- review -----------------------------------
@app.route("/api/review")
@require_admin
def api_review():
    rows = db.q_all("SELECT * FROM ai_review WHERE reviewed_by IS NULL ORDER BY created_at DESC LIMIT 200")
    return jsonify(ok=True, reviews=[dict(r) for r in rows])


@app.route("/api/review/<int:rid>/decide", methods=["POST"])
@require_admin
def api_review_decide(rid):
    d = request.get_json(silent=True) or {}
    is_spam = bool(d.get("is_spam"))
    db._execute("UPDATE ai_review SET reviewed_by=?, is_spam=? WHERE id=?",
                (request._admin_id, int(is_spam), rid))
    return jsonify(ok=True)


# --------------------------- analytics / misc ---------------------------
@app.route("/api/analytics")
@require_admin
def api_analytics():
    return jsonify(ok=True, stats=db.stats_summary())


@app.route("/api/admins")
@require_admin
def api_admins():
    return jsonify(ok=True, admins=[dict(a) for a in db.list_admins()])


@app.route("/api/log")
@require_admin
def api_log():
    rows = db.recent_events(limit=200)
    return jsonify(ok=True, events=[dict(r) for r in rows])


# ----------------------------- Mini App ---------------------------------
@app.route("/")
@app.route("/app")
def mini_app():
    # The HTML is served from the package's templates folder.
    base = os.path.dirname(__file__)
    return send_from_directory(os.path.join(base, "templates"), "index.html")


def run():
    db.init_db()
    # On hosting platforms (Render, Hugging Face Spaces, Railway, …) the port
    # is injected via $PORT. Fall back to the configured value locally.
    port = int(__import__("os").environ.get("PORT", config.ADMIN_PORT))
    log.info("Admin Mini App listening on %s:%s", config.ADMIN_HOST, port)
    app.run(host=config.ADMIN_HOST, port=port, debug=False)


if __name__ == "__main__":
    run()
