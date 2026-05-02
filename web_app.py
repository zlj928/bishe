from __future__ import annotations

from typing import Optional, Dict, Any, List

from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash

from crypto_core.key_derivation import create_user_credentials, verify_password, derive_key
from crypto_core.password_strength import evaluate_password_strength
from crypto_core.aes_gcm import encrypt_payload, decrypt_payload
from crypto_core.hibp_client import check_password_pwned
from crypto_core.password_generator import PasswordGeneratorOptions, generate_password_with_strength
from services.analysis_service import analyze_vault, build_llm_context
from ai.advisor import generate_advice
from services.config_service import load_llm_config, save_llm_config, LLMConfig
from storage.db import init_db
from storage.repositories import (
    get_user_by_username,
    get_user_by_id,
    create_user,
    list_entries,
    get_entry,
    create_entry,
    update_entry,
    delete_entry,
    update_user_credentials,
    update_login_attempts,
    update_last_login,
    list_users,
)


app = Flask(__name__)
app.secret_key = "change-me-in-production"


@app.template_filter("nl2br")
def nl2br_filter(s: str) -> str:
    return (s or "").replace("\n", "<br>\n")


def current_user() -> Optional[Dict[str, Any]]:
    username = session.get("username")
    user_id = session.get("user_id")
    key = session.get("key")
    if not username or not user_id or not key:
        return None
    return {"id": user_id, "username": username, "key": bytes.fromhex(key)}


@app.route("/")
def index():
    if current_user():
        return redirect(url_for("vault"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_user_by_username(username)
        if not user:
            flash("用户不存在，请先注册。", "error")
        else:
            # 检查是否被锁定
            locked_until = user.get("locked_until")
            from datetime import datetime
            from storage.repositories import TZ_CN  # reuse timezone

            if locked_until:
                try:
                    locked_time = datetime.fromisoformat(locked_until)
                except ValueError:
                    locked_time = None
                now = datetime.now(TZ_CN)
                if locked_time and locked_time > now:
                    flash(f"账户已锁定至 {locked_until}，请稍后再试。", "error")
                    return render_template("login.html", users=list_users(), last_username=username)

            key = verify_password(password, user["salt"], user["key_hash"], user["kdf_iterations"])
            if key is None:
                failed = int(user.get("failed_attempts", 0)) + 1
                MAX_FAILED = 5
                if failed >= MAX_FAILED:
                    lock_minutes = 15
                    now = datetime.now(TZ_CN)
                    locked_time = now.replace(microsecond=0) + timedelta(minutes=lock_minutes)
                    update_login_attempts(user["id"], 0, locked_time.isoformat())
                    flash(f"密码错误次数过多，账户已锁定 {lock_minutes} 分钟。", "error")
                else:
                    update_login_attempts(user["id"], failed, None)
                    remaining = MAX_FAILED - failed
                    flash(f"主密码不正确，还可以尝试 {remaining} 次。", "error")
            else:
                update_login_attempts(user["id"], 0, None)
                update_last_login(user["id"])
                session["username"] = username
                session["user_id"] = user["id"]
                session["key"] = key.hex()
                resp = redirect(url_for("vault"))
                resp.set_cookie("last_username", username, max_age=30 * 24 * 3600)
                return resp
    users = list_users()
    last_username = request.cookies.get("last_username", "")
    return render_template("login.html", users=users, last_username=last_username)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not username or not password:
            flash("用户名和主密码不能为空。", "error")
        elif password != confirm:
            flash("两次输入的密码不一致。", "error")
        elif get_user_by_username(username):
            flash("该用户名已存在。", "error")
        else:
            strength = evaluate_password_strength(password)
            if strength.score < 60:
                flash("当前主密码强度低于 60，建议改为更复杂的密码。", "warning")
            salt, key_hash, iterations = create_user_credentials(password)
            user_id = create_user(username, salt, key_hash, iterations)
            key = derive_key(password, salt, iterations)
            session["username"] = username
            session["user_id"] = user_id
            session["key"] = key.hex()
            return redirect(url_for("vault"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/vault")
def vault():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    search = request.args.get("q") or None
    entries = list_entries(user["id"], search)
    return render_template("vault.html", entries=entries, search=search or "")


@app.route("/entry/new", methods=["GET", "POST"])
def entry_new():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        payload = {
            "name": name,
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", ""),
            "url": request.form.get("url", "").strip(),
            "tags": request.form.get("tags", "").strip(),
            "notes": request.form.get("notes", "").strip(),
        }
        if not name:
            flash("名称不能为空。", "error")
        else:
            strength = evaluate_password_strength(payload["password"])
            if payload["password"] and strength.score < 60:
                flash("该条目密码强度低于 60，建议修改为更复杂的密码。", "warning")
            iv, ciphertext, tag = encrypt_payload(user["key"], payload)
            create_entry(user["id"], name, iv, tag, ciphertext)
            return redirect(url_for("vault"))
    return render_template("entry_form.html", entry=None)


@app.route("/entry/<int:entry_id>/edit", methods=["GET", "POST"])
def entry_edit(entry_id: int):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    raw = get_entry(entry_id, user["id"])
    if not raw:
        flash("条目不存在。", "error")
        return redirect(url_for("vault"))
    data = decrypt_payload(user["key"], raw["iv"], raw["ciphertext"], raw["tag"])
    data["id"] = raw["id"]
    data["name"] = raw["name"]
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        payload = {
            "name": name,
            "username": request.form.get("username", "").strip(),
            "password": request.form.get("password", ""),
            "url": request.form.get("url", "").strip(),
            "tags": request.form.get("tags", "").strip(),
            "notes": request.form.get("notes", "").strip(),
        }
        if not name:
            flash("名称不能为空。", "error")
        else:
            strength = evaluate_password_strength(payload["password"])
            if payload["password"] and strength.score < 60:
                flash("该条目密码强度低于 60，建议修改为更复杂的密码。", "warning")
            iv, ciphertext, tag = encrypt_payload(user["key"], payload)
            update_entry(entry_id, user["id"], name, iv, tag, ciphertext)
            return redirect(url_for("vault"))
    return render_template("entry_form.html", entry=data)


@app.route("/entry/<int:entry_id>/delete", methods=["POST"])
def entry_delete_view(entry_id: int):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    delete_entry(entry_id, user["id"])
    return redirect(url_for("vault"))


@app.route("/api/password_strength", methods=["POST"])
def api_password_strength():
    password = request.json.get("password", "")
    strength = evaluate_password_strength(password)
    return jsonify(
        {"score": strength.score, "label": strength.level, "suggestions": strength.suggestions}
    )


@app.route("/api/password_pwned", methods=["POST"])
def api_password_pwned():
    password = request.json.get("password", "")
    count = check_password_pwned(password)
    return jsonify({"count": count if count is not None else -1})


@app.route("/api/ai_chat", methods=["POST"])
def api_ai_chat():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "未登录"}), 401

    payload = request.json or {}
    question = (payload.get("question") or "").strip()
    if not question:
        return jsonify({"ok": False, "error": "问题不能为空"}), 400

    analysis = analyze_vault(user["id"], user["key"])
    history_payload = payload.get("history") or []
    if not isinstance(history_payload, list):
        history_payload = []
    history: List[Dict[str, str]] = [
        {"role": msg.get("role", ""), "text": msg.get("text", "")}
        for msg in history_payload
        if isinstance(msg, dict)
    ]

    answer = generate_advice(question, analysis, history)
    cfg = load_llm_config()
    if cfg.provider != "disabled" and not cfg.api_key:
        # 若用户启用了 provider 但没填 key，给出友好提示
        answer = "检测到你已启用大模型，但尚未配置 API Key。请先进入“设置”填写 API Key。当前已使用规则/本地降级回复：\n" + answer

    # 服务器端也维护一份历史，便于 /ai_advisor 页面使用
    history.append({"role": "user", "text": question})
    history.append({"role": "ai", "text": answer})
    session["ai_history"] = history

    return jsonify({"ok": True, "answer": answer, "history": history})


@app.route("/api/generate_password", methods=["POST"])
def api_generate_password():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "未登录"}), 401

    data = request.json or {}
    length = int(data.get("length", 16) or 16)
    opts = PasswordGeneratorOptions(
        length=length,
        use_upper=bool(data.get("use_upper", True)),
        use_lower=bool(data.get("use_lower", True)),
        use_digits=bool(data.get("use_digits", True)),
        use_symbols=bool(data.get("use_symbols", True)),
    )
    try:
        pwd, strength = generate_password_with_strength(opts)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400

    return jsonify(
        {
            "ok": True,
            "password": pwd,
            "strength": {
                "score": strength.score,
                "level": strength.level,
                "suggestions": strength.suggestions,
            },
        }
    )


@app.route("/settings", methods=["GET", "POST"])
def settings():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    cfg = load_llm_config()
    if request.method == "POST":
        provider = request.form.get("provider", "disabled")
        api_key = request.form.get("api_key", "")
        base_url = request.form.get("base_url", "")
        model = request.form.get("model", "")
        max_tokens = int(request.form.get("max_tokens", "512") or 512)
        timeout_seconds = int(request.form.get("timeout_seconds", "20") or 20)
        cfg = LLMConfig(
            provider=provider,  # type: ignore[arg-type]
            api_key=api_key.strip(),
            base_url=base_url.strip(),
            model=model.strip(),
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
        )
        save_llm_config(cfg)
        flash("设置已保存。", "success")
        return redirect(url_for("vault"))

    return render_template("settings.html", cfg=cfg)


@app.route("/account/change_password", methods=["GET", "POST"])
def change_password():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    if request.method == "POST":
        old_pwd = request.form.get("old_password", "")
        new_pwd = request.form.get("new_password", "")
        confirm = request.form.get("confirm", "")
        if not old_pwd or not new_pwd:
            flash("旧密码和新密码均不能为空。", "error")
        elif new_pwd != confirm:
            flash("两次输入的新密码不一致。", "error")
        else:
            db_user = get_user_by_id(user["id"])
            if not db_user:
                flash("用户不存在。", "error")
            else:
                old_key = verify_password(
                    old_pwd, db_user["salt"], db_user["key_hash"], db_user["kdf_iterations"]
                )
                if old_key is None:
                    flash("旧主密码不正确。", "error")
                else:
                    strength = evaluate_password_strength(new_pwd)
                    if strength.score < 60:
                        flash("新主密码强度低于 60，建议改为更复杂的密码。", "warning")
                    salt, key_hash, iterations = create_user_credentials(new_pwd)
                    new_key = derive_key(new_pwd, salt, iterations)
                    entries = list_entries(user["id"])
                    for e in entries:
                        data = decrypt_payload(old_key, e["iv"], e["ciphertext"], e["tag"])
                        iv, ciphertext, tag = encrypt_payload(new_key, data)
                        update_entry(e["id"], user["id"], e["name"], iv, tag, ciphertext)
                    update_user_credentials(user["id"], salt, key_hash, iterations)
                    session["key"] = new_key.hex()
                    flash("主密码已成功修改。", "success")
                    return redirect(url_for("vault"))

    return render_template("change_password.html")


@app.route("/password_generator")
def password_generator():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("password_generator.html")


@app.route("/ai_advisor", methods=["GET", "POST"])
def ai_advisor():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    history: List[Dict[str, str]] = session.get("ai_history", [])
    if request.method == "POST":
        question = request.form.get("question", "").strip()
        if question:
            analysis = analyze_vault(user["id"], user["key"])
            answer = generate_advice(question, analysis, history)
            history.append({"role": "user", "text": question})
            history.append({"role": "ai", "text": answer})
            session["ai_history"] = history
    return render_template("ai_advisor.html", history=history)


def create_app() -> Flask:
    init_db()
    return app


if __name__ == "__main__":
    init_db()
    app.run(debug=True)

