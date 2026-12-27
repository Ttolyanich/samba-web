import os
import re
import hmac
import time
import json
import secrets
import sqlite3
import socket
import requests
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, Response
from dotenv import load_dotenv
from werkzeug.middleware.proxy_fix import ProxyFix

# Загрузка переменных окружения из .env
load_dotenv()

from samba_utils import (
    discover_acl_resources,
    get_samba_users,
    get_user_groups,
    add_user_to_group,
    remove_user_from_group,
    create_samba_user,
    block_samba_user,
    unblock_samba_user,
    reset_samba_password,
    rename_samba_user,
    reset_user_samba_sessions,
    sanitize_username,
    sanitize_fullname,
    validate_password,
)
from agent_client import is_agent_available

# Загрузка конфигурации
CONFIG_PATH = os.getenv("SAMBA_WEB_CONFIG", "config.json")
config = {
    "mode": "node",
    "auth_mode": "central",  # "central" или "standalone"
    "standalone_admin_user": "admin",
    "standalone_admin_password": "admin123",
    "secret_key": "default-secret-key-32-chars-long-please-change",
    "central_auth_url": "http://host.docker.internal:5001",
    "node_api_token": "default-token",
    "node_name": socket.gethostname(),
    "bind_host": "0.0.0.0",
    "bind_port": 5003,
    "smb_conf_path": "/etc/samba/smb.conf",
    "verify_ssl": True,
}

# 1. Загружаем из файла конфигурации, если он есть
if os.path.exists(CONFIG_PATH):
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            file_config = json.load(f)
            if "bind_port" in file_config:
                file_config["bind_port"] = int(file_config["bind_port"])
            if "verify_ssl" in file_config and isinstance(file_config["verify_ssl"], str):
                file_config["verify_ssl"] = file_config["verify_ssl"].lower() == "true"
            config.update(file_config)
    except Exception as e:
        print(f"Error loading config: {e}")

# 2. Переменные окружения имеют высший приоритет
if os.getenv("AUTH_MODE"):
    config["auth_mode"] = os.getenv("AUTH_MODE").lower().strip()
if os.getenv("STANDALONE_ADMIN_USER"):
    config["standalone_admin_user"] = os.getenv("STANDALONE_ADMIN_USER").strip()
if os.getenv("STANDALONE_ADMIN_PASSWORD"):
    config["standalone_admin_password"] = os.getenv("STANDALONE_ADMIN_PASSWORD")
if os.getenv("SECRET_KEY"):
    config["secret_key"] = os.getenv("SECRET_KEY")
if os.getenv("CENTRAL_AUTH_URL"):
    config["central_auth_url"] = os.getenv("CENTRAL_AUTH_URL")
if os.getenv("NODE_API_TOKEN"):
    config["node_api_token"] = os.getenv("NODE_API_TOKEN")
if os.getenv("NODE_NAME"):
    config["node_name"] = os.getenv("NODE_NAME")
if os.getenv("BIND_HOST"):
    config["bind_host"] = os.getenv("BIND_HOST")
if os.getenv("BIND_PORT"):
    config["bind_port"] = int(os.getenv("BIND_PORT"))
if os.getenv("SMB_CONF_PATH"):
    config["smb_conf_path"] = os.getenv("SMB_CONF_PATH")
if os.getenv("VERIFY_SSL"):
    config["verify_ssl"] = os.getenv("VERIFY_SSL").lower() == "true"

# Автогенерация secret_key при обнаружении дефолтного значения
DEFAULT_SECRET_PLACEHOLDERS = {
    "",
    "default-secret-key-32-chars-long-please-change",
    "default-secret-key-change-me-please",
}
if config.get("secret_key") in DEFAULT_SECRET_PLACEHOLDERS:
    config["secret_key"] = secrets.token_hex(32)
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass
        print(f"AUTO-CONFIG: Generated secure random secret_key and saved to {CONFIG_PATH}")
    except Exception as e:
        print(f"Error saving auto-generated secret key: {e}")

if config.get("node_api_token") in ("default-token", "default-token-change-me-please", ""):
    print("*" * 60)
    print("WARNING: Node is using default 'node_api_token'!")
    print("Please set a secure shared token that matches the Auth Server.")
    print("*" * 60)

app = Flask(__name__)
app.secret_key = config["secret_key"]
app.config["PREFERRED_URL_SCHEME"] = os.getenv("PREFERRED_URL_SCHEME", "https")

TRUST_PROXY = str(os.getenv("TRUST_PROXY", "true")).lower() == "true"
if TRUST_PROXY:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)

SESSION_LIFETIME_HOURS = max(1, min(168, int(os.getenv("SESSION_LIFETIME_HOURS", "12"))))
app.config.update(
    SESSION_COOKIE_NAME=os.getenv("SESSION_COOKIE_NAME", "samba_session"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=str(os.getenv("SESSION_COOKIE_SECURE", "false")).lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_LIFETIME_HOURS),
    MAX_CONTENT_LENGTH=int(os.getenv("MAX_CONTENT_LENGTH", 2 * 1024 * 1024)),
)

SHARE_TOKEN_RE = re.compile(r"^[a-f0-9]{32,64}$")
ALLOWED_ROLES = {"admin", "employee"}


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def sanitize_log_text(value, max_len=256):
    if not isinstance(value, str):
        value = str(value)
    cleaned = value.replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()
    return cleaned[:max_len]


def get_json_dict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def get_str_field(data, key, max_len=256, strip=True):
    val = data.get(key)
    if not isinstance(val, str):
        return None
    if strip:
        val = val.strip()
    if len(val) > max_len:
        return None
    return val


def _excel_safe(value):
    """Prevents Excel/CSV formula injection when exporting user-controlled strings."""
    if value is None:
        return ""
    s = str(value)
    stripped = s.lstrip(" \t")
    if stripped and stripped[0] in ("=", "+", "-", "@"):
        return "'" + s
    return s


@app.before_request
def enforce_csrf_and_origin():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return None

    # Origin / Referer check when present
    expected_host = request.host
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    if origin:
        if urlparse(origin).netloc != expected_host:
            return jsonify({"error": "Недопустимый источник запроса (Origin mismatch)"}), 403
    elif referer:
        if urlparse(referer).netloc != expected_host:
            return jsonify({"error": "Недопустимый источник запроса (Referer mismatch)"}), 403

    session_token = session.get("csrf_token")
    req_token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not session_token or not req_token or not hmac.compare_digest(str(session_token), str(req_token)):
        return jsonify({"error": "Ошибка проверки CSRF-токена. Обновите страницу и повторите попытку."}), 403

    return None


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# База данных аудита и ссылок
NODE_DB = os.getenv("DATABASE_PATH", "samba-node.db")


def get_db_connection():
    db_dir = os.path.dirname(NODE_DB)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(NODE_DB, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS share_links (
                token TEXT PRIMARY KEY,
                expires_at TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                description TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS rate_limits (
                rate_key TEXT NOT NULL,
                attempt_time REAL NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_samba_rate ON rate_limits (rate_key, attempt_time)")
        conn.commit()
    finally:
        conn.close()


init_db()

LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 300
SHARED_MAX_FAILURES = 30


def is_rate_limited(key, limit=LOGIN_MAX_ATTEMPTS, window=LOGIN_WINDOW_SECONDS):
    now = time.time()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM rate_limits WHERE attempt_time < ?", (now - window,))
        cursor.execute(
            "SELECT COUNT(*) FROM rate_limits WHERE rate_key = ? AND attempt_time >= ?",
            (key, now - window),
        )
        count = cursor.fetchone()[0]
        conn.commit()
        return count >= limit
    except Exception as e:
        print(f"Rate limit error: {e}")
        return False
    finally:
        if conn:
            conn.close()


def register_rate_event(key):
    now = time.time()
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO rate_limits (rate_key, attempt_time) VALUES (?, ?)", (key, now))
        conn.commit()
    except Exception as e:
        print(f"Register rate event error: {e}")
    finally:
        if conn:
            conn.close()


def log_action(username, action, details=""):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        safe_user = sanitize_log_text(username or "unknown", max_len=64)
        safe_action = sanitize_log_text(action, max_len=64)
        safe_details = sanitize_log_text(details, max_len=512)
        cursor.execute(
            "INSERT INTO audit_logs (username, action, details) VALUES (?, ?, ?)",
            (safe_user, safe_action, safe_details),
        )
        cursor.execute("""
            DELETE FROM audit_logs
            WHERE id NOT IN (
                SELECT id FROM audit_logs
                ORDER BY id DESC
                LIMIT 1000
            )
        """)
        conn.commit()
    except Exception as e:
        print(f"Error logging action: {e}")
    finally:
        if conn:
            conn.close()


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login_page"))
        if session.get("role") != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"error": "Недостаточно прав для выполнения этого действия"}), 403
            return "Недостаточно прав", 403
        return f(*args, **kwargs)
    return decorated_function


@app.context_processor
def inject_security_context():
    return {
        "hostname": config.get("node_name", socket.gethostname()),
        "auth_mode": config.get("auth_mode", "central"),
        "csrf_token": get_csrf_token(),
        "user_role": session.get("role", "employee") if session.get("logged_in") else "",
    }


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if session.get("logged_in"):
        return redirect(url_for("index"))

    if request.method == "POST":
        data = get_json_dict()
        if data is None:
            return jsonify({"error": "Некорректный формат запроса"}), 400

        username = get_str_field(data, "username", max_len=128)
        password = get_str_field(data, "password", max_len=256, strip=False)
        if not username or not password:
            return jsonify({"error": "Укажите имя пользователя и пароль"}), 400

        client_ip = request.remote_addr or "unknown"
        ip_key = f"ip:{client_ip}"
        user_key = f"user:{username.lower()}"
        if is_rate_limited(ip_key) or is_rate_limited(user_key):
            return jsonify({"error": "Слишком много неудачных попыток входа. Попробуйте через 5 минут."}), 429

        auth_mode = config.get("auth_mode", "central")

        # 1. Автономный режим (Standalone)
        if auth_mode == "standalone":
            admin_user = config.get("standalone_admin_user", "admin")
            admin_pass = config.get("standalone_admin_password", "admin123")
            user_ok = hmac.compare_digest(username, str(admin_user))
            pass_ok = hmac.compare_digest(password, str(admin_pass))
            if user_ok and pass_ok:
                session.clear()
                session.permanent = True
                session["logged_in"] = True
                session["username"] = username
                session["display_name"] = "Локальный администратор"
                session["role"] = "admin"
                session["auth_mode"] = "standalone"
                get_csrf_token()
                log_action(username, "LOGIN", "Успешный вход в автономном режиме (Standalone)")
                return jsonify({"success": True})

            register_rate_event(ip_key)
            register_rate_event(user_key)
            log_action(username, "LOGIN_FAILED", "Неверный логин или пароль (Standalone)")
            return jsonify({"error": "Неверный логин или пароль"}), 401

        # 2. Централизованный режим (Central Auth SSO)
        central_url = f"{config['central_auth_url'].rstrip('/')}/api/auth/verify"
        try:
            verify_ssl = config.get("verify_ssl", True)
            if not verify_ssl:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

            resp = requests.post(
                central_url,
                json={"username": username, "password": password},
                headers={"X-Node-Token": config["node_api_token"]},
                timeout=5,
                verify=verify_ssl,
            )
            if resp.status_code == 200:
                res_data = resp.json() if resp.content else {}
                if res_data.get("success"):
                    resolved_role = str(res_data.get("role", "employee")).lower().strip()
                    if resolved_role not in ALLOWED_ROLES:
                        resolved_role = "employee"
                    resolved_user = str(res_data.get("username", username)).strip() or username
                    resolved_display = str(res_data.get("display_name") or res_data.get("full_name") or resolved_user).strip() or resolved_user

                    session.clear()
                    session.permanent = True
                    session["logged_in"] = True
                    session["username"] = resolved_user
                    session["display_name"] = resolved_display
                    session["role"] = resolved_role
                    session["auth_mode"] = "central"
                    get_csrf_token()
                    log_action(resolved_user, "LOGIN", f"Успешный вход через Central Auth ({resolved_role})")
                    return jsonify({"success": True})

                register_rate_event(ip_key)
                register_rate_event(user_key)
                log_action(username, "LOGIN_FAILED", "Отказ Central Auth")
                return jsonify({"error": res_data.get("error", "Неверные учетные данные")}), 401

            if resp.status_code == 403:
                try:
                    err_data = resp.json()
                    err_msg = err_data.get("error") or ""
                except Exception:
                    err_msg = ""
                if err_msg and ("групп" in err_msg.lower() or "group" in err_msg.lower() or "доступ" in err_msg.lower()):
                    register_rate_event(ip_key)
                    return jsonify({"error": err_msg}), 403
                return jsonify({"error": "Ошибка авторизации ноды на сервере авторизации"}), 403

            register_rate_event(ip_key)
            register_rate_event(user_key)
            return jsonify({"error": "Неверные учетные данные или ошибка сервера авторизации"}), 401 if resp.status_code == 401 else 502
        except requests.exceptions.RequestException as e:
            app.logger.error("Central Auth connection failed: %s", e)
            return jsonify({"error": "Не удалось связаться с сервером авторизации"}), 502

    return render_template("login.html", auth_mode=config.get("auth_mode", "central"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    username = session.get("username", "unknown")
    log_action(username, "LOGOUT", "Выход из системы")
    session.clear()
    return jsonify({"success": True})


@app.route("/favicon.ico")
def favicon():
    svg_icon = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="#3b82f6"><path d="M19 12h-2v3h-3v2h3v3h3v-3h2v-2h-2v-3zm-2-6H5c-1.11 0-2 .9-2 2v12c0 1.11.9 2 2 2h8v-2h-8V8h12v3h2V8c0-1.11-.9-2-2-2z"/></svg>'
    return Response(svg_icon, mimetype="image/svg+xml")


@app.route("/")
@login_required
def index():
    return render_template("index.html")


# API эндпоинты
@app.route("/api/status")
@login_required
def api_status():
    backend_mode = "agent" if is_agent_available() else ("nsenter" if os.environ.get("USE_NSENTER", "").lower() == "true" else "native")
    return jsonify({
        "username": session.get("username"),
        "display_name": session.get("display_name") or session.get("username"),
        "role": session.get("role", "employee"),
        "smb_conf_path": config["smb_conf_path"],
        "backend_mode": backend_mode,
        "agent_connected": is_agent_available(),
    })


def build_matrix(shares, users):
    matrix = {}
    for user in users:
        username = user["username"]
        user_groups = get_user_groups(username)

        matrix[username] = {}
        for share in shares:
            rw_grp = share["rw_group"]
            ro_grp = share["ro_group"]

            if rw_grp and rw_grp in user_groups:
                matrix[username][share["name"]] = "rw"
            elif ro_grp and ro_grp in user_groups:
                matrix[username][share["name"]] = "ro"
            else:
                matrix[username][share["name"]] = "none"
    return matrix


@app.route("/api/matrix")
@login_required
def api_matrix():
    shares = discover_acl_resources(config["smb_conf_path"])
    users = get_samba_users()
    return jsonify({
        "shares": shares,
        "users": users,
        "matrix": build_matrix(shares, users),
    })


def generate_excel_matrix(shares, users):
    import io
    import openpyxl
    from openpyxl.styles import PatternFill, Font, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    users = list(users)
    users.sort(key=lambda u: (u.get("full_name") or u["username"]).lower())
    active_users = [u for u in users if not u.get("disabled")]

    user_groups = {u["username"]: get_user_groups(u["username"]) for u in active_users}

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Матрица прав"

    font_title = Font(name="Calibri", size=16, bold=True, color="FFFFFF")
    font_header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    font_cell = Font(name="Calibri", size=11)
    font_bold = Font(name="Calibri", size=11, bold=True)

    fill_title = PatternFill(start_color="18181B", end_color="18181B", fill_type="solid")
    fill_header = PatternFill(start_color="27272A", end_color="27272A", fill_type="solid")
    fill_rw = PatternFill(start_color="D1E7DD", end_color="D1E7DD", fill_type="solid")
    fill_ro = PatternFill(start_color="FFF3CD", end_color="FFF3CD", fill_type="solid")
    fill_unrestricted = PatternFill(start_color="E2E3E5", end_color="E2E3E5", fill_type="solid")

    thin_border = Border(
        left=Side(style="thin", color="DDDDDD"),
        right=Side(style="thin", color="DDDDDD"),
        top=Side(style="thin", color="DDDDDD"),
        bottom=Side(style="thin", color="DDDDDD"),
    )

    ws.merge_cells("A1:C1")
    ws["A1"] = "Матрица прав доступа Samba"
    ws["A1"].font = font_title
    ws["A1"].fill = fill_title
    ws["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 40

    ws.row_dimensions[2].height = 15

    ws["A3"] = "Общая папка / Путь"
    ws["A3"].font = font_header
    ws["A3"].fill = fill_header
    ws["A3"].alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
    ws["A3"].border = thin_border
    ws.row_dimensions[3].height = 30

    col_idx = 2
    for user in active_users:
        col_letter = get_column_letter(col_idx)
        cell_ref = f"{col_letter}3"
        display_name = _excel_safe(f"{user.get('full_name') or '-'}\n({user['username']})")
        ws[cell_ref] = display_name
        ws[cell_ref].font = font_header
        ws[cell_ref].fill = fill_header
        ws[cell_ref].alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        ws[cell_ref].border = thin_border
        col_idx += 1

    row_idx = 4
    for share in shares:
        ws.row_dimensions[row_idx].height = 25

        indent = "    " * share.get("depth", 0)
        disp_name = share.get("display_name", share["name"])
        share_desc = _excel_safe(f"{indent}{disp_name}\n{share['path']}")
        ws.cell(row=row_idx, column=1, value=share_desc)
        ws.cell(row=row_idx, column=1).font = font_bold
        ws.cell(row=row_idx, column=1).alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        ws.cell(row=row_idx, column=1).border = thin_border

        is_configured = share["rw_group"] or share["ro_group"]

        col_idx = 2
        for user in active_users:
            username = user["username"]
            groups = user_groups[username]

            cell = ws.cell(row=row_idx, column=col_idx)
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = thin_border
            cell.font = font_cell

            if not is_configured:
                cell.value = "Без ограничений"
                cell.fill = fill_unrestricted
            else:
                rw_grp = share["rw_group"]
                ro_grp = share["ro_group"]

                if rw_grp and rw_grp in groups:
                    cell.value = "RW"
                    cell.fill = fill_rw
                elif ro_grp and ro_grp in groups:
                    cell.value = "RO"
                    cell.fill = fill_ro
                else:
                    cell.value = "-"

            col_idx += 1

        row_idx += 1

    max_len = 30
    for row in range(3, row_idx):
        val = ws.cell(row=row, column=1).value
        if val:
            for line in str(val).split("\n"):
                if len(line) > max_len:
                    max_len = len(line)
    ws.column_dimensions["A"].width = min(max_len + 4, 50)

    for col in range(2, col_idx):
        col_letter = get_column_letter(col)
        max_len = 12
        val = ws.cell(row=3, column=col).value
        if val:
            lines = str(val).split("\n")
            max_len = max(len(l) for l in lines)
        ws.column_dimensions[col_letter].width = max_len + 4

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return output.read()


@app.route("/api/matrix/export")
@login_required
def api_matrix_export():
    shares = discover_acl_resources(config["smb_conf_path"])
    users = get_samba_users()
    try:
        excel_data = generate_excel_matrix(shares, users)
        filename = f"Samba_Access_Matrix_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        return Response(
            excel_data,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    except Exception as e:
        app.logger.exception("Error exporting Excel matrix: %s", e)
        return jsonify({"error": "Ошибка генерации отчета Excel"}), 500


def _lookup_valid_share_link(token):
    if not isinstance(token, str) or not SHARE_TOKEN_RE.match(token):
        return None, 404, "Ссылка не найдена или была отозвана"

    client_ip = request.remote_addr or "unknown"
    shared_key = f"shared:{client_ip}"
    if is_rate_limited(shared_key, limit=SHARED_MAX_FAILURES, window=LOGIN_WINDOW_SECONDS):
        return None, 429, "Слишком много запросов к временным ссылкам. Попробуйте позже."

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT expires_at, description FROM share_links WHERE token = ?", (token,))
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        register_rate_event(shared_key)
        return None, 404, "Ссылка не найдена или была отозвана"

    expires_at = row["expires_at"]
    if expires_at < datetime.now().isoformat():
        return None, 403, "Срок действия ссылки истек"

    return {"expires_at": expires_at, "description": row["description"] or ""}, 200, None


@app.route("/api/shared/matrix/<token>/export")
def api_shared_matrix_export(token):
    try:
        link, status, err = _lookup_valid_share_link(token)
        if err:
            return err, status

        shares = discover_acl_resources(config["smb_conf_path"])
        users = get_samba_users()

        excel_data = generate_excel_matrix(shares, users)
        filename = f"Samba_Access_Matrix_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        return Response(
            excel_data,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    except Exception as e:
        app.logger.exception("Error exporting shared Excel matrix: %s", e)
        return "Внутренняя ошибка сервера", 500


@app.route("/api/permissions/update", methods=["POST"])
@login_required
@admin_required
def api_permissions_update():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_username = get_str_field(data, "username", max_len=64)
    share_name = get_str_field(data, "share_name", max_len=256)
    access = get_str_field(data, "access", max_len=16)

    username = sanitize_username(raw_username) if raw_username else None
    if not username or not share_name or access not in ("rw", "ro", "none"):
        return jsonify({"error": "Неверные параметры запроса"}), 400

    shares = discover_acl_resources(config["smb_conf_path"])
    share = next((s for s in shares if s["name"] == share_name), None)
    if not share:
        return jsonify({"error": "Указанный каталог не найден"}), 404

    rw_grp = share["rw_group"]
    ro_grp = share["ro_group"]

    if not rw_grp and not ro_grp:
        return jsonify({"error": "Для каталога не заданы группы доступа в ACL"}), 400

    success = True
    errors = []

    if rw_grp:
        remove_user_from_group(username, rw_grp)
    if ro_grp:
        remove_user_from_group(username, ro_grp)

    if access == "rw":
        if rw_grp:
            if not add_user_to_group(username, rw_grp):
                success = False
                errors.append("Не удалось добавить пользователя в группу чтения-записи")
        else:
            success = False
            errors.append("Группа чтения-записи не настроена для этой папки")
    elif access == "ro":
        if ro_grp:
            if not add_user_to_group(username, ro_grp):
                success = False
                errors.append("Не удалось добавить пользователя в группу только для чтения")
        else:
            success = False
            errors.append("Группа только для чтения не настроена для этой папки")

    if success:
        log_action(
            session["username"],
            "UPDATE_PERMISSIONS",
            f"Изменены права пользователя {username} на шару {share_name} -> {access.upper()}",
        )
        return jsonify({"success": True})

    return jsonify({"success": False, "errors": errors}), 500


@app.route("/api/users/create", methods=["POST"])
@login_required
@admin_required
def api_users_create():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    username = get_str_field(data, "username", max_len=64)
    password = get_str_field(data, "password", max_len=128, strip=False)
    full_name = get_str_field(data, "full_name", max_len=128)

    if not username or not password or not full_name:
        return jsonify({"error": "Логин, пароль и ФИО сотрудника обязательны"}), 400

    valid_username = sanitize_username(username)
    if not valid_username:
        return jsonify({"error": "Недопустимый или зарезервированный логин (a-z, 0-9, _, ., -, 3-32 символа, начало с буквы или цифры)"}), 400

    valid_fullname = sanitize_fullname(full_name)
    if not valid_fullname:
        return jsonify({"error": "Недопустимые символы в ФИО (запрещены спецсимволы и переносы строк)"}), 400

    ok_pw, pw_err = validate_password(password)
    if not ok_pw:
        return jsonify({"error": pw_err}), 400

    success, msg = create_samba_user(valid_username, password, valid_fullname)
    if success:
        log_action(session["username"], "CREATE_USER", f"Создан пользователь Samba: {valid_username} ({valid_fullname})")
        return jsonify({"success": True, "message": msg})
    return jsonify({"error": msg}), 500


@app.route("/api/users/reset_password", methods=["POST"])
@login_required
@admin_required
def api_users_reset_password():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_username = get_str_field(data, "username", max_len=64)
    password = get_str_field(data, "password", max_len=128, strip=False)

    if not raw_username or not password:
        return jsonify({"error": "Имя пользователя и новый пароль обязательны"}), 400

    username = sanitize_username(raw_username)
    if not username:
        return jsonify({"error": "Недопустимый или зарезервированный логин пользователя"}), 400

    ok_pw, pw_err = validate_password(password)
    if not ok_pw:
        return jsonify({"error": pw_err}), 400

    success, msg = reset_samba_password(username, password)
    if success:
        log_action(session["username"], "RESET_PASSWORD", f"Сброшен пароль пользователя Samba: {username}")
        return jsonify({"success": True, "message": msg})
    return jsonify({"error": msg}), 500


@app.route("/api/users/toggle_block", methods=["POST"])
@login_required
@admin_required
def api_users_toggle_block():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_username = get_str_field(data, "username", max_len=64)
    block = data.get("block")

    username = sanitize_username(raw_username) if raw_username else None
    if not username or not isinstance(block, bool):
        return jsonify({"error": "Неверные параметры запроса"}), 400

    if block:
        success = block_samba_user(username)
        action_text = "Блокировка"
    else:
        success = unblock_samba_user(username)
        action_text = "Разблокировка"

    if success:
        log_action(
            session["username"],
            "TOGGLE_USER_BLOCK",
            f"{'Заблокирован' if block else 'Разблокирован'} пользователь Samba: {username}",
        )
        return jsonify({"success": True})
    return jsonify({"error": f"Не удалось выполнить действие: {action_text}"}), 500


@app.route("/api/users/reset-sessions", methods=["POST"])
@login_required
@admin_required
def api_users_reset_sessions():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_username = get_str_field(data, "username", max_len=64)
    username = sanitize_username(raw_username) if raw_username else None
    if not username:
        return jsonify({"error": "Недопустимый или зарезервированный логин пользователя"}), 400

    success, msg = reset_user_samba_sessions(username)
    if success:
        log_action(
            session["username"],
            "RESET_SESSIONS",
            f"Сброшены активные сессии пользователя Samba: {username} ({msg})",
        )
        return jsonify({"success": True, "message": msg})
    return jsonify({"error": msg}), 500


@app.route("/api/audit_logs")
@login_required
def api_audit_logs():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if session.get("role") == "admin":
            cursor.execute("SELECT timestamp, username, action, details FROM audit_logs ORDER BY id DESC LIMIT 150")
        else:
            cursor.execute(
                "SELECT timestamp, username, action, details FROM audit_logs WHERE username = ? ORDER BY id DESC LIMIT 150",
                (session.get("username"),),
            )
        rows = cursor.fetchall()
        return jsonify([
            {
                "timestamp": r["timestamp"],
                "username": r["username"],
                "action": r["action"],
                "details": r["details"],
            }
            for r in rows
        ])
    except Exception as e:
        app.logger.exception("Error loading audit logs: %s", e)
        return jsonify({"error": "Ошибка загрузки журнала аудита"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/api/share_links/create", methods=["POST"])
@login_required
@admin_required
def api_share_links_create():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    description = get_str_field(data, "description", max_len=200)
    if not description:
        return jsonify({"error": "Укажите описание для ссылки (до 200 символов)"}), 400
    description = sanitize_log_text(description, max_len=200)

    raw_days = data.get("days", 7)
    try:
        if isinstance(raw_days, bool):
            raise ValueError("bool")
        days = int(raw_days)
    except (TypeError, ValueError):
        return jsonify({"error": "Некорректный срок действия ссылки"}), 400

    if days < 1 or days > 90:
        return jsonify({"error": "Срок действия ссылки должен быть от 1 до 90 дней"}), 400

    token = secrets.token_hex(24)
    expires_at = (datetime.now() + timedelta(days=days)).isoformat()

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO share_links (token, expires_at, description) VALUES (?, ?, ?)",
            (token, expires_at, description),
        )
        conn.commit()

        share_url = f"{request.scheme}://{request.host}/shared/matrix/{token}"

        log_action(
            session["username"],
            "CREATE_SHARE_LINK",
            f"Создана временная ссылка для просмотра: {description} (истекает {expires_at})",
        )

        return jsonify({"success": True, "token": token, "share_url": share_url})
    except Exception as e:
        app.logger.exception("Error creating share link: %s", e)
        return jsonify({"error": "Ошибка создания временной ссылки"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/api/share_links", methods=["GET"])
@login_required
@admin_required
def api_share_links():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT token, expires_at, created_at, description FROM share_links ORDER BY created_at DESC")
        rows = cursor.fetchall()

        links = []
        for r in rows:
            share_url = f"{request.scheme}://{request.host}/shared/matrix/{r['token']}"
            links.append({
                "token": r["token"],
                "expires_at": r["expires_at"],
                "created_at": r["created_at"],
                "description": r["description"],
                "share_url": share_url,
            })
        return jsonify(links)
    except Exception as e:
        app.logger.exception("Error listing share links: %s", e)
        return jsonify({"error": "Ошибка загрузки списка ссылок"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/api/share_links/revoke", methods=["POST"])
@login_required
@admin_required
def api_share_links_revoke():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    token = get_str_field(data, "token", max_len=128)
    if not token or not SHARE_TOKEN_RE.match(token):
        return jsonify({"error": "Некорректный токен ссылки"}), 400

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM share_links WHERE token = ?", (token,))
        conn.commit()

        log_action(session["username"], "REVOKE_SHARE_LINK", f"Отозвана временная ссылка: {token[:12]}...")
        return jsonify({"success": True})
    except Exception as e:
        app.logger.exception("Error revoking share link: %s", e)
        return jsonify({"error": "Ошибка отзыва временной ссылки"}), 500
    finally:
        if conn:
            conn.close()


@app.route("/shared/matrix/<token>")
def shared_matrix_page(token):
    try:
        link, status, err = _lookup_valid_share_link(token)
        if err:
            return err, status

        return render_template(
            "shared_matrix.html",
            token=token,
            description=link["description"],
            expires_at=link["expires_at"],
        )
    except Exception as e:
        app.logger.exception("Error rendering shared matrix page: %s", e)
        return "Внутренняя ошибка сервера", 500


@app.route("/api/shared/matrix/<token>")
def api_shared_matrix_data(token):
    try:
        link, status, err = _lookup_valid_share_link(token)
        if err:
            return jsonify({"error": err}), status

        shares = discover_acl_resources(config["smb_conf_path"])
        users = get_samba_users()

        return jsonify({
            "shares": shares,
            "users": users,
            "matrix": build_matrix(shares, users),
        })
    except Exception as e:
        app.logger.exception("Error loading shared matrix data: %s", e)
        return jsonify({"error": "Внутренняя ошибка сервера"}), 500


@app.route("/api/users/edit", methods=["POST"])
@login_required
@admin_required
def api_users_edit():
    data = get_json_dict()
    if data is None:
        return jsonify({"error": "Некорректный формат запроса"}), 400

    raw_old_username = get_str_field(data, "old_username", max_len=64)
    raw_new_username = get_str_field(data, "new_username", max_len=64)
    raw_new_fullname = get_str_field(data, "new_fullname", max_len=128)

    if not raw_old_username or not raw_new_username or not raw_new_fullname:
        return jsonify({"error": "Все поля обязательны"}), 400

    old_username = sanitize_username(raw_old_username)
    if not old_username:
        return jsonify({"error": "Недопустимый или зарезервированный текущий логин пользователя"}), 400

    new_username = sanitize_username(raw_new_username)
    if not new_username:
        return jsonify({"error": "Недопустимый или зарезервированный новый логин пользователя"}), 400

    new_fullname = sanitize_fullname(raw_new_fullname)
    if not new_fullname:
        return jsonify({"error": "Недопустимые символы в новом ФИО пользователя"}), 400

    success, msg = rename_samba_user(old_username, new_username, new_fullname)
    if success:
        log_action(
            session["username"],
            "EDIT_USER",
            f"Изменен пользователь: {old_username} -> {new_username} ({new_fullname})",
        )
        return jsonify({"success": True, "message": msg})
    return jsonify({"error": msg}), 500


if __name__ == "__main__":
    init_db()
    try:
        from waitress import serve
        print(f"[WSGI] Starting production multi-threaded Waitress server on {config['bind_host']}:{config['bind_port']}...")
        serve(app, host=config["bind_host"], port=config["bind_port"], threads=8)
    except ImportError:
        app.run(host=config["bind_host"], port=config["bind_port"])
