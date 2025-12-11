import os
import json
import sqlite3
import datetime
import random
import logging
import secrets
import re
from threading import Lock
from flask import Flask, render_template, request, redirect, url_for, session, g, jsonify
from functools import wraps
import bcrypt
from PIL import Image
import requests

AVATAR_MAX_SIZE = 5 * 1024 * 1024
AVATAR_DIMENSIONS = (256, 256)
AVATAR_QUALITY = 80
ESP32_TIMEOUT = 5
MIN_PASSWORD_LENGTH = 8
MAX_USERNAME_LENGTH = 30
MAX_EMAIL_LENGTH = 100

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

APP_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DB_PATH = os.path.join(APP_ROOT, "nexus.db")
SESSION_FILE = os.path.join(APP_ROOT, "session_state.json")
CONFIG_FILE = os.path.join(APP_ROOT, "config.json")
SECRET_FILE = os.path.join(APP_ROOT, ".secret_key")
AVATAR_DIR = os.path.join(APP_ROOT, "frontend", "static", "avatars")
os.makedirs(AVATAR_DIR, exist_ok=True)

session_lock = Lock()

app = Flask(__name__, static_folder="../frontend/static", template_folder="../frontend/templates")

if os.path.exists(SECRET_FILE):
    with open(SECRET_FILE) as f:
        app.secret_key = f.read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    with open(SECRET_FILE, 'w') as f:
        f.write(app.secret_key)
    os.chmod(SECRET_FILE, 0o600)

app.permanent_session_lifetime = datetime.timedelta(days=30)

def load_config():
    if not os.path.exists(CONFIG_FILE):
        cfg = {"esp32_url": "", "unlock_pulse_sec": 30, "smtp_server": "", "smtp_port": 587, "smtp_use_tls": True, "smtp_user": "", "smtp_password": "", "smtp_from": "nexus@example.com"}
        with open(CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)
        return cfg
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)

def save_config(cfg):
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=2)

config = load_config()

def is_valid_email(email):
    return re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email) and len(email) <= MAX_EMAIL_LENGTH

def is_valid_username(username):
    return re.match(r'^[a-zA-Z0-9_-]+$', username) and 3 <= len(username) <= MAX_USERNAME_LENGTH

def is_strong_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
    if not (any(c.isupper() for c in password) and any(c.islower() for c in password) and any(c.isdigit() for c in password)):
        return False, "Password must contain uppercase, lowercase, and numbers"
    return True, ""

def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db:
        db.close()

def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, username TEXT UNIQUE,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'sub',
            is_admin INTEGER NOT NULL DEFAULT 0, is_super_admin INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT, location TEXT, timezone TEXT,
            avatar_filename TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0, password_changed_at TEXT,
            last_login_at TEXT, profile_complete INTEGER NOT NULL DEFAULT 0,
            failed_login_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT
        );


CREATE TABLE IF NOT EXISTS behavior_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE,
    strict_mode INTEGER NOT NULL DEFAULT 0,
    hardcore_mode INTEGER NOT NULL DEFAULT 0,
    lockout_time TEXT,
    head_tracking_enabled INTEGER NOT NULL DEFAULT 1,
    dim_on_look_away INTEGER NOT NULL DEFAULT 1,
    dynamic_sensitivity INTEGER NOT NULL DEFAULT 1,
    look_down_min INTEGER NOT NULL DEFAULT 20,
    look_down_max INTEGER NOT NULL DEFAULT 45,
    look_away_min INTEGER NOT NULL DEFAULT 25,
    look_away_max INTEGER NOT NULL DEFAULT 60,
    stillness_min INTEGER NOT NULL DEFAULT 5,
    stillness_max INTEGER NOT NULL DEFAULT 20,
    debounce_min INTEGER NOT NULL DEFAULT 3000,
    debounce_max INTEGER NOT NULL DEFAULT 7000,
    voice_enabled INTEGER NOT NULL DEFAULT 0,
    voice_type TEXT DEFAULT 'british_female',
    voice_persona TEXT DEFAULT 'firm',
    reminder_interval_min INTEGER NOT NULL DEFAULT 5,
    reminder_interval_max INTEGER NOT NULL DEFAULT 15,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);


        CREATE TABLE IF NOT EXISTS behavior_settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            strict_mode INTEGER NOT NULL DEFAULT 0,
            hardcore_mode INTEGER NOT NULL DEFAULT 0,
            lockout_time TEXT,
            head_tracking_enabled INTEGER NOT NULL DEFAULT 1,
            dim_on_look_away INTEGER NOT NULL DEFAULT 1,
            dynamic_sensitivity INTEGER NOT NULL DEFAULT 1,
            look_down_min INTEGER NOT NULL DEFAULT 20,
            look_down_max INTEGER NOT NULL DEFAULT 45,
            look_away_min INTEGER NOT NULL DEFAULT 25,
            look_away_max INTEGER NOT NULL DEFAULT 60,
            stillness_min INTEGER NOT NULL DEFAULT 5,
            stillness_max INTEGER NOT NULL DEFAULT 20,
            debounce_min INTEGER NOT NULL DEFAULT 3000,
            debounce_max INTEGER NOT NULL DEFAULT 7000,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS mfa_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            code TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
    """)
    db.commit()
    
    cur = db.execute("SELECT id FROM users WHERE email = ?", ("support@flicky.uk",))
    if not cur.fetchone():
        random_password = secrets.token_urlsafe(16)
        pw_hash = bcrypt.hashpw(random_password.encode('utf-8'), bcrypt.gensalt()).decode("utf-8")
        now = datetime.datetime.now(datetime.UTC).isoformat()
        db.execute("INSERT INTO users (email, username, password_hash, role, is_admin, is_super_admin, is_active, created_at, password_changed_at, profile_complete) VALUES (?, ?, ?, 'mistress', 1, 1, 1, ?, ?, 1)", ("support@flicky.uk", "support", pw_hash, now, now))
        db.commit()
        with open(os.path.join(APP_ROOT, "ADMIN_PASSWORD.txt"), 'w') as f:
            f.write(f"Super Admin Credentials\n=======================\nEmail: support@flicky.uk\nPassword: {random_password}\n\nCHANGE THIS PASSWORD NOW!\n")

session_state = {}

def reset_session():
    global session_state
    with session_lock:
        session_state = {"active": False, "phase": "idle", "start_time": None}
        save_session()

def load_session():
    global session_state
    with session_lock:
        try:
            with open(SESSION_FILE, "r") as f:
                session_state = json.load(f)
        except:
            reset_session()

def save_session():
    with session_lock:
        try:
            with open(SESSION_FILE, "w") as f:
                json.dump(session_state, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving session: {e}")

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not row:
        session.clear()
        return None
    if row["locked_until"]:
        try:
            if datetime.datetime.now(datetime.UTC) < datetime.datetime.fromisoformat(row["locked_until"]):
                session.clear()
                return None
        except:
            pass
    return row


def get_user_behavior_settings(user_id):
    """Helper to get user behavior settings with defaults"""
    db = get_db()
    behavior = db.execute("SELECT * FROM behavior_settings WHERE user_id = ?", (user_id,)).fetchone()
    if not behavior:
        return {
            "strict_mode": 0, "hardcore_mode": 0, "lockout_time": "07:00",
            "head_tracking_enabled": 1, "dim_on_look_away": 1, "dynamic_sensitivity": 1,
            "look_down_min": 20, "look_down_max": 45, "look_away_min": 25, "look_away_max": 60,
            "stillness_min": 5, "stillness_max": 20, "debounce_min": 3000, "debounce_max": 7000,
            "voice_enabled": 0, "voice_type": "british_female", "voice_persona": "firm",
            "reminder_interval_min": 5, "reminder_interval_max": 15
        }
    return dict(behavior)

def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login", next=request.path))
        g.user = current_user()
        return view(*args, **kwargs)
    return wrapper

def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or not user["is_admin"]:
            return redirect(url_for("index"))
        g.user = user
        return view(*args, **kwargs)
    return wrapper

@app.before_request
def before_every_request():
    g.user = current_user()
    if request.endpoint != "static":
        init_db()

def esp32_lock():
    base = config.get("esp32_url", "").rstrip("/")
    if not base:
        return False
    try:
        r = requests.get(f"{base}/lock", timeout=ESP32_TIMEOUT)
        return r.status_code == 200
    except:
        return False

def esp32_unlock():
    base = config.get("esp32_url", "").rstrip("/")
    if not base:
        return False
    try:
        secs = int(config.get("unlock_pulse_sec", 30))
        r = requests.get(f"{base}/unlock", params={"secs": secs}, timeout=ESP32_TIMEOUT)
        return r.status_code == 200
    except:
        return False
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        role = request.form.get("role", "sub").strip().lower()
        
        if not username or not email or not password:
            return render_template("signup.html", error="Fill all fields", username=username, email=email, role=role)
        if not is_valid_username(username):
            return render_template("signup.html", error="Username: 3-30 chars, alphanumeric only", username=username, email=email, role=role)
        if not is_valid_email(email):
            return render_template("signup.html", error="Invalid email", username=username, email=email, role=role)
        is_strong, msg = is_strong_password(password)
        if not is_strong:
            return render_template("signup.html", error=msg, username=username, email=email, role=role)
        if password != password2:
            return render_template("signup.html", error="Passwords don't match", username=username, email=email, role=role)
        
        if role not in ("sub", "master", "mistress"):
            role = "sub"
        
        db = get_db()
        now = datetime.datetime.now(datetime.UTC).isoformat()
        pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        try:
            db.execute("INSERT INTO users (username, email, password_hash, role, created_at, password_changed_at) VALUES (?, ?, ?, ?, ?, ?)", (username, email, pw_hash, role, now, now))
            db.commit()
            logger.info(f"New user: {username}")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return render_template("signup.html", error="Username or email taken", username=username, email=email, role=role)
    return render_template("signup.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_value = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM users WHERE username = ? OR email = ?", (login_value, login_value)).fetchone()
        
        if not row:
            return render_template("login.html", error="Invalid credentials", username=login_value)
        
        if row["locked_until"]:
            try:
                locked_until = datetime.datetime.fromisoformat(row["locked_until"])
                if datetime.datetime.now(datetime.UTC) < locked_until:
                    minutes = int((locked_until - datetime.datetime.now(datetime.UTC)).total_seconds() / 60)
                    return render_template("login.html", error=f"Account locked. Try in {minutes} min", username=login_value)
            except:
                pass
        
        try:
            ok = bcrypt.checkpw(password.encode("utf-8"), row["password_hash"].encode("utf-8"))
        except:
            ok = False
        
        if not ok:
            db = get_db()
            failed = (row["failed_login_attempts"] or 0) + 1
            if failed >= 5:
                locked = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=30)).isoformat()
                db.execute("UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?", (failed, locked, row["id"]))
                db.commit()
                return render_template("login.html", error="Too many attempts. Locked 30 min", username=login_value)
            else:
                db.execute("UPDATE users SET failed_login_attempts = ? WHERE id = ?", (failed, row["id"]))
                db.commit()
                return render_template("login.html", error=f"Invalid credentials ({5-failed} left)", username=login_value)
        
        db = get_db()
        db.execute("UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = ? WHERE id = ?", (datetime.datetime.now(datetime.UTC).isoformat(), row["id"]))
        db.commit()
        
        session.clear()
        session.permanent = True
        session["user_id"] = row["id"]
        session["username"] = row["username"]
        session["email"] = row["email"]
        session["is_admin"] = row["is_admin"] or (1 if row["email"] == "support@flicky.uk" else 0)
        session["is_super_admin"] = row["is_super_admin"] or (1 if row["email"] == "support@flicky.uk" else 0)
        
        logger.info(f"Login: {row['username']}")
        return redirect(request.args.get("next") or url_for("index"))
    return render_template("login.html")

@app.route("/logout")
def logout():
    if g.user:
        logger.info(f"Logout: {g.user['username']}")
    session.clear()
    return redirect(url_for("login"))

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    user = current_user()
    db = get_db()
    message = error = None
    
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "change_password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            new_pw2 = request.form.get("new_password2", "")
            if not bcrypt.checkpw(current_pw.encode("utf-8"), user["password_hash"].encode("utf-8")):
                error = "Wrong current password"
            else:
                is_strong, msg = is_strong_password(new_pw)
                if not is_strong:
                    error = msg
                elif new_pw != new_pw2:
                    error = "Passwords don't match"
                else:
                    new_hash = bcrypt.hashpw(new_pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
                    db.execute("UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?", (new_hash, datetime.datetime.now(datetime.UTC).isoformat(), user["id"]))
                    db.commit()
                    message = "Password updated"
                    user = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        else:
            location = request.form.get("location", "").strip()
            timezone = request.form.get("timezone", "").strip()
            role = request.form.get("role", user["role"]).strip().lower()
            if role not in ("sub", "master", "mistress"):
                role = user["role"]
            
            avatar_file = request.files.get("avatar")
            avatar_filename = user["avatar_filename"]
            if avatar_file and avatar_file.filename:
                avatar_file.seek(0, 2)
                if avatar_file.tell() > AVATAR_MAX_SIZE:
                    error = "Avatar too large (5MB max)"
                else:
                    avatar_file.seek(0)
                    ext = os.path.splitext(avatar_file.filename)[1].lower()
                    if ext not in (".jpg", ".jpeg", ".png", ".webp"):
                        error = "Use JPG, PNG, or WebP"
                    else:
                        try:
                            img = Image.open(avatar_file.stream)
                            img.verify()
                            avatar_file.stream.seek(0)
                            img = Image.open(avatar_file.stream)
                            img = img.convert("RGB")
                            img.thumbnail(AVATAR_DIMENSIONS)
                            final_name = f"user_{user['id']}.jpg"
                            img.save(os.path.join(AVATAR_DIR, final_name), format="JPEG", quality=AVATAR_QUALITY)
                            avatar_filename = final_name
                        except:
                            error = "Invalid image file"
            
            if not error:
                db.execute("UPDATE users SET location = ?, timezone = ?, role = ?, avatar_filename = ?, profile_complete = 1 WHERE id = ?", (location, timezone, role, avatar_filename, user["id"]))
                db.commit()
                message = "Profile updated"
                user = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    
    return render_template("profile.html", user=user, message=message, error=error)

@app.route("/admin/users")
@admin_required
def admin_users():
    users = get_db().execute("SELECT id, username, email, role, is_admin, is_super_admin, mfa_enabled FROM users ORDER BY id").fetchall()
    return render_template("admin_users.html", users=users)

@app.route("/admin/users/<int:uid>", methods=["POST"])
@admin_required
def admin_update_user(uid):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not user:
        return redirect(url_for("admin_users"))
    
    new_role = request.form.get("role", user["role"]).strip().lower()
    new_is_admin = 1 if request.form.get("is_admin") == "on" else 0
    new_is_super = 1 if request.form.get("is_super_admin") == "on" else 0
    new_mfa = 1 if request.form.get("mfa_enabled") == "on" else 0
    
    if new_role not in ("sub", "master", "mistress"):
        new_role = user["role"]
    if user["email"] == "support@flicky.uk":
        new_is_admin = new_is_super = 1
    if not current_user()["is_super_admin"]:
        new_is_super = user["is_super_admin"]
    
    db.execute("UPDATE users SET role = ?, is_admin = ?, is_super_admin = ?, mfa_enabled = ? WHERE id = ?", (new_role, new_is_admin, new_is_super, new_mfa, uid))
    db.commit()
    return redirect(url_for("admin_users"))

@app.route("/settings/behavior", methods=["GET", "POST"])
@login_required
def settings_behavior():
    """Behavior and head tracking settings"""
    db = get_db()
    user = current_user()
    behavior = db.execute("SELECT * FROM behavior_settings WHERE user_id = ?", (user["id"],)).fetchone()
    message = None
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "save_behavior":
            strict_mode = 1 if request.form.get("strict_mode") else 0
            hardcore_mode = 1 if request.form.get("hardcore_mode") else 0
            lockout_time = request.form.get("lockout_time", "")
            head_tracking_enabled = 1 if request.form.get("head_tracking_enabled") else 0
            dim_on_look_away = 1 if request.form.get("dim_on_look_away") else 0
            dynamic_sensitivity = 1 if request.form.get("dynamic_sensitivity") else 0
            look_down_min = int(request.form.get("look_down_min", 20))
            look_down_max = int(request.form.get("look_down_max", 45))
            look_away_min = int(request.form.get("look_away_min", 25))
            look_away_max = int(request.form.get("look_away_max", 60))
            stillness_min = int(request.form.get("stillness_min", 5))
            stillness_max = int(request.form.get("stillness_max", 20))
            debounce_min = int(request.form.get("debounce_min", 3000))
            debounce_max = int(request.form.get("debounce_max", 7000))
            now = datetime.datetime.now(datetime.UTC).isoformat()
            if behavior:
                db.execute("UPDATE behavior_settings SET strict_mode=?, hardcore_mode=?, lockout_time=?, head_tracking_enabled=?, dim_on_look_away=?, dynamic_sensitivity=?, look_down_min=?, look_down_max=?, look_away_min=?, look_away_max=?, stillness_min=?, stillness_max=?, debounce_min=?, debounce_max=?, updated_at=? WHERE user_id=?", (strict_mode, hardcore_mode, lockout_time, head_tracking_enabled, dim_on_look_away, dynamic_sensitivity, look_down_min, look_down_max, look_away_min, look_away_max, stillness_min, stillness_max, debounce_min, debounce_max, now, user["id"]))
            else:
                db.execute("INSERT INTO behavior_settings (user_id, strict_mode, hardcore_mode, lockout_time, head_tracking_enabled, dim_on_look_away, dynamic_sensitivity, look_down_min, look_down_max, look_away_min, look_away_max, stillness_min, stillness_max, debounce_min, debounce_max, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (user["id"], strict_mode, hardcore_mode, lockout_time, head_tracking_enabled, dim_on_look_away, dynamic_sensitivity, look_down_min, look_down_max, look_away_min, look_away_max, stillness_min, stillness_max, debounce_min, debounce_max, now, now))
            db.commit()
            message = "Behavior settings saved"
            behavior = db.execute("SELECT * FROM behavior_settings WHERE user_id = ?", (user["id"],)).fetchone()
    if not behavior:
        behavior = {"strict_mode": 0, "hardcore_mode": 0, "lockout_time": "07:00", "head_tracking_enabled": 1, "dim_on_look_away": 1, "dynamic_sensitivity": 1, "look_down_min": 20, "look_down_max": 45, "look_away_min": 25, "look_away_max": 60, "stillness_min": 5, "stillness_max": 20, "debounce_min": 3000, "debounce_max": 7000}
    return render_template("settings_behavior.html", behavior=behavior, message=message)

@app.route("/settings/voice", methods=["GET", "POST"])
@login_required
def settings_voice():
    """Voice assistant settings"""
    db = get_db()
    user = current_user()
    behavior = get_user_behavior_settings(user["id"])
    message = None
    
    if request.method == "POST":
        voice_enabled = 1 if request.form.get("voice_enabled") else 0
        voice_type = request.form.get("voice_type", "british_female")
        voice_persona = request.form.get("voice_persona", "firm")
        reminder_interval_min = int(request.form.get("reminder_interval_min", 5))
        reminder_interval_max = int(request.form.get("reminder_interval_max", 15))
        now = datetime.datetime.now(datetime.UTC).isoformat()
        
        if db.execute("SELECT id FROM behavior_settings WHERE user_id = ?", (user["id"],)).fetchone():
            db.execute("""UPDATE behavior_settings SET voice_enabled=?, voice_type=?, voice_persona=?, 
                reminder_interval_min=?, reminder_interval_max=?, updated_at=? WHERE user_id=?""",
                (voice_enabled, voice_type, voice_persona, reminder_interval_min, reminder_interval_max, now, user["id"]))
        else:
            db.execute("""INSERT INTO behavior_settings (user_id, voice_enabled, voice_type, voice_persona, 
                reminder_interval_min, reminder_interval_max, created_at, updated_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (user["id"], voice_enabled, voice_type, voice_persona, reminder_interval_min, reminder_interval_max, now, now))
        db.commit()
        message = "Voice settings saved"
        behavior = get_user_behavior_settings(user["id"])
        logger.info(f"Voice settings updated by {user['username']}")
    
    return render_template("settings_voice.html", behavior=behavior, message=message)

@app.route("/settings/focus", methods=["GET", "POST"])
@login_required
def settings_focus():
    """Focus mode and head tracking settings"""
    db = get_db()
    user = current_user()
    behavior = get_user_behavior_settings(user["id"])
    message = None
    
    if request.method == "POST":
        head_tracking_enabled = 1 if request.form.get("head_tracking_enabled") else 0
        dim_on_look_away = 1 if request.form.get("dim_on_look_away") else 0
        dynamic_sensitivity = 1 if request.form.get("dynamic_sensitivity") else 0
        look_down_min = int(request.form.get("look_down_min", 20))
        look_down_max = int(request.form.get("look_down_max", 45))
        look_away_min = int(request.form.get("look_away_min", 25))
        look_away_max = int(request.form.get("look_away_max", 60))
        stillness_min = int(request.form.get("stillness_min", 5))
        stillness_max = int(request.form.get("stillness_max", 20))
        debounce_min = int(request.form.get("debounce_min", 3000))
        debounce_max = int(request.form.get("debounce_max", 7000))
        now = datetime.datetime.now(datetime.UTC).isoformat()
        
        if db.execute("SELECT id FROM behavior_settings WHERE user_id = ?", (user["id"],)).fetchone():
            db.execute("""UPDATE behavior_settings SET head_tracking_enabled=?, dim_on_look_away=?, 
                dynamic_sensitivity=?, look_down_min=?, look_down_max=?, look_away_min=?, look_away_max=?, 
                stillness_min=?, stillness_max=?, debounce_min=?, debounce_max=?, updated_at=? WHERE user_id=?""",
                (head_tracking_enabled, dim_on_look_away, dynamic_sensitivity, look_down_min, look_down_max,
                 look_away_min, look_away_max, stillness_min, stillness_max, debounce_min, debounce_max, now, user["id"]))
        else:
            db.execute("""INSERT INTO behavior_settings (user_id, head_tracking_enabled, dim_on_look_away, 
                dynamic_sensitivity, look_down_min, look_down_max, look_away_min, look_away_max, stillness_min, 
                stillness_max, debounce_min, debounce_max, created_at, updated_at) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (user["id"], head_tracking_enabled, dim_on_look_away, dynamic_sensitivity, look_down_min, 
                 look_down_max, look_away_min, look_away_max, stillness_min, stillness_max, debounce_min, 
                 debounce_max, now, now))
        db.commit()
        message = "Focus settings saved"
        behavior = get_user_behavior_settings(user["id"])
        logger.info(f"Focus settings updated by {user['username']}")
    
    return render_template("settings_focus.html", behavior=behavior, message=message)



@app.route("/api/voice_announcements")
@login_required
def voice_announcements():
    """Get voice announcements for current session"""
    user = current_user()
    behavior = get_user_behavior_settings(user["id"])
    
    if not behavior.get("voice_enabled"):
        return jsonify({"enabled": False})
    
    state = session_state if session_state.get("active") else None
    if not state:
        return jsonify({"enabled": True, "announcements": []})
    
    phase = state.get("phase", "idle")
    
    try:
        start_dt = datetime.datetime.fromisoformat(state["start_time"].replace("Z", "+00:00"))
        elapsed = int((datetime.datetime.now(datetime.UTC) - start_dt).total_seconds())
        pre = state.get("pre_wait_sec", 0)
        hold = state.get("decision_hold_sec", 0)
        main = state.get("main_duration_sec", 0)
        punish = state.get("punishment_delay_sec", 0)
        total = pre + hold + main + punish
        remaining = max(0, total - elapsed)
        remaining_min = remaining // 60
    except:
        remaining_min = 0
    
    return jsonify({
        "enabled": True,
        "voice_type": behavior.get("voice_type", "british_female"),
        "voice_persona": behavior.get("voice_persona", "firm"),
        "phase": phase,
        "remaining_minutes": remaining_min,
        "strict_mode": behavior.get("strict_mode", 0),
        "hardcore_mode": behavior.get("hardcore_mode", 0),
        "reminder_interval_min": behavior.get("reminder_interval_min", 5),
        "reminder_interval_max": behavior.get("reminder_interval_max", 15)
    })



@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    global config
    message = None
    if request.method == "POST":
        config["esp32_url"] = request.form.get("esp32_url", "").strip()
        config["unlock_pulse_sec"] = int(request.form.get("unlock_pulse_sec", "30"))
        save_config(config)
        message = "Settings saved"
    return render_template("settings.html", config=config, message=message)

@app.route("/test_lock", methods=["POST"])
@login_required
def test_lock_route():
    return jsonify({"ok": esp32_lock()})

@app.route("/test_unlock", methods=["POST"])
@login_required
def test_unlock_route():
    return jsonify({"ok": esp32_unlock()})

@app.route("/session/start", methods=["POST"])
@login_required
def session_start():
    global session_state
    
    # Load user behavior settings
    user = current_user()
    behavior = get_user_behavior_settings(user["id"])
    
    data = request.get_json(silent=True) or {}
    pre_min = max(0, int(data.get("pre_wait_min", 5)))
    hold_min = max(0, int(data.get("decision_hold_min", 15)))
    punish_min = max(0, int(data.get("punishment_delay_min", 0)))
    main_min_min = max(0, int(data.get("main_min_min", 30)))
    main_max_min = max(main_min_min, int(data.get("main_max_min", 120)))
    
    main_duration_sec = random.randint(main_min_min * 60, main_max_min * 60)
    now = datetime.datetime.now(datetime.UTC).isoformat()
    
    with session_lock:
        session_state = {
            "active": True,
            "start_time": now,
            "pre_wait_sec": pre_min * 60,
            "decision_hold_sec": hold_min * 60,
            "punishment_delay_sec": punish_min * 60,
            "main_duration_sec": main_duration_sec,
            "phase": "pre_wait" if pre_min > 0 else "decision_hold" if hold_min > 0 else "main",
            "mistress_message": "Session started",
            "strict_mode": behavior.get("strict_mode", 0),
            "hardcore_mode": behavior.get("hardcore_mode", 0),
            "lockout_time": behavior.get("lockout_time")
        }
        save_session()
    
    # Lock ESP32 at session start
    if session_state["active"]:
        esp32_lock()
        logger.info(f"ESP32 locked for session by {user['username']}")
    
    logger.info(f"Session started by {g.user['username']}")
    return jsonify({"ok": True, "phase": session_state["phase"]})

@app.route("/session/state")
@login_required
def session_state_route():
    if not session_state.get("active"):
        return jsonify({"phase": "idle", "phase_remaining_sec": 0, "total_remaining_sec": 0, "active": False})
    
    try:
        start_dt = datetime.datetime.fromisoformat(session_state["start_time"].replace("Z", "+00:00"))
        elapsed = int((datetime.datetime.now(datetime.UTC) - start_dt).total_seconds())
        pre = session_state.get("pre_wait_sec", 0)
        hold = session_state.get("decision_hold_sec", 0)
        main = session_state.get("main_duration_sec", 0)
        punish = session_state.get("punishment_delay_sec", 0)
        
        total = pre + hold + main + punish
        remaining = max(0, total - elapsed)
        
        if elapsed < pre:
            phase, phase_rem = "pre_wait", pre - elapsed
        elif elapsed < pre + hold:
            phase, phase_rem = "decision_hold", (pre + hold) - elapsed
        elif elapsed < pre + hold + main:
            phase, phase_rem = "main", (pre + hold + main) - elapsed
        elif elapsed < total:
            phase, phase_rem = "punishment", total - elapsed
        else:
            phase, phase_rem, remaining = "complete", 0, 0
            with session_lock:
                session_state["active"] = False
                save_session()
            
            # Check lockout time before unlocking
            behavior = get_user_behavior_settings(g.user["id"])
            lockout_time = behavior.get("lockout_time")
            should_unlock = True
            
            if lockout_time:
                try:
                    now = datetime.datetime.now(datetime.UTC)
                    lockout_hour, lockout_min = map(int, lockout_time.split(":"))
                    lockout_dt = now.replace(hour=lockout_hour, minute=lockout_min, second=0)
                    if now < lockout_dt:
                        should_unlock = False
                        logger.info(f"Lockout active until {lockout_time}, staying locked")
                except Exception as e:
                    logger.error(f"Error parsing lockout time: {e}")
            
            if should_unlock:
                esp32_unlock()
                logger.info("ESP32 unlocked - session complete")
            else:
                logger.info("ESP32 remains locked due to lockout time")
        
        return jsonify({"phase": phase, "phase_remaining_sec": max(0, phase_rem), "total_remaining_sec": remaining, "active": session_state.get("active", False)})
    except:
        return jsonify({"phase": "idle", "phase_remaining_sec": 0, "total_remaining_sec": 0, "active": False})

@app.route("/session/reset", methods=["POST"])
@login_required
def session_reset_route():
    reset_session()
    logger.info(f"Session reset by {g.user['username']}")
    return jsonify({"ok": True})

@app.route("/")
@login_required
def index():
    return render_template("index.html")

@app.route("/videos")
@login_required
def videos():
    return render_template("videos.html")

@app.route("/bridge")
@login_required
def bridge():
    return render_template("bridge.html")

@app.route("/focus")
@login_required
def focus():
    return render_template("focus.html")

@app.route("/voice")
@login_required
def voice():
    return render_template("voice.html")

if __name__ == "__main__":
    with app.app_context():
        init_db()
        load_session()
    app.run(host="0.0.0.0", port=8080)
