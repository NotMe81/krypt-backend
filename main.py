"""KRYTP: web, panel de usuario, panel de administrador y API de licencias.

Variables de entorno:
  SECRET_KEY      obligatoria, 32+ caracteres. Genera una:  python -c "import secrets; print(secrets.token_hex(32))"
                  De ella salen las keys y la firma: si la cambias, las keys ya entregadas dejan de servir.
  ADMIN_EMAIL     email del administrador; la cuenta se crea sola al arrancar
  ADMIN_PASSWORD  su contraseña inicial, 10+ caracteres
  ADMIN_USER      su usuario para entrar (por defecto admin)
  DISCORD_URL     invitación de Discord para los botones de la entrada y de Suscripción

  Verificación por correo (opcional). Si pones estas 4, al registrarse se envía un correo
  con un enlace y la cuenta no entra hasta confirmarlo. Si no las pones, el registro va directo.
  SMTP_HOST       p.ej. smtp.gmail.com (Gmail) o smtp-relay.brevo.com (Brevo)
  SMTP_USER       el usuario del servicio de correo
  SMTP_PASSWORD   su contraseña o clave de aplicación
  MAIL_FROM       el remitente, p.ej. KRYTP <tucorreo@gmail.com>
  SMTP_PORT       por defecto 587
  PUBLIC_URL      opcional; la dirección de tu web, para el enlace del correo
  DATABASE_URL    obligatoria. Supabase > Connect > Session pooler, con la contraseña de la base de datos.
                  Las tablas se crean solas en el esquema "krytp", aparte de lo que ya haya
  TRUST_PROXY     1 si hay un proxy delante (Render, Railway, nginx...)
  DOWNLOAD_URL    enlace del instalador

Local:       python main.py                 -> http://127.0.0.1:8000
Producción:  gunicorn -w 1 --threads 8 main:app
Cliente C++: python main.py pubkey          -> LICENSE_PUBKEY_HEX
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import struct
import sys
import time
import unicodedata
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from email.message import EmailMessage
from flask import Flask, abort, g, jsonify, redirect, request, send_from_directory
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

# ---------- ajustes ----------

PLANS = {"1m": ("1 mes", 30), "3m": ("3 meses", 90), "6m": ("6 meses", 180), "perm": ("Permanente", None)}   # los 3 botones
LEASE_SECONDS = 0                 # segundos que el programa se abre sin conexión; 0 = siempre necesita internet
SESSION_SECONDS = 7 * 86400
USERNAME = re.compile(r"[A-Za-z0-9_-]{3,20}")
SID = re.compile(r"S-1-(?:5-21|12-1)(?:-[0-9]{1,10}){3,4}(?![0-9-])")
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

BASE = Path(__file__).resolve().parent
SECRET = os.environ.get("SECRET_KEY", "").encode()
if len(SECRET) < 32:
    sys.exit("Falta SECRET_KEY (32+ caracteres). Genera una:\n"
             '  python -c "import secrets; print(secrets.token_hex(32))"')

APP_NAME = os.environ.get("APP_NAME", "KRYTP")
KEY_SECRET = hmac.digest(SECRET, b"krytp/keys", "sha256")
SIGNING_KEY = Ed25519PrivateKey.from_private_bytes(hmac.digest(SECRET, b"krytp/sign", "sha256"))
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))   # iguala el tiempo si el usuario no existe

# Esquema propio: la API pública de Supabase solo expone "public", así que aquí nadie llega con la anon key.
SCHEMA = """
CREATE SCHEMA IF NOT EXISTS krytp;
CREATE TABLE IF NOT EXISTS krytp.users (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL, email text NOT NULL UNIQUE, password text NOT NULL,
    is_admin int NOT NULL DEFAULT 0,
    plan text, active int NOT NULL DEFAULT 0, expires_at bigint,           -- antiguos: ahora está en licenses
    app_version text, last_seen bigint,
    totp text, totp_new text, totp_last bigint NOT NULL DEFAULT 0, created_at bigint NOT NULL);
-- La key en claro no se guarda: se recalcula con salt + SECRET_KEY
CREATE TABLE IF NOT EXISTS krytp.keys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    salt bytea NOT NULL, hash bytea NOT NULL UNIQUE, plan text NOT NULL, created_at bigint NOT NULL,
    used_by bigint REFERENCES krytp.users(id) ON DELETE CASCADE, used_at bigint);
CREATE INDEX IF NOT EXISTS keys_user ON krytp.keys(used_by);
CREATE TABLE IF NOT EXISTS krytp.sessions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, hash bytea NOT NULL UNIQUE,
    user_id bigint NOT NULL REFERENCES krytp.users(id) ON DELETE CASCADE,
    ip text, agent text NOT NULL, expires_at bigint NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON krytp.sessions(user_id);
-- sid: el que tiene que coincidir con el del PC. sid_alert: cuándo se abrió el programa con otro distinto.
-- Cambiar el SID nunca toca la tabla keys: el usuario conserva su key.
ALTER TABLE krytp.users ADD COLUMN IF NOT EXISTS sid text, ADD COLUMN IF NOT EXISTS sid_alert bigint,
                        ADD COLUMN IF NOT EXISTS news_seen bigint NOT NULL DEFAULT 0,
                        ADD COLUMN IF NOT EXISTS avatar text,      -- JPEG de 160 px en base64
                        ADD COLUMN IF NOT EXISTS email_verified int NOT NULL DEFAULT 1,
                        ADD COLUMN IF NOT EXISTS verify_sent_at bigint;
CREATE UNIQUE INDEX IF NOT EXISTS users_name ON krytp.users (lower(name));      -- se entra con el usuario
CREATE TABLE IF NOT EXISTS krytp.fails (who text PRIMARY KEY, count int NOT NULL, until bigint NOT NULL);
CREATE TABLE IF NOT EXISTS krytp.log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at bigint NOT NULL, ip text, text text NOT NULL);
CREATE TABLE IF NOT EXISTS krytp.changelog (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at bigint NOT NULL, version text NOT NULL, text text NOT NULL);
CREATE TABLE IF NOT EXISTS krytp.products (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text NOT NULL, text text NOT NULL, online int NOT NULL DEFAULT 1);
-- code: el que lleva escrito el programa. paused_at: desde cuándo está desactivado (NULL = activado).
ALTER TABLE krytp.products ADD COLUMN IF NOT EXISTS code text, ADD COLUMN IF NOT EXISTS paused_at bigint,
                           ALTER COLUMN online SET DEFAULT 1;
CREATE UNIQUE INDEX IF NOT EXISTS products_code ON krytp.products (code);
ALTER TABLE krytp.keys ADD COLUMN IF NOT EXISTS product_id bigint REFERENCES krytp.products(id) ON DELETE CASCADE;
-- Una licencia por usuario y producto. since: desde cuándo cuenta, para no congelar de más si se dio con el producto parado.
CREATE TABLE IF NOT EXISTS krytp.licenses (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id bigint NOT NULL REFERENCES krytp.users(id) ON DELETE CASCADE,
    product_id bigint NOT NULL REFERENCES krytp.products(id) ON DELETE CASCADE,
    plan text NOT NULL, active int NOT NULL DEFAULT 1, since bigint NOT NULL,
    expires_at bigint,                                                     -- NULL = permanente
    UNIQUE (user_id, product_id));
ALTER TABLE krytp.licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.changelog ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.fails ENABLE ROW LEVEL SECURITY;
ALTER TABLE krytp.log ENABLE ROW LEVEL SECURITY;
"""

pool: ConnectionPool              # lo abre setup()

import logging
log = logging.getLogger("krytp")

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
if os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)


class Bad(Exception):
    """Error que se enseña tal cual al usuario."""
    def __init__(self, message: str, status: int = 400, **extra):
        self.body, self.status = {"error": message, **extra}, status


# ---------- utilidades ----------

def database():
    """Una transacción: o se guarda todo, o nada."""
    return pool.connection()


def now() -> int:
    return int(time.time())


def sha(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()


def make_key(salt: bytes) -> str:
    n = int.from_bytes(hmac.digest(KEY_SECRET, salt, "sha256"), "big")
    raw = "".join(ALPHABET[(n >> (5 * i)) & 31] for i in range(25))
    return "-".join(raw[i:i + 5] for i in range(0, 25, 5))


def clean_key(key) -> str | None:
    if not isinstance(key, str) or len(key) > 64:
        return None
    key = re.sub(r"[\s-]", "", key).upper().translate(str.maketrans("OIL", "011"))
    return key if len(key) == 25 and all(c in ALPHABET for c in key) else None


def new_key(db, product_id: int, plan: str, user_id: int | None = None) -> str:
    salt = secrets.token_bytes(16)
    key = make_key(salt)
    db.execute("INSERT INTO krytp.keys (salt, hash, product_id, plan, created_at, used_by, used_at) "
               "VALUES (%s, %s, %s, %s, %s, %s, %s)",
               (salt, sha(clean_key(key)), product_id, plan, now(), user_id, now() if user_id else None))
    return key


def audit(db, text: str) -> None:
    db.execute("INSERT INTO krytp.log (at, ip, text) VALUES (%s, %s, %s)", (now(), request.remote_addr, text))


# ---------- correo y verificación ----------

def email_enabled() -> bool:
    return all(os.environ.get(k) for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD"))


def send_mail(to: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("MAIL_FROM") or os.environ["SMTP_USER"]
    msg["To"] = to
    msg.set_content(body)
    port = int(os.environ.get("SMTP_PORT", "587"))
    host = os.environ["SMTP_HOST"]
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=15) as smtp:
            smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls()
            smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            smtp.send_message(msg)


def public_base() -> str:
    env = os.environ.get("PUBLIC_URL")
    if env:
        return env.rstrip("/")
    host = request.host
    scheme = "http" if host.split(":")[0] in ("localhost", "127.0.0.1") else "https"
    return f"{scheme}://{host}"


def sign_token(payload: str, kind: str) -> str:
    msg = f"{kind}:{payload}:{now()}".encode()
    sig = hmac.new(SECRET, msg, "sha256").hexdigest()[:32]
    return b64url(msg) + "." + sig


def load_token(token: str, kind: str, max_age: int) -> str | None:
    try:
        body, sig = token.split(".", 1)
        msg = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except Exception:
        return None
    good = hmac.new(SECRET, msg, "sha256").hexdigest()[:32]
    if not hmac.compare_digest(good, sig):
        return None
    parts = msg.decode("utf-8", "replace").split(":")
    if len(parts) != 3 or parts[0] != kind or not parts[2].isdecimal():
        return None
    return parts[1] if now() - int(parts[2]) <= max_age else None


def send_verification(user_id: int, email: str) -> bool:
    link = f"{public_base()}/verificar/{sign_token(str(user_id), 'verify')}"
    try:
        send_mail(email, "Confirma tu correo en " + APP_NAME,
                  f"Gracias por registrarte en {APP_NAME}.\n\n"
                  f"Confirma tu correo abriendo este enlace (caduca en 24 horas):\n\n{link}\n\n"
                  "Si no has sido tú, ignora este mensaje.\n")
        with database() as db:
            db.execute("UPDATE krytp.users SET verify_sent_at = %s WHERE id = %s", (now(), user_id))
        return True
    except Exception:
        log.exception("envío de verificación a %s", email)
        return False



def field(name: str, limit: int = 200) -> str:
    value = g.body.get(name, "")
    if not isinstance(value, str) or len(value) > limit:
        raise Bad("Datos no válidos.")
    return value


def field_password(name: str = "password") -> str:
    value = field(name)
    if len(value) < 10:
        raise Bad("La contraseña debe tener al menos 10 caracteres.")
    return value


def field_identity() -> tuple[str, str]:
    name, email = field("name").strip(), field("email").strip().lower()
    if not USERNAME.fullmatch(name):
        raise Bad("Usuario: de 3 a 20 letras, números, guiones o guiones bajos.")
    if not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,120}\.[^@\s.]{2,}", email):
        raise Bad("Ese email no parece completo.")
    return name, email


def field_sid() -> str:
    # Vale pegar la línea entera de "whoami /user"
    found = SID.search(field("sid", 300).upper())
    if not found:
        raise Bad("Ese SID no es válido. Abre cmd, escribe whoami /user y copia el que empieza por S-1-5-21.")
    return found[0]


def sid_hash(product: str, sid: str) -> str:
    """El mismo cálculo que hace el programa con su propio SID."""
    return sha(f"{product}:{sid}").hex()


def set_sid(db, user, sid: str) -> None:
    """Una vez puesto queda bloqueado: solo se cambia si el administrador lo resetea antes."""
    if user["sid"] == sid:
        return
    if user["sid"]:
        raise Bad("Ese SID no es el de tu cuenta. Si has formateado, pide al administrador por Discord que lo resetee.")
    db.execute("UPDATE krytp.users SET sid = %s, sid_alert = NULL WHERE id = %s", (sid, user["id"]))
    audit(db, f"{user['name']} pone el SID {sid}")


def field_plan() -> str:
    plan = field("plan")
    if plan not in PLANS:
        raise Bad("Ese plan no existe.")
    return plan


def plan_end(plan: str, start: int) -> int | None:
    days = PLANS[plan][1]
    return start + days * 86400 if days else None


def field_product(db):
    product_id = g.body.get("product_id")
    row = db.execute("SELECT id, name FROM krytp.products WHERE id = %s",
                     (product_id,)).fetchone() if type(product_id) is int else None
    if not row:
        raise Bad("Elige un producto. Si no hay ninguno, añádelo en Productos.")
    return row


# ---------- licencias ----------

LICENSES = """SELECT l.*, p.name AS product, p.paused_at FROM krytp.licenses l
              JOIN krytp.products p ON p.id = l.product_id """


def real_end(lic) -> int | None:
    """Fecha de fin. Con el producto desactivado se va corriendo sola: los días están congelados."""
    end = lic["expires_at"]
    if end is None or lic["paused_at"] is None:
        return end
    stopped = max(lic["paused_at"], lic["since"])
    return end + now() - stopped if end > stopped else end


def state(lic) -> str:
    if not lic["active"]:
        return "disabled"
    end = real_end(lic)
    if end is not None and end <= now():
        return "expired"
    return "active" if lic["paused_at"] is None else "paused"


def license_view(lic) -> dict:
    return {"product_id": lic["product_id"], "product": lic["product"], "state": state(lic), "plan": lic["plan"],
            "expires_at": real_end(lic)}


def grant(db, user_id: int, product_id: int, plan: str, add: bool) -> None:
    """add=True (canjear): suma al tiempo que quede. add=False (botones del panel): cuenta desde hoy."""
    lic = db.execute(LICENSES + "WHERE l.user_id = %s AND l.product_id = %s FOR UPDATE OF l",
                     (user_id, product_id)).fetchone()
    since, end = now(), plan_end(plan, now())
    if add and lic and state(lic) in ("active", "paused"):
        if lic["expires_at"] is None:
            raise Bad(f"Tu licencia de {lic['product']} ya es permanente. Guarda esa key para otra cuenta.")
        since, end = lic["since"], plan_end(plan, lic["expires_at"])
    db.execute("""INSERT INTO krytp.licenses (user_id, product_id, plan, active, since, expires_at)
                  VALUES (%s, %s, %s, 1, %s, %s) ON CONFLICT (user_id, product_id) DO UPDATE
                  SET plan = excluded.plan, active = 1, since = excluded.since, expires_at = excluded.expires_at""",
               (user_id, product_id, plan, since, end))


FREE_KEY = """SELECT k.id, k.plan, k.product_id, p.name AS product FROM krytp.keys k
              JOIN krytp.products p ON p.id = k.product_id
              WHERE k.hash = %s AND k.used_by IS NULL FOR UPDATE OF k"""


def totp_match(secret: str, code: str, last: int) -> int | None:
    for counter in range(now() // 30 - 1, now() // 30 + 2):
        digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", counter), "sha1")
        offset = digest[-1] & 15
        good = f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"
        if hmac.compare_digest(good.encode(), code.replace(" ", "").encode()) and counter > last:
            return counter
    return None


def add_fail(who: str) -> None:
    """Al 5.º fallo seguido, 15 minutos de espera."""
    with database() as db:
        db.execute("DELETE FROM krytp.fails WHERE until < %s", (now(),))
        db.execute("""INSERT INTO krytp.fails (who, count, until) VALUES (%s, 1, %s)
                      ON CONFLICT (who) DO UPDATE SET count = krytp.fails.count + 1, until = excluded.until""",
                   (who, now() + 900))


def check_fails(who: str) -> None:
    with database() as db:
        row = db.execute("SELECT count FROM krytp.fails WHERE who = %s AND until >= %s", (who, now())).fetchone()
    if row and row["count"] >= 5:
        raise Bad("Demasiados intentos. Espera 15 minutos.", 429)


def clear_fails(who: str) -> None:
    with database() as db:
        db.execute("DELETE FROM krytp.fails WHERE who = %s", (who,))


# ---------- sesión ----------

def load_user():
    token = request.cookies.get("sid")
    if not token:
        return None
    with database() as db:
        return db.execute("""SELECT u.*, s.id AS session_id FROM krytp.sessions s JOIN krytp.users u ON u.id = s.user_id
                             WHERE s.hash = %s AND s.expires_at > %s""", (sha(token), now())).fetchone()


def start_session(user_id: int):
    token = secrets.token_urlsafe(32)
    with database() as db:
        db.execute("DELETE FROM krytp.sessions WHERE expires_at <= %s", (now(),))
        db.execute("INSERT INTO krytp.sessions (hash, user_id, ip, agent, expires_at) VALUES (%s, %s, %s, %s, %s)",
                   (sha(token), user_id, request.remote_addr, request.headers.get("User-Agent", "")[:300],
                    now() + SESSION_SECONDS))
    resp = jsonify(ok=True)
    local = request.host.split(":")[0] in ("localhost", "127.0.0.1")
    resp.set_cookie("sid", token, max_age=SESSION_SECONDS, httponly=True, samesite="Lax", secure=not local)
    return resp


def need_user(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.user = load_user()
        if not g.user:
            raise Bad("Vuelve a entrar en tu cuenta.", 401)
        return view(*args, **kwargs)
    return wrapper


def need_admin(view):
    @need_user
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not g.user["is_admin"]:
            raise Bad("No tienes permiso.", 403)
        return view(*args, **kwargs)
    return wrapper


@app.before_request
def read_json():
    g.body = {}
    if request.method == "POST":
        # Exigir JSON obliga al navegador a pedir permiso (CORS) desde otra web: evita CSRF
        g.body = request.get_json(silent=True) if request.is_json else None
        if not isinstance(g.body, dict):
            raise Bad("Datos no válidos.")


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src data:; connect-src 'self'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.path not in ("/style.css", "/dashboard.js"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(Bad)
def bad(e):
    return jsonify(e.body), e.status


# ---------- páginas (solo estos archivos son públicos) ----------

@app.get("/")
def index():
    return redirect("/dashboard") if load_user() else send_from_directory(BASE, "index.html")


@app.get("/dashboard")
def dashboard():
    return send_from_directory(BASE, "dashboard.html") if load_user() else redirect("/")


@app.get("/discord")
def discord():
    return redirect(os.environ.get("DISCORD_URL") or "https://discord.gg/HMJbXk6Hkt")


@app.get("/style.css")
def css():
    return send_from_directory(BASE, "style.css")


@app.get("/dashboard.js")
def js():
    return send_from_directory(BASE, "dashboard.js")


# ---------- acceso ----------

@app.post("/api/register")
def register():
    name, email = field_identity()
    key, sid, password = clean_key(field("key")), field_sid(), field_password()
    with database() as db:          # si algo falla se deshace todo y la key sigue sin usar
        row = db.execute(FREE_KEY, (sha(key),)).fetchone() if key else None
        if not row:
            raise Bad("Esa key no existe o ya se ha usado.")
        verified = 0 if email_enabled() else 1       # con correo configurado, hay que confirmar
        user = db.execute("""INSERT INTO krytp.users (name, email, password, sid, email_verified, created_at)
                             VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING id""",
                          (name, email, generate_password_hash(password), sid, verified, now())).fetchone()
        if not user:
            raise Bad("Ese usuario o email ya tiene cuenta.")
        db.execute("UPDATE krytp.keys SET used_by = %s, used_at = %s WHERE id = %s", (user["id"], now(), row["id"]))
        grant(db, user["id"], row["product_id"], row["plan"], add=False)
        audit(db, f"{name} ({email}) crea su cuenta con una key de {row['product']}, {PLANS[row['plan']][0]}")
    if not verified:                                 # fuera de la transacción: un fallo de correo no deshace la cuenta
        send_verification(user["id"], email)
        return jsonify(verify=True, email=email)
    return start_session(user["id"])


@app.post("/api/login")
def login():
    name = field("name").strip().lower()
    who = f"{name}|{request.remote_addr}"
    check_fails(who)
    with database() as db:
        user = db.execute("SELECT * FROM krytp.users WHERE lower(name) = %s", (name,)).fetchone()
    ok = check_password_hash(user["password"] if user else DUMMY_HASH, field("password"))
    if not user or not ok:
        add_fail(who)
        raise Bad("Usuario o contraseña incorrectos.")
    if not user["email_verified"]:
        raise Bad("Confirma tu correo antes de entrar. Mira tu bandeja y el spam.", need_verify=True)
    if user["totp"]:
        code = field("code", 10)
        if not code:
            raise Bad("Escribe el código de tu app de autenticación.", need_code=True)
        who2 = f"2fa|{user['id']}"
        check_fails(who2)
        used = totp_match(user["totp"], code, user["totp_last"])
        if not used:
            add_fail(who2)
            raise Bad("Código incorrecto.", need_code=True)
        with database() as db:
            # la condición evita que dos peticiones a la vez gasten el mismo código
            if not db.execute("UPDATE krytp.users SET totp_last = %s WHERE id = %s AND totp_last < %s",
                              (used, user["id"], used)).rowcount:
                raise Bad("Código incorrecto.", need_code=True)
        clear_fails(who2)
    clear_fails(who)
    return start_session(user["id"])


@app.get("/verificar/<token>")
def verify_email(token):
    user_id = load_token(token, "verify", 24 * 3600)
    ok = False
    if user_id:
        with database() as db:
            ok = bool(db.execute("UPDATE krytp.users SET email_verified = 1, verify_sent_at = NULL "
                                 "WHERE id = %s RETURNING id", (int(user_id),)).fetchone())
    title = "Correo confirmado" if ok else "Enlace no válido"
    text = ("Ya puedes entrar en tu cuenta." if ok
            else "El enlace ha caducado o no es correcto. Pide otro desde la página de acceso.")
    page = ("<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>{title}</title><link rel=\"stylesheet\" href=\"/style.css\"></head>"
            "<body class=\"public\"><main class=\"hero\" style=\"text-align:center;align-items:center\">"
            f"<h1>{title}</h1><p class=\"lead\">{text}</p>"
            "<a class=\"button\" href=\"/\">Ir al portal</a></main></body></html>")
    return page, (200 if ok else 400)


@app.post("/api/resend-verification")
def resend_verification():
    name = field("name", 254).strip().lower()
    email = field("email", 254).strip().lower()
    with database() as db:
        user = db.execute("""SELECT id, email, verify_sent_at FROM krytp.users
                             WHERE email_verified = 0 AND (email = %s OR lower(name) = %s)""",
                          (email, name)).fetchone()
    if user and (not user["verify_sent_at"] or now() - user["verify_sent_at"] > 120):
        send_verification(user["id"], user["email"])
    return jsonify(ok=True)


@app.post("/api/logout")
@need_user
def logout():
    with database() as db:
        db.execute("DELETE FROM krytp.sessions WHERE id = %s", (g.user["session_id"],))
    resp = jsonify(ok=True)
    resp.delete_cookie("sid")
    return resp


# ---------- panel de usuario ----------

def check_current() -> None:
    if not check_password_hash(g.user["password"], field("current")):
        raise Bad("La contraseña actual no es correcta.")


@app.get("/api/me")
@need_user
def me():
    u = g.user
    with database() as db:
        sessions = db.execute("SELECT id, ip, agent, expires_at FROM krytp.sessions WHERE user_id = %s AND expires_at > %s "
                              "ORDER BY id DESC", (u["id"], now())).fetchall()
        products = db.execute("SELECT count(*) AS n FROM krytp.products").fetchone()["n"]
        licenses = db.execute(LICENSES + "WHERE l.user_id = %s ORDER BY p.id", (u["id"],)).fetchall()
        news = db.execute("SELECT version, at FROM krytp.changelog WHERE at > %s ORDER BY id DESC LIMIT 20",
                          (max(u["news_seen"], u["created_at"]),)).fetchall()
        alerts = db.execute("SELECT name FROM krytp.users WHERE sid_alert IS NOT NULL ORDER BY sid_alert DESC LIMIT 20"
                            ).fetchall() if u["is_admin"] else []
    return jsonify(
        name=u["name"], email=u["email"], avatar=u["avatar"], admin=bool(u["is_admin"]), created_at=u["created_at"],
        licenses=[license_view(x) for x in licenses], sid=u["sid"], sid_alert=u["sid_alert"],
        news=news, products=products, sid_alerts=[a["name"] for a in alerts],
        app_version=u["app_version"], last_seen=u["last_seen"], totp=bool(u["totp"]),
        plans=[{"id": k, "name": v[0]} for k, v in PLANS.items()],
        download_url=os.environ.get("DOWNLOAD_URL", ""),
        sessions=[{**dict(s), "current": s["id"] == u["session_id"]} for s in sessions])


@app.post("/api/redeem")
@need_user
def redeem():
    who = f"key|{g.user['id']}"
    check_fails(who)
    key, sid = clean_key(field("key")), field_sid()
    with database() as db:
        user = db.execute("SELECT * FROM krytp.users WHERE id = %s FOR UPDATE", (g.user["id"],)).fetchone()
        row = db.execute(FREE_KEY, (sha(key),)).fetchone() if key else None
        if row:
            set_sid(db, user, sid)
            grant(db, user["id"], row["product_id"], row["plan"], add=True)
            db.execute("UPDATE krytp.keys SET used_by = %s, used_at = %s WHERE id = %s", (user["id"], now(), row["id"]))
            audit(db, f"{user['email']} canjea una key de {row['product']}, {PLANS[row['plan']][0]}")
    if not row:
        add_fail(who)
        raise Bad("Esa key no existe o ya se ha usado.")
    clear_fails(who)
    return jsonify(product=row["product"])


@app.post("/api/sid")
@need_user
def change_sid():
    sid = field_sid()
    with database() as db:
        set_sid(db, get_target(db, g.user["id"]), sid)
    return jsonify(ok=True)


@app.post("/api/key")
@need_user
def show_key():
    with database() as db:
        product = field_product(db)
        row = db.execute("SELECT salt FROM krytp.keys WHERE used_by = %s AND product_id = %s "
                         "ORDER BY used_at DESC, id DESC LIMIT 1",
                         (g.user["id"], product["id"])).fetchone()
    if not row:
        raise Bad("Todavía no tienes ninguna key.")
    return jsonify(key=make_key(bytes(row["salt"])))


@app.post("/api/avatar")
@need_user
def change_avatar():
    # El navegador ya la manda reducida; aquí solo se acepta un JPEG pequeño
    try:
        image = base64.b64decode(field("image", 55_000), validate=True)
    except ValueError:
        raise Bad("Esa imagen no es válida.") from None
    if not image.startswith(b"\xff\xd8\xff"):
        raise Bad("Esa imagen no es válida.")
    with database() as db:
        db.execute("UPDATE krytp.users SET avatar = %s WHERE id = %s", (base64.b64encode(image).decode(), g.user["id"]))
    return jsonify(ok=True)


@app.post("/api/password")
@need_user
def change_password():
    check_current()
    password = generate_password_hash(field_password())
    with database() as db:
        db.execute("UPDATE krytp.users SET password = %s WHERE id = %s", (password, g.user["id"]))
        db.execute("DELETE FROM krytp.sessions WHERE user_id = %s AND id <> %s", (g.user["id"], g.user["session_id"]))
    return jsonify(ok=True)


@app.post("/api/sessions/close")
@need_user
def close_sessions():
    with database() as db:
        db.execute("DELETE FROM krytp.sessions WHERE user_id = %s AND id <> %s", (g.user["id"], g.user["session_id"]))
    return jsonify(ok=True)


@app.post("/api/2fa/start")
@need_user
def totp_start():
    if g.user["totp"]:
        raise Bad("Ya la tienes activada.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    with database() as db:
        db.execute("UPDATE krytp.users SET totp_new = %s WHERE id = %s", (secret, g.user["id"]))
    return jsonify(secret=secret)


@app.post("/api/2fa/enable")
@need_user
def totp_enable():
    used = g.user["totp_new"] and totp_match(g.user["totp_new"], field("code", 10), 0)
    if not used:
        raise Bad("Código incorrecto.")
    with database() as db:
        db.execute("UPDATE krytp.users SET totp = totp_new, totp_new = NULL, totp_last = %s WHERE id = %s",
                   (used, g.user["id"]))
    return jsonify(ok=True)


@app.post("/api/2fa/disable")
@need_user
def totp_disable():
    check_current()
    with database() as db:
        db.execute("UPDATE krytp.users SET totp = NULL, totp_last = 0 WHERE id = %s", (g.user["id"],))
    return jsonify(ok=True)


@app.get("/api/products")
@need_user
def products():
    with database() as db:
        rows = db.execute("""SELECT p.*, (SELECT count(*) FROM krytp.licenses l WHERE l.product_id = p.id) AS holders
                             FROM krytp.products p ORDER BY p.id""").fetchall()
    fields = ("id", "name", "text") + (("code", "holders") if g.user["is_admin"] else ())
    return jsonify(products=[{**{f: r[f] for f in fields}, "online": r["paused_at"] is None} for r in rows])


@app.get("/api/changelog")
@need_user
def changelog():
    with database() as db:
        rows = db.execute("SELECT id, at, version, text FROM krytp.changelog ORDER BY id DESC LIMIT 100").fetchall()
    return jsonify(changes=[dict(r) for r in rows])


@app.post("/api/changelog/seen")
@need_user
def changelog_seen():
    with database() as db:
        db.execute("UPDATE krytp.users SET news_seen = %s WHERE id = %s", (now(), g.user["id"]))
    return jsonify(ok=True)


# ---------- panel de administrador ----------

def get_target(db, user_id: int):
    return db.execute("SELECT * FROM krytp.users WHERE id = %s FOR UPDATE", (user_id,)).fetchone() or abort(404)


@app.get("/api/admin/users")
@need_admin
def admin_users():
    q = request.args.get("q", "").strip()[:100]
    match = "(strpos(lower(u.name), lower(%s)) > 0 OR strpos(u.email, lower(%s)) > 0)"
    with database() as db:
        total = db.execute("SELECT count(*) AS n FROM krytp.users").fetchone()["n"]
        rows = db.execute(f"SELECT u.* FROM krytp.users u WHERE {match} ORDER BY u.id DESC LIMIT 200", (q, q)).fetchall()
        licenses = db.execute(LICENSES + f"JOIN krytp.users u ON u.id = l.user_id WHERE {match}", (q, q)).fetchall()
        products = db.execute("SELECT id, name FROM krytp.products ORDER BY id").fetchall()
    return jsonify(total=total, products=products, users=[{
        "id": u["id"], "name": u["name"], "email": u["email"], "admin": bool(u["is_admin"]), "sid": u["sid"],
        "sid_alert": u["sid_alert"], "licenses": [license_view(x) for x in licenses if x["user_id"] == u["id"]],
    } for u in rows])


@app.get("/api/admin/users/<int:user_id>")
@need_admin
def admin_user(user_id):
    with database() as db:
        u = get_target(db, user_id)
        licenses = db.execute(LICENSES + "WHERE l.user_id = %s ORDER BY p.id", (user_id,)).fetchall()
        keys = db.execute("""SELECT k.salt, k.plan, k.used_at, p.name AS product FROM krytp.keys k
                             JOIN krytp.products p ON p.id = k.product_id
                             WHERE k.used_by = %s ORDER BY k.used_at DESC, k.id DESC""", (user_id,)).fetchall()
        last = db.execute("SELECT ip, agent FROM krytp.sessions WHERE user_id = %s ORDER BY id DESC LIMIT 1",
                          (user_id,)).fetchone() or {}
    return jsonify(name=u["name"], email=u["email"], sid=u["sid"], licenses=[license_view(x) for x in licenses],
                   created_at=u["created_at"], last_seen=u["last_seen"], app_version=u["app_version"],
                   totp=bool(u["totp"]), verified=bool(u["email_verified"]), ip=last.get("ip"), agent=last.get("agent"),
                   keys=[{"key": make_key(bytes(k["salt"])), "plan": PLANS.get(k["plan"], (k["plan"],))[0],
                          "used_at": k["used_at"], "product": k["product"]} for k in keys])


@app.post("/api/admin/users/<int:user_id>/edit")
@need_admin
def admin_edit(user_id):
    name, email = field_identity()
    sid = field_sid() if field("sid", 300).strip() else None
    ends = g.body.get("ends", {})               # {id del producto: fecha de fin}, solo las que cambian
    if not isinstance(ends, dict) or not all(k.isdecimal() and len(k) < 16 and type(v) is int and 0 < v < 1 << 33
                                             for k, v in ends.items()):
        raise Bad("Esa fecha no es válida.")
    with database() as db:
        old = get_target(db, user_id)
        if db.execute("SELECT id FROM krytp.users WHERE (lower(name) = %s OR email = %s) AND id <> %s",
                      (name.lower(), email, user_id)).fetchone():
            raise Bad("Otro usuario ya tiene ese nombre o email.")
        db.execute("""UPDATE krytp.users SET name = %s, email = %s, sid = %s,
                          sid_alert = CASE WHEN sid IS NOT DISTINCT FROM %s::text THEN sid_alert END
                      WHERE id = %s""", (name, email, sid, sid, user_id))
        for product_id, end in ends.items():
            db.execute("""UPDATE krytp.licenses SET plan = 'custom', expires_at = %s, since = %s
                          WHERE user_id = %s AND product_id = %s""", (end, now(), user_id, int(product_id)))
        changes = [f"{k}: {old[k] or 'nada'} -> {v or 'nada'}" for k, v in
                   (("name", name), ("email", email), ("sid", sid)) if old[k] != v]
        if ends:
            changes.append("fecha de fin")
        if changes:
            audit(db, f"edita {old['email']}: " + ", ".join(changes))
    return jsonify(ok=True)


@app.post("/api/admin/users/<int:user_id>/activate")
@need_admin
def admin_activate(user_id):
    plan = field_plan()
    with database() as db:
        user, product = get_target(db, user_id), field_product(db)
        grant(db, user_id, product["id"], plan, add=False)
        if not db.execute("SELECT id FROM krytp.keys WHERE used_by = %s AND product_id = %s",
                          (user_id, product["id"])).fetchone():
            new_key(db, product["id"], plan, user_id)       # para que tenga una key con la que abrir el programa
        audit(db, f"activa {product['name']} a {user['email']}: {PLANS[plan][0]}")
    return jsonify(ok=True)


@app.post("/api/admin/users/<int:user_id>/deactivate")
@need_admin
def admin_deactivate(user_id):
    with database() as db:
        user, product = get_target(db, user_id), field_product(db)
        db.execute("UPDATE krytp.licenses SET active = 0 WHERE user_id = %s AND product_id = %s", (user_id, product["id"]))
        audit(db, f"desactiva {product['name']} a {user['email']}")
    return jsonify(ok=True)


@app.post("/api/admin/users/<int:user_id>/sid/reset")
@need_admin
def admin_reset_sid(user_id):
    with database() as db:
        user = get_target(db, user_id)
        db.execute("UPDATE krytp.users SET sid = NULL, sid_alert = NULL WHERE id = %s", (user_id,))
        audit(db, f"resetea el SID de {user['email']}")
    return jsonify(ok=True)


@app.post("/api/admin/users/<int:user_id>/verify")
@need_admin
def admin_verify(user_id):
    with database() as db:
        user = get_target(db, user_id)
        db.execute("UPDATE krytp.users SET email_verified = 1, verify_sent_at = NULL WHERE id = %s", (user_id,))
        audit(db, f"verifica a mano el correo de {user['email']}")
    return jsonify(ok=True)


@app.post("/api/admin/users/<int:user_id>/password")
@need_admin
def admin_password(user_id):
    password = secrets.token_urlsafe(12)
    hashed = generate_password_hash(password)
    with database() as db:
        user = get_target(db, user_id)
        if user["is_admin"]:
            raise Bad("La contraseña de un administrador se cambia desde su cuenta.")
        db.execute("UPDATE krytp.users SET password = %s, totp = NULL, totp_last = 0 WHERE id = %s", (hashed, user_id))
        db.execute("DELETE FROM krytp.sessions WHERE user_id = %s", (user_id,))
        audit(db, f"contraseña nueva para {user['email']}")
    return jsonify(password=password)


@app.post("/api/admin/users/<int:user_id>/delete")
@need_admin
def admin_delete(user_id):
    with database() as db:
        user = get_target(db, user_id)
        if user["is_admin"]:
            raise Bad("No se puede borrar a un administrador.")
        db.execute("DELETE FROM krytp.users WHERE id = %s", (user_id,))
        audit(db, f"borra {user['email']}")
    return jsonify(ok=True)


@app.get("/api/admin/keys")
@need_admin
def admin_keys():
    with database() as db:
        rows = db.execute("""SELECT k.id, k.salt, k.plan, k.created_at, u.email, p.name AS product FROM krytp.keys k
                             JOIN krytp.products p ON p.id = k.product_id
                             LEFT JOIN krytp.users u ON u.id = k.used_by
                             ORDER BY k.used_by IS NOT NULL, k.id DESC LIMIT 200""").fetchall()
        products = db.execute("SELECT id, name FROM krytp.products ORDER BY id").fetchall()
    return jsonify(products=products, keys=[{"id": k["id"], "product": k["product"], "key": make_key(bytes(k["salt"])), "plan": PLANS.get(k["plan"], (k["plan"],))[0],
                          "created_at": k["created_at"], "used_by": k["email"]} for k in rows])


@app.post("/api/admin/keys")
@need_admin
def admin_new_keys():
    plan, count = field_plan(), g.body.get("count")
    if type(count) is not int or not 1 <= count <= 50:
        raise Bad("Cantidad: entre 1 y 50.")
    with database() as db:
        product = field_product(db)
        created = [new_key(db, product["id"], plan) for _ in range(count)]
        audit(db, f"crea {count} keys de {product['name']}, {PLANS[plan][0]}")
    return jsonify(keys=created)


@app.post("/api/admin/keys/<int:key_id>/delete")
@need_admin
def admin_delete_key(key_id):
    with database() as db:
        if not db.execute("DELETE FROM krytp.keys WHERE id = %s AND used_by IS NULL", (key_id,)).rowcount:
            raise Bad("Esa key ya se ha usado. Desactiva al usuario en su lugar.")
        audit(db, f"borra la key {key_id}")
    return jsonify(ok=True)


def product_fields() -> tuple[str, str]:
    name = field("name", 60).strip()
    if not name:
        raise Bad("Pon el nombre del producto.")
    return name, field("text", 300).strip()


def add_product(db, name: str, text: str = "") -> int:
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    base = code = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:40] or "producto"
    n = 1
    while db.execute("SELECT id FROM krytp.products WHERE code = %s", (code,)).fetchone():
        n += 1
        code = f"{base}-{n}"
    return db.execute("INSERT INTO krytp.products (name, text, code) VALUES (%s, %s, %s) RETURNING id",
                      (name, text, code)).fetchone()["id"]


@app.post("/api/admin/products")
@need_admin
def admin_add_product():
    name, text = product_fields()
    with database() as db:
        add_product(db, name, text)
        audit(db, f"añade el producto {name}")
    return jsonify(ok=True)


@app.post("/api/admin/products/<int:product_id>")
@need_admin
def admin_edit_product(product_id):
    name, text = product_fields()                   # el código no cambia: lo lleva dentro el programa
    with database() as db:
        if not db.execute("UPDATE krytp.products SET name = %s, text = %s WHERE id = %s RETURNING id",
                          (name, text, product_id)).fetchone():
            abort(404)
        audit(db, f"edita el producto {name}")
    return jsonify(ok=True)


@app.post("/api/admin/products/<int:product_id>/<what>")
@need_admin
def admin_switch_product(product_id, what):
    if what not in ("on", "off"):
        abort(404)
    with database() as db:
        p = db.execute("SELECT name, paused_at FROM krytp.products WHERE id = %s FOR UPDATE", (product_id,)).fetchone()
        if not p:
            abort(404)
        if what == "off" and p["paused_at"] is None:
            db.execute("UPDATE krytp.products SET paused_at = %s WHERE id = %s", (now(), product_id))
            audit(db, f"desactiva el producto {p['name']} para todos")
        elif what == "on" and p["paused_at"] is not None:
            # Devuelve a cada licencia el tiempo que ha estado congelada
            db.execute("""UPDATE krytp.licenses SET expires_at = expires_at + %s - GREATEST(since, %s)
                          WHERE product_id = %s AND expires_at > GREATEST(since, %s)""",
                       (now(), p["paused_at"], product_id, p["paused_at"]))
            db.execute("UPDATE krytp.products SET paused_at = NULL WHERE id = %s", (product_id,))
            audit(db, f"activa el producto {p['name']}")
    return jsonify(ok=True)


@app.post("/api/admin/products/<int:product_id>/delete")
@need_admin
def admin_delete_product(product_id):
    with database() as db:
        row = db.execute("DELETE FROM krytp.products WHERE id = %s RETURNING name", (product_id,)).fetchone()
        if not row:
            abort(404)
        audit(db, f"borra el producto {row['name']}")
    return jsonify(ok=True)


@app.post("/api/admin/changelog")
@need_admin
def admin_add_change():
    version, text = field("version", 40).strip(), field("text", 5000).strip()
    if not version or not text:
        raise Bad("Rellena la versión y los cambios.")
    with database() as db:
        db.execute("INSERT INTO krytp.changelog (at, version, text) VALUES (%s, %s, %s)", (now(), version, text))
        audit(db, f"publica la novedad {version}")
    return jsonify(ok=True)


@app.post("/api/admin/changelog/<int:change_id>/delete")
@need_admin
def admin_delete_change(change_id):
    with database() as db:
        row = db.execute("DELETE FROM krytp.changelog WHERE id = %s RETURNING version", (change_id,)).fetchone()
        if not row:
            abort(404)
        audit(db, f"borra la novedad {row['version']}")
    return jsonify(ok=True)


@app.get("/api/admin/log")
@need_admin
def admin_log():
    with database() as db:
        rows = db.execute("SELECT at, ip, text FROM krytp.log ORDER BY id DESC LIMIT 200").fetchall()
    return jsonify(log=[dict(r) for r in rows])


# ---------- API del programa (license_client.cpp) ----------

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@app.post("/v1/licenses/validate")
def validate():
    body = {k: v if isinstance(v, str) else "" for k, v in g.body.items()}
    hwid, nonce, version = body.get("hwid", ""), body.get("nonce", ""), body.get("app_version", "")
    code, key = body.get("product", ""), clean_key(body.get("key"))
    if (not re.fullmatch(r"[a-z0-9-]{1,60}", code) or not re.fullmatch(r"[0-9a-f]{64}", hwid)
            or not re.fullmatch(r"[0-9a-f]{32}", nonce) or not re.fullmatch(r"[0-9A-Za-z.+-]{1,32}", version)):
        return jsonify(error="bad_request"), 400
    with database() as db:
        user = db.execute("""SELECT u.*, k.product_id FROM krytp.keys k JOIN krytp.users u ON u.id = k.used_by
                             JOIN krytp.products p ON p.id = k.product_id
                             WHERE k.hash = %s AND p.code = %s FOR UPDATE OF u""", (sha(key or ""), code)).fetchone()
        lic = user and db.execute(LICENSES + "WHERE l.user_id = %s AND l.product_id = %s",
                                  (user["id"], user["product_id"])).fetchone()
        if not user:
            error = "invalid_key"
        else:
            error = {"active": None, "expired": "expired", "paused": "maintenance"}.get(state(lic) if lic else "", "revoked")
        if not error and (not user["sid"] or sid_hash(code, user["sid"]) != hwid):
            error = "sid_mismatch"      # ha formateado o es otro PC: avisa al usuario y al administrador
            db.execute("UPDATE krytp.users SET sid_alert = %s WHERE id = %s", (now(), user["id"]))
        if error:
            return jsonify(error=error), 403
        db.execute("UPDATE krytp.users SET app_version = %s, last_seen = %s, sid_alert = NULL WHERE id = %s",
                   (version, now(), user["id"]))
    exp = lic["expires_at"]
    payload = json.dumps({
        "product": code, "hwid": hwid, "nonce": nonce, "iat": now(),
        "lease_exp": min(now() + LEASE_SECONDS, exp or 1 << 60), "exp": exp or 0, "features": "",
    }, separators=(",", ":")).encode()
    return jsonify(token=b64url(payload) + "." + b64url(SIGNING_KEY.sign(payload)))


# ---------- arranque ----------

def upgrade(db) -> None:
    """Pasa a la versión con productos lo que venga de una anterior. Si ya está al día no hace nada."""
    for p in db.execute("SELECT id, name, text, online FROM krytp.products WHERE code IS NULL ORDER BY id").fetchall():
        new = add_product(db, p["name"], p["text"])
        if not p["online"]:
            db.execute("UPDATE krytp.products SET paused_at = %s WHERE id = %s", (now(), new))
        db.execute("DELETE FROM krytp.products WHERE id = %s", (p["id"],))
    if not db.execute("""SELECT id FROM krytp.users WHERE plan IS NOT NULL
                         UNION ALL SELECT id FROM krytp.keys WHERE product_id IS NULL LIMIT 1""").fetchone():
        return
    row = db.execute("SELECT id FROM krytp.products WHERE code = 'krytp'").fetchone()
    product_id = row["id"] if row else add_product(db, "KRYTP")
    db.execute("""INSERT INTO krytp.licenses (user_id, product_id, plan, active, since, expires_at)
                  SELECT id, %s, plan, active, %s, expires_at FROM krytp.users WHERE plan IS NOT NULL
                  ON CONFLICT DO NOTHING""", (product_id, now()))
    db.execute("UPDATE krytp.keys SET product_id = %s WHERE product_id IS NULL", (product_id,))
    db.execute("UPDATE krytp.users SET plan = NULL")


def setup() -> None:
    global pool
    url = os.environ.get("DATABASE_URL")
    if not url:
        sys.exit("Falta DATABASE_URL. En Supabase: Connect > Session pooler.")
    # sin prepared statements: así funciona con cualquiera de los poolers de Supabase
    pool = ConnectionPool(url, min_size=1, max_size=5, open=True,
                          kwargs={"row_factory": dict_row, "prepare_threshold": None})
    with database() as db:
        db.execute(SCHEMA)
        upgrade(db)
    email, password = os.environ.get("ADMIN_EMAIL", "").strip().lower(), os.environ.get("ADMIN_PASSWORD", "")
    if not email:
        return
    with database() as db:
        row = db.execute("SELECT is_admin FROM krytp.users WHERE email = %s", (email,)).fetchone()
        if row and not row["is_admin"]:
            sys.exit(f"{email} ya está registrado como usuario normal. Usa otro ADMIN_EMAIL.")
        if not row:
            if len(password) < 10:
                sys.exit("ADMIN_PASSWORD debe tener al menos 10 caracteres.")
            name = os.environ.get("ADMIN_USER", "admin").strip()
            if not USERNAME.fullmatch(name):
                sys.exit("ADMIN_USER: de 3 a 20 letras, números, guiones o guiones bajos.")
            if not db.execute("""INSERT INTO krytp.users (name, email, password, is_admin, created_at)
                                 VALUES (%s, %s, %s, 1, %s) ON CONFLICT DO NOTHING RETURNING id""",
                              (name, email, generate_password_hash(password), now())).fetchone():
                sys.exit(f"El usuario {name} ya existe. Usa otro ADMIN_USER.")


if __name__ == "__main__" and sys.argv[1:] == ["pubkey"]:
    print(SIGNING_KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())
else:
    setup()... (Tiempo restante: 1 KB)
