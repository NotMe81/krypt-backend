import hashlib
import secrets
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Generator

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# Ruta absoluta: la base de datos siempre está junto a este archivo
DB_PATH = Path(__file__).resolve().parent / "krypt.db"


def connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = connect_db()
    try:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                sid TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'user'
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS invite_keys (
                key_value TEXT PRIMARY KEY,
                used INTEGER NOT NULL DEFAULT 0
            )
        """)
        db.commit()
    finally:
        db.close()
    yield


app = FastAPI(lifespan=lifespan)

# Sustituye por el origen exacto de tu frontend publicado (sin barra final).
# Para pruebas locales puedes añadir "http://localhost:5500" o el puerto que uses.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://TU-USUARIO.github.io"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Session-Id"],
)


def get_db() -> Generator[sqlite3.Connection, None, None]:
    db = connect_db()
    try:
        yield db
    finally:
        db.close()


def get_current_admin(
    x_session_id: str | None = Header(default=None),
    db: sqlite3.Connection = Depends(get_db),
) -> sqlite3.Row:
    if not x_session_id:
        raise HTTPException(status_code=401, detail="Not authenticated")
    row = db.execute(
        "SELECT username, role FROM users WHERE sid = ?",
        (x_session_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if row["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return row


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=256)
    key: str = Field(min_length=1, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=1, max_length=256)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, expected_hex = stored.split(":", 1)
        actual = hash_password(password, bytes.fromhex(salt_hex)).split(":", 1)[1]
        return secrets.compare_digest(actual, expected_hex)
    except (ValueError, TypeError):
        return False


@app.get("/")
def health_check():
    return {"status": "ok"}


@app.post("/auth/register", status_code=201)
def register(data: RegisterRequest, db: sqlite3.Connection = Depends(get_db)):
    sid = secrets.token_urlsafe(32)
    password_hash = hash_password(data.password)

    try:
        db.execute("BEGIN IMMEDIATE")

        key = db.execute(
            "SELECT used FROM invite_keys WHERE key_value = ?",
            (data.key,),
        ).fetchone()

        if key is None or key["used"]:
            db.rollback()
            raise HTTPException(status_code=400, detail="Invalid or used invitation key")

        db.execute(
            "INSERT INTO users (username, password_hash, sid, role) VALUES (?, ?, ?, 'user')",
            (data.username, password_hash, sid),
        )
        db.execute(
            "UPDATE invite_keys SET used = 1 WHERE key_value = ? AND used = 0",
            (data.key,),
        )
        db.commit()

    except sqlite3.IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Username already exists")
    except HTTPException:
        raise
    except sqlite3.Error:
        db.rollback()
        raise HTTPException(status_code=500, detail="Database error")

    return {"message": "Registered", "sid": sid, "role": "user"}


@app.post("/auth/login")
def login(data: LoginRequest, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute(
        "SELECT password_hash, role FROM users WHERE username = ?",
        (data.username,),
    ).fetchone()

    if row is None or not verify_password(data.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    sid = secrets.token_urlsafe(32)
    db.execute("UPDATE users SET sid = ? WHERE username = ?", (sid, data.username))
    db.commit()

    return {
        "message": "Access granted",
        "sid": sid,
        "username": data.username,
        "role": row["role"],
    }


@app.post("/admin/keys", status_code=201)
def create_keys(
    count: int = Query(default=1, ge=1, le=50),
    admin: sqlite3.Row = Depends(get_current_admin),
    db: sqlite3.Connection = Depends(get_db),
):
    keys = [secrets.token_urlsafe(16) for _ in range(count)]
    db.executemany(
        "INSERT INTO invite_keys (key_value, used) VALUES (?, 0)",
        [(k,) for k in keys],
    )
    db.commit()
    return {"created_by": admin["username"], "keys": keys}
