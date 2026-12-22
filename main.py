import hashlib
import os
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from supabase import Client, create_client

SUPABASE_URL = os.environ["SUPABASE_URL"]
SUPABASE_SERVICE_KEY = os.environ["SUPABASE_SERVICE_KEY"]

# La service_role key salta RLS, por eso solo debe usarse en el servidor
supabase: Client = create_client(SUPABASE_URL, SUPABASE_SERVICE_KEY)

app = FastAPI()

# Sustituye por el origen exacto de tu frontend publicado (sin barra final).
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://TU-USUARIO.github.io"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Session-Id"],
)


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


def get_current_admin(x_session_id: str | None = Header(default=None)) -> dict:
    if not x_session_id:
        raise HTTPException(status_code=401, detail="Not authenticated")

    res = (
        supabase.table("users")
        .select("username, role")
        .eq("sid", x_session_id)
        .limit(1)
        .execute()
    )
    if not res.data:
        raise HTTPException(status_code=401, detail="Not authenticated")

    user = res.data[0]
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    return user


@app.get("/")
def health_check():
    return {"status": "ok"}


@app.post("/auth/register", status_code=201)
def register(data: RegisterRequest):
    # 1. Comprobar que el usuario no existe
    existing = (
        supabase.table("users")
        .select("id")
        .eq("username", data.username)
        .limit(1)
        .execute()
    )
    if existing.data:
        raise HTTPException(status_code=409, detail="Username already exists")

    # 2. Marcar la key como usada solo si existe y no se había usado.
    #    El filtro used=false hace que dos peticiones simultáneas no puedan usar la misma key.
    claimed = (
        supabase.table("invite_keys")
        .update({"used": True})
        .eq("key_value", data.key)
        .eq("used", False)
        .execute()
    )
    if not claimed.data:
        raise HTTPException(status_code=400, detail="Invalid or used invitation key")

    # 3. Crear el usuario. Si falla, devolvemos la key para que no se pierda.
    sid = secrets.token_urlsafe(32)
    try:
        supabase.table("users").insert({
            "username": data.username,
            "password_hash": hash_password(data.password),
            "sid": sid,
            "role": "user",
        }).execute()
    except Exception:
        supabase.table("invite_keys").update({"used": False}).eq("key_value", data.key).execute()
        raise HTTPException(status_code=500, detail="Could not create user")

    return {"message": "Registered", "sid": sid, "role": "user"}


@app.post("/auth/login")
def login(data: LoginRequest):
    res = (
        supabase.table("users")
        .select("password_hash, role")
        .eq("username", data.username)
        .limit(1)
        .execute()
    )
    if not res.data or not verify_password(data.password, res.data[0]["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    user = res.data[0]
    sid = secrets.token_urlsafe(32)
    supabase.table("users").update({"sid": sid}).eq("username", data.username).execute()

    return {
        "message": "Access granted",
        "sid": sid,
        "username": data.username,
        "role": user["role"],
    }


@app.post("/admin/keys", status_code=201)
def create_keys(
    count: int = Query(default=1, ge=1, le=50),
    admin: dict = Depends(get_current_admin),
):
    keys = [secrets.token_urlsafe(16) for _ in range(count)]
    supabase.table("invite_keys").insert(
        [{"key_value": k, "used": False} for k in keys]
    ).execute()
    return {"created_by": admin["username"], "keys": keys}
