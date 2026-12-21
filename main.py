from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import sqlite3
import uuid
import hashlib
from typing import Optional

app = FastAPI()

# Permitir que la web de GitHub Pages se comunique con el servidor
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- BASE DE DATOS ---
def init_db():
    conn = sqlite3.connect("krypt.db")
    cursor = conn.cursor()
    # Tabla de usuarios: id, username, password_hash, sid
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            sid TEXT
        )
    """)
    # Tabla de Keys: key_value, is_used
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS keys (
            key_value TEXT PRIMARY KEY,
            is_used INTEGER DEFAULT 0
        )
    """)
    # Keys de prueba para que puedas entrar ahora mismo
    test_keys = ["KRYPT-FREE-2026", "KRYPT-VIP-999", "BROS-ACCESS-01"]
    for k in test_keys:
        cursor.execute("INSERT OR IGNORE INTO keys (key_value) VALUES (?)", (k,))
    
    conn.commit()
    conn.close()

init_db()

# --- MODELOS ---
class UserReg(BaseModel):
    username: str
    password: str
    key: str

class UserLogin(BaseModel):
    username: str
    password: str

# --- FUNCIONES DE SEGURIDAD ---
def hash_password(password: str):
    return hashlib.sha256(password.encode()).hexdigest()

# --- RUTAS ---

@app.get("/")
def read_root():
    return {"status": "KRYPT Backend Online"}

@app.post("/auth/register")
async def register(user: UserReg):
    conn = sqlite3.connect("krypt.db")
    cursor = conn.cursor()
    
    # 1. Validar Key
    cursor.execute("SELECT is_used FROM keys WHERE key_value = ?", (user.key,))
    result = cursor.fetchone()
    
    if result is None:
        conn.close()
        raise HTTPException(status_code=400, detail="Key inválida")
    if result[0] == 1:
        conn.close()
        raise HTTPException(status_code=400, detail="Esta key ya ha sido utilizada")
    
    # 2. Crear Usuario
    try:
        sid = str(uuid.uuid4()).upper()[:12] 
        hashed = hash_password(user.password)
        cursor.execute("INSERT INTO users (username, password, sid) VALUES (?, ?, ?)", 
                       (user.username, hashed, sid))
        
        # 3. Marcar Key como usada
        cursor.execute("UPDATE keys SET is_used = 1 WHERE key_value = ?", (user.key,))
        
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="El usuario ya existe")
    finally:
        conn.close()
        
    return {"message": "Usuario registrado", "sid": sid}

@app.post("/auth/login")
async def login(user: UserLogin):
    conn = sqlite3.connect("krypt.db")
    cursor = conn.cursor()
    
    hashed = hash_password(user.password)
    cursor.execute("SELECT sid FROM users WHERE username = ? AND password = ?", 
                   (user.username, hashed))
    result = cursor.fetchone()
    conn.close()
    
    if result is None:
        raise HTTPException(status_code=401, detail="Credenciales incorrectas")
        
    return {"message": "Acceso concedido", "sid": result[0]}

@app.get("/payload/{sid}")
async def get_payload(sid: str):
    conn = sqlite3.connect("krypt.db")
    cursor = conn.cursor()
    cursor.execute("SELECT username FROM users WHERE sid = ?", (sid,))
    user = cursor.fetchone()
    conn.close()
    
    if user is None:
        raise HTTPException(status_code=403, detail="SID inválido o expirado")
        
    return {"payload_url": "https://tu-almacenamiento.com/payload.bin", "status": "authenticated"}
