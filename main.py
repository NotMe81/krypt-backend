from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import sqlite3
import secrets
import hashlib
from typing import Optional, List

app = FastAPI()

# --- MIDDLEWARE ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- CONFIGURACIÓN DB ---
DB_PATH = "krypt.db"

def get_db():
    # check_same_thread=False es vital para que FastAPI no crashee con SQLite
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row 
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    try:
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE,
                    password TEXT,
                    sid TEXT UNIQUE,
                    role TEXT DEFAULT 'user'
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS keys (
                    key_value TEXT PRIMARY KEY,
                    is_used INTEGER DEFAULT 0
                )
            """)
            test_keys = ["KRYPT-FREE-2026", "KRYPT-VIP-999", "BROS-ACCESS-01"]
            for k in test_keys:
                cursor.execute("INSERT OR IGNORE INTO keys (key_value) VALUES (?)", (k,))
            conn.commit()
    except Exception as e:
        print(f"Error inicializando DB: {e}")

init_db()

# --- MODELOS ---
class UserReg(BaseModel):
    username: str
    password: str
    key: str

class UserLogin(BaseModel):
    username: str
    password: str

class AdminSetup(BaseModel):
    username: str
    password: str

# --- UTILIDADES ---
def hash_password(password: str):
    return hashlib.sha256(password.encode()).hexdigest()

async def get_admin_user(sid: str = Header(None), db: sqlite3.Connection = Depends(get_db)):
    if not sid:
        raise HTTPException(status_code=401, detail="Falta el SID en el header")
    
    cursor = db.cursor()
    cursor.execute("SELECT role FROM users WHERE sid = ?", (sid,))
    user = cursor.fetchone()
    
    if user is None or user['role'] != 'admin':
        raise HTTPException(status_code=403, detail="Acceso denegado: Se requiere rol Admin")
    return user

# --- RUTAS PÚBLICAS ---

@app.get("/")
def read_root():
    return {"status": "KRYPT Backend Online", "version": "2.1.3"}

@app.post("/auth/register")
async def register(user: UserReg, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT is_used FROM keys WHERE key_value = ?", (user.key,))
    result = cursor.fetchone()
    
    if result is None:
        raise HTTPException(status_code=400, detail="Key inválida")
    if result['is_used'] == 1:
        raise HTTPException(status_code=400, detail="Esta key ya ha sido utilizada")
    
    try:
        sid = secrets.token_urlsafe(16).upper()
        hashed = hash_password(user.password)
        cursor.execute("INSERT INTO users (username, password, sid, role) VALUES (?, ?, ?, 'user')", 
                       (user.username, hashed, sid))
        cursor.execute("UPDATE keys SET is_used = 1 WHERE key_value = ?", (user.key,))
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="El usuario ya existe")
        
    return {"message": "Usuario registrado", "sid": sid}

@app.post("/auth/login")
async def login(user: UserLogin, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    hashed = hash_password(user.password)
    cursor.execute("SELECT sid, role FROM users WHERE username = ? AND password = ?", 
                   (user.username, hashed))
    result = cursor.fetchone()
    
    if result is None:
        raise HTTPException(status_code=401, detail="Credenciales incorrectas")
        
    return {
        "message": "Acceso concedido", 
        "sid": result['sid'], 
        "role": result['role']
    }

@app.get("/payload/{sid}")
async def get_payload(sid: str, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT username FROM users WHERE sid = ?", (sid,))
    user = cursor.fetchone()
    
    if user is None:
        raise HTTPException(status_code=403, detail="SID inválido o expirado")
        
    return {
        "payload_url": "https://tu-almacenamiento.com/payload.bin", 
        "status": "authenticated",
        "user": user['username']
    }

# --- RUTAS DE ADMINISTRADOR ---

@app.post("/admin/setup_first_admin")
async def setup_first_admin(admin_data: AdminSetup, db: sqlite3.Connection = Depends(get_db)):
    try:
        hashed = hash_password(admin_data.password)
        sid = secrets.token_urlsafe(16).upper()
        cursor = db.cursor()
        cursor.execute("INSERT INTO users (username, password, sid, role) VALUES (?, ?, ?, 'admin')", 
                       (admin_data.username, hashed, sid))
        db.commit()
        return {"message": "Admin creado exitosamente", "sid": sid}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="El usuario ya existe")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error interno: {str(e)}")

@app.post("/admin/generate_key")
async def generate_key(admin=Depends(get_admin_user), db: sqlite3.Connection = Depends(get_db)):
    new_key = f"KRYPT-{secrets.token_hex(8).upper()}"
    cursor = db.cursor()
    cursor.execute("INSERT INTO keys (key_value) VALUES (?)", (new_key,))
    db.commit()
    return {"key": new_key}

@app.get("/admin/users")
async def list_users(admin=Depends(get_admin_user), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT id, username, role, sid FROM users")
    users = cursor.fetchall()
    return [dict(user) for user in users]

# --- RUTA DE EMERGENCIA (BORRAR DESPUÉS DE USAR) ---
@app.get("/debug/create_admin_now")
async def debug_admin(db: sqlite3.Connection = Depends(get_db)):
    try:
        username = "Notme8"
        cursor = db.cursor()
        # Verificamos si el usuario ya existe para evitar el UNIQUE constraint error
        cursor.execute("SELECT sid FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        
        if user:
            return {"message": "El admin ya existía, recuperando SID", "sid": user['sid']}
        
        # Si no existe, lo creamos desde cero
        password = "Farola232000"
        hashed = hash_password(password)
        sid = secrets.token_urlsafe(16).upper()
        cursor.execute("INSERT INTO users (username, password, sid, role) VALUES (?, ?, ?, 'admin')", 
                       (username, hashed, sid))
        db.commit()
        return {"message": "Admin creado exitosamente por debug", "sid": sid}
    except Exception as e:
        return {"error": f"Error inesperado: {str(e)}"}
