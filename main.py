from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import sqlite3
import secrets
import hashlib
from typing import Optional, List
from contextlib import asynccontextmanager

# --- CONFIGURACIÓN GLOBAL ---
DB_PATH = "krypt.db"
# Cambia esto cuando subas el binario cifrado
DEFAULT_PAYLOAD_URL = "https://tu-almacenamiento.com/payload.bin"

# --- CICLO DE VIDA DE LA APP ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Inicialización de DB al arrancar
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
            # Keys de prueba
            test_keys = ["KRYPT-FREE-2026", "KRYPT-VIP-999", "BROS-ACCESS-01"]
            for k in test_keys:
                cursor.execute("INSERT OR IGNORE INTO keys (key_value) VALUES (?)", (k,))
            conn.commit()
        print("Database initialized successfully.")
    except Exception as e:
        print(f"CRITICAL ERROR initializing DB: {e}")
    yield

app = FastAPI(lifespan=lifespan)

# --- MIDDLEWARE (FIX HOST/CORS) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # Permite cualquier host (GitHub Pages -> Railway)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- DEPENDENCIAS DB ---
def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row 
    try:
        yield conn
    finally:
        conn.close()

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
        raise HTTPException(status_code=401, detail="SID header missing")
    
    cursor = db.cursor()
    cursor.execute("SELECT role FROM users WHERE sid = ?", (sid,))
    user = cursor.fetchone()
    
    if user is None or user['role'] != 'admin':
        raise HTTPException(status_code=403, detail="Forbidden: Admin role required")
    return user

# --- RUTAS PÚBLICAS ---

@app.get("/")
def read_root():
    return {"status": "KRYPT Backend Online", "version": "2.2.0", "host": "Operational"}

@app.post("/auth/register")
async def register(user: UserReg, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT is_used FROM keys WHERE key_value = ?", (user.key,))
    result = cursor.fetchone()
    
    if result is None:
        raise HTTPException(status_code=400, detail="Invalid Key")
    if result['is_used'] == 1:
        raise HTTPException(status_code=400, detail="Key already used")
    
    try:
        sid = secrets.token_urlsafe(16).upper()
        hashed = hash_password(user.password)
        cursor.execute("INSERT INTO users (username, password, sid, role) VALUES (?, ?, ?, 'user')", 
                       (user.username, hashed, sid))
        cursor.execute("UPDATE keys SET is_used = 1 WHERE key_value = ?", (user.key,))
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username already exists")
        
    return {"message": "User registered", "sid": sid}

@app.post("/auth/login")
async def login(user: UserLogin, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    hashed = hash_password(user.password)
    cursor.execute("SELECT sid, role FROM users WHERE username = ? AND password = ?", 
                   (user.username, hashed))
    result = cursor.fetchone()
    
    if result is None:
        raise HTTPException(status_code=401, detail="Invalid credentials")
        
    return {
        "message": "Access granted", 
        "sid": result['sid'], 
        "role": result['role']
    }

@app.get("/payload/{sid}")
async def get_payload(sid: str, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT username FROM users WHERE sid = ?", (sid,))
    user = cursor.fetchone()
    
    if user is None:
        raise HTTPException(status_code=403, detail="Invalid or expired SID")
        
    return {
        "payload_url": DEFAULT_PAYLOAD_URL, 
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
        return {"message": "Admin created successfully", "sid": sid}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="User already exists")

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

@app.get("/debug/create_admin_now")
async def debug_admin(db: sqlite3.Connection = Depends(get_db)):
    try:
        username = "Notme8"
        cursor = db.cursor()
        cursor.execute("SELECT sid FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        
        if user:
            return {"message": "Admin already existed", "sid": user['sid']}
        
        password = "Farola232000"
        hashed = hash_password(password)
        sid = secrets.token_urlsafe(16).upper()
        cursor.execute("INSERT INTO users (username, password, sid, role) VALUES (?, ?, ?, 'admin')", 
                       (username, hashed, sid))
        db.commit()
        return {"message": "Debug admin created", "sid": sid}
    except Exception as e:
        return {"error": f"Internal error: {str(e)}"}
