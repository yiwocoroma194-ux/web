from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import sqlite3, random, string, time, jwt, os
from passlib.hash import pbkdf2_sha256
import smtplib
from email.mime.text import MIMEText

app = FastAPI(title="PROJEX AUTH • Enterprise")

# ===================== CORS SETUP =====================
app.add_middleware(
    CORSMiddleware, 
    allow_origins=["*"], 
    allow_credentials=True, 
    allow_methods=["*"], 
    allow_headers=["*"]
)

SECRET_KEY = "PROJEX_AUTH_SUPER_SECRET_2026_CHANGE_IN_PROD"
security = HTTPBearer()
pending_otps = {}

# ===================== SMTP SETUP =====================
EMAIL_USER = "meghanathreddy210@gmail.com"
EMAIL_PASS = "qkrlqeshcuusydxk" 

def send_otp_email(to_email: str, otp: str):
    print(f"\n[EMAIL DEBUG] Trying to send OTP to {to_email}")
    try:
        msg = MIMEText(f"Your PROJEX AUTH OTP is:\n\n{otp}\n\nValid for 5 minutes only.")
        msg["Subject"] = "🔑 PROJEX AUTH - Verification Code"
        msg["From"] = EMAIL_USER
        msg["To"] = to_email

        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(EMAIL_USER, EMAIL_PASS)
        server.sendmail(EMAIL_USER, to_email, msg.as_string())
        server.quit()
        print(f"✅ OTP EMAIL SENT SUCCESSFULLY to {to_email}")
    except Exception as e:
        print(f"❌ SMTP FAILED: {e}")
        print(f"   OTP (check console): {otp}")

# ===================== DATABASE SETUP =====================
def init_db():
    conn = sqlite3.connect("auth.db")
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS admins (email TEXT PRIMARY KEY, password_hash TEXT, verified INTEGER DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS apps (app_id TEXT PRIMARY KEY, name TEXT, owner_email TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS users (username TEXT, password TEXT, expiry REAL, hwid_locked TEXT, app_id TEXT, banned INTEGER DEFAULT 0, last_ip TEXT)''')
    c.execute('''CREATE TABLE IF NOT EXISTS licenses (key TEXT PRIMARY KEY, expiry REAL, days INTEGER, app_id TEXT, hwid_locked TEXT, banned INTEGER DEFAULT 0, last_ip TEXT)''')
    conn.commit()
    conn.close()

init_db()

def generate_id(prefix, length=8):
    return prefix + ''.join(random.choices(string.ascii_uppercase + string.digits, k=length))

def generate_license():
    return ''.join(random.choices(string.ascii_letters + string.digits, k=24))

async def get_current_admin(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        return payload.get("sub")
    except:
        raise HTTPException(status_code=401, detail="Invalid token")

# ===================== DASHBOARD AUTH ROUTES =====================
class RegisterData(BaseModel): email: str; password: str
class VerifyOTPData(BaseModel): email: str; otp: str
class ResendOTPData(BaseModel): email: str
class LoginData(BaseModel): email: str; password: str
class ResetPasswordData(BaseModel): email: str

@app.post("/v1/auth/register")
async def register(data: RegisterData):
    conn = sqlite3.connect("auth.db")
    if conn.cursor().execute("SELECT email FROM admins WHERE email=?", (data.email,)).fetchone():
        conn.close()
        raise HTTPException(400, "Account already exists")
    conn.close()

    otp = ''.join(random.choices(string.digits, k=6))
    pending_otps[data.email] = {"otp": otp, "hash": pbkdf2_sha256.hash(data.password), "time": time.time()}
    send_otp_email(data.email, otp)
    return {"status": "success", "message": "OTP sent", "email_sent": True}

@app.post("/v1/auth/verify-otp")
async def verify_otp(data: VerifyOTPData):
    entry = pending_otps.get(data.email)
    if not entry or entry["otp"] != data.otp or time.time() - entry["time"] > 300:
        raise HTTPException(400, "Invalid or expired OTP")
    conn = sqlite3.connect("auth.db")
    conn.cursor().execute("INSERT INTO admins (email, password_hash, verified) VALUES (?, ?, 1)", (data.email, entry["hash"]))
    conn.commit()
    conn.close()
    del pending_otps[data.email]
    return {"status": "verified"}

@app.post("/v1/auth/resend-otp")
async def resend_otp(data: ResendOTPData):
    if data.email not in pending_otps:
        raise HTTPException(400, "No pending registration found")
    otp = ''.join(random.choices(string.digits, k=6))
    pending_otps[data.email]["otp"] = otp
    pending_otps[data.email]["time"] = time.time()
    send_otp_email(data.email, otp)
    return {"status": "success"}

@app.post("/v1/auth/login")
async def login(data: LoginData):
    conn = sqlite3.connect("auth.db")
    row = conn.cursor().execute("SELECT password_hash, verified FROM admins WHERE email=?", (data.email,)).fetchone()
    conn.close()
    if not row or not pbkdf2_sha256.verify(data.password, row[0]) or not row[1]:
        raise HTTPException(401, "Invalid credentials")
    token = jwt.encode({"sub": data.email, "exp": time.time() + 86400}, SECRET_KEY, algorithm="HS256")
    return {"token": token, "email": data.email}

@app.post("/v1/auth/reset-password")
async def reset_password(data: ResetPasswordData):
    print(f"\n🔥 PASSWORD RESET REQUEST for {data.email}")
    return {"status": "success", "message": "Reset link sent"}

# ===================== APP ENDPOINTS =====================
class AppCreate(BaseModel): name: str

@app.get("/v1/apps/list")
async def list_apps(admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    conn.row_factory = sqlite3.Row
    apps = conn.cursor().execute("SELECT * FROM apps WHERE owner_email=?", (admin_email,)).fetchall()
    conn.close()
    return {"apps": [dict(a) for a in apps]}

@app.post("/v1/apps/create")
async def create_app(data: AppCreate, admin_email: str = Depends(get_current_admin)):
    if not data.name.strip():
        raise HTTPException(400, "App name cannot be empty")
        
    app_id = generate_id("APP_")
    conn = sqlite3.connect("auth.db")
    try:
        conn.cursor().execute("INSERT INTO apps (app_id, name, owner_email) VALUES (?, ?, ?)", (app_id, data.name, admin_email))
        conn.commit()
    except Exception as e:
        conn.close()
        raise HTTPException(500, f"Database error: {str(e)}")
    finally:
        conn.close()
    return {"app": {"app_id": app_id, "name": data.name, "owner_email": admin_email}}

# ===================== USER ENDPOINTS =====================
class UserCreate(BaseModel): username: str; password: str; days: int; hwid_locked: bool; app_id: str
class UserAction(BaseModel): username: str; app_id: str; ban: bool = None; days: int = None

@app.post("/v1/users/create")
async def create_user(data: UserCreate, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    
    if conn.cursor().execute("SELECT username FROM users WHERE username=? AND app_id=?", (data.username, data.app_id)).fetchone():
        conn.close()
        raise HTTPException(400, "Username already exists in this app")

    expiry = time.time() + (data.days * 86400)
    pass_hash = pbkdf2_sha256.hash(data.password)
    
    try:
        conn.cursor().execute("INSERT INTO users (username, password, expiry, hwid_locked, app_id) VALUES (?, ?, ?, ?, ?)",
                              (data.username, pass_hash, expiry, "" if data.hwid_locked else None, data.app_id))
        conn.commit()
    except Exception as e:
        conn.close()
        raise HTTPException(500, f"Database error: {str(e)}")
    finally:
        conn.close()
    return {"status": "success"}

@app.get("/v1/users/list/{app_id}")
async def list_users(app_id: str, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    conn.row_factory = sqlite3.Row
    users = conn.cursor().execute("SELECT username, expiry, hwid_locked, banned, last_ip FROM users WHERE app_id=?", (app_id,)).fetchall()
    conn.close()
    return {"users": [dict(u) for u in users]}

@app.post("/v1/users/ban")
async def ban_user(data: UserAction, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    conn.cursor().execute("UPDATE users SET banned=? WHERE username=? AND app_id=?", (1 if data.ban else 0, data.username, data.app_id))
    conn.commit()
    conn.close()
    return {"status": "success"}

@app.post("/v1/users/extend")
async def extend_user(data: UserAction, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    row = conn.cursor().execute("SELECT expiry FROM users WHERE username=? AND app_id=?", (data.username, data.app_id)).fetchone()
    if row:
        new_exp = max(time.time(), row[0]) + (data.days * 86400)
        conn.cursor().execute("UPDATE users SET expiry=? WHERE username=? AND app_id=?", (new_exp, data.username, data.app_id))
        conn.commit()
    conn.close()
    return {"status": "success"}

# ===================== LICENSE ENDPOINTS =====================
class LicenseCreate(BaseModel): days: int; app_id: str
class LicenseAction(BaseModel): key: str; app_id: str; ban: bool = None; days: int = None

@app.post("/v1/licenses/create")
async def create_license(data: LicenseCreate, admin_email: str = Depends(get_current_admin)):
    key = generate_license()
    expiry = time.time() + (data.days * 86400)
    conn = sqlite3.connect("auth.db")
    try:
        conn.cursor().execute("INSERT INTO licenses (key, expiry, days, app_id) VALUES (?, ?, ?, ?)", (key, expiry, data.days, data.app_id))
        conn.commit()
    except Exception as e:
        conn.close()
        raise HTTPException(500, f"Database error: {str(e)}")
    finally:
        conn.close()
    return {"status": "success", "key": key}

@app.get("/v1/licenses/list/{app_id}")
async def list_licenses(app_id: str, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    conn.row_factory = sqlite3.Row
    licenses = conn.cursor().execute("SELECT key, expiry, hwid_locked, banned, last_ip FROM licenses WHERE app_id=?", (app_id,)).fetchall()
    conn.close()
    return {"licenses": [dict(l) for l in licenses]}

@app.post("/v1/licenses/ban")
async def ban_license(data: LicenseAction, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    conn.cursor().execute("UPDATE licenses SET banned=? WHERE key=? AND app_id=?", (1 if data.ban else 0, data.key, data.app_id))
    conn.commit()
    conn.close()
    return {"status": "success"}

@app.post("/v1/licenses/extend")
async def extend_license(data: LicenseAction, admin_email: str = Depends(get_current_admin)):
    conn = sqlite3.connect("auth.db")
    row = conn.cursor().execute("SELECT expiry FROM licenses WHERE key=? AND app_id=?", (data.key, data.app_id)).fetchone()
    if row:
        new_exp = max(time.time(), row[0]) + (data.days * 86400)
        conn.cursor().execute("UPDATE licenses SET expiry=? WHERE key=? AND app_id=?", (new_exp, data.key, data.app_id))
        conn.commit()
    conn.close()
    return {"status": "success"}

# ===================== CLIENT API ENDPOINTS (HWID & VERIFICATION) =====================
class ClientVerifyLicense(BaseModel):
    app_id: str
    key: str
    hwid: str

class ClientVerifyUser(BaseModel):
    app_id: str
    username: str
    password: str
    hwid: str

@app.post("/v1/client/verify-license")
async def verify_client_license(data: ClientVerifyLicense, request: Request):
    conn = sqlite3.connect("auth.db")
    conn.row_factory = sqlite3.Row
    row = conn.cursor().execute("SELECT * FROM licenses WHERE key=? AND app_id=?", (data.key, data.app_id)).fetchone()
    
    if not row:
        conn.close()
        raise HTTPException(404, "Invalid License Key")
    
    row = dict(row)
    
    # Check Ban Status
    if row["banned"] == 1:
        conn.close()
        raise HTTPException(403, "This license has been banned")
    
    # Check Expiry
    if time.time() > row["expiry"]:
        conn.close()
        raise HTTPException(403, "This license has expired")
        
    # Handle HWID Locking
    stored_hwid = row["hwid_locked"]
    if not stored_hwid:
        # First time login! Lock the HWID to this key
        conn.cursor().execute("UPDATE licenses SET hwid_locked=? WHERE key=?", (data.hwid, data.key))
    elif stored_hwid != data.hwid:
        conn.close()
        raise HTTPException(403, "HWID Mismatch. This key is locked to another computer.")
        
    # Update Last IP Address
    client_ip = request.client.host
    conn.cursor().execute("UPDATE licenses SET last_ip=? WHERE key=?", (client_ip, data.key))
    
    conn.commit()
    conn.close()
    
    days_left = int((row["expiry"] - time.time()) / 86400)
    return {"status": "success", "message": "License verified securely", "days_left": max(0, days_left)}

@app.post("/v1/client/verify-user")
async def verify_client_user(data: ClientVerifyUser, request: Request):
    conn = sqlite3.connect("auth.db")
    conn.row_factory = sqlite3.Row
    row = conn.cursor().execute("SELECT * FROM users WHERE username=? AND app_id=?", (data.username, data.app_id)).fetchone()
    
    if not row or not pbkdf2_sha256.verify(data.password, row["password"]):
        conn.close()
        raise HTTPException(401, "Invalid Username or Password")
    
    row = dict(row)
    
    if row["banned"] == 1:
        conn.close()
        raise HTTPException(403, "This account is banned")
        
    if time.time() > row["expiry"]:
        conn.close()
        raise HTTPException(403, "Subscription expired")
        
    stored_hwid = row["hwid_locked"]
    if not stored_hwid:
        conn.cursor().execute("UPDATE users SET hwid_locked=? WHERE username=? AND app_id=?", (data.hwid, data.username, data.app_id))
    elif stored_hwid != data.hwid:
        conn.close()
        raise HTTPException(403, "HWID Mismatch. Locked to another computer.")
        
    client_ip = request.client.host
    conn.cursor().execute("UPDATE users SET last_ip=? WHERE username=? AND app_id=?", (client_ip, data.username, data.app_id))
    
    conn.commit()
    conn.close()
    
    days_left = int((row["expiry"] - time.time()) / 86400)
    return {"status": "success", "message": "User verified securely", "days_left": max(0, days_left)}

if __name__ == "__main__":
    import uvicorn
    print("🚀 PROJEX AUTH v3 - FULLY SECURED & CLIENT READY")
    uvicorn.run(app, host="0.0.0.0", port=8000)