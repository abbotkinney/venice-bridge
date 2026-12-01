import os, sqlite3, secrets, hashlib, time
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH=os.getenv("DB_PATH","/tmp/venice_bridge.db")
BOOTSTRAP_KEY=os.getenv("BRIDGE_BOOTSTRAP_KEY","")
app=FastAPI(title="Venice Bridge Sandbox", version="0.2.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def db():
    c=sqlite3.connect(DB_PATH)
    c.row_factory=sqlite3.Row
    return c

def init():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS bridges(
          id TEXT PRIMARY KEY, name TEXT, token_hash TEXT, last_seen TEXT, status TEXT, metadata TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS guests(
          id TEXT PRIMARY KEY, nickname TEXT, bridge_id TEXT, created_at TEXT)""")
init()

def now(): return datetime.now(timezone.utc).isoformat()

def hash_token(t): return hashlib.sha256(t.encode()).hexdigest()

class Register(BaseModel):
    name: str = Field(min_length=1,max_length=80)
    bridge_id: str|None = None
    metadata: dict = {}

class Heartbeat(BaseModel):
    status: str = "online"
    metadata: dict = {}

class Guest(BaseModel):
    nickname: str = Field(min_length=1,max_length=40)
    bridge_id: str|None = None

@app.get("/")
def home():
    return FileResponse("static/index.html")

@app.get("/health")
def health():
    return {"ok":True,"service":"venice-bridge-sandbox","version":"0.2.0","time":now()}

@app.get("/api/portal/status")
def portal_status():
    with db() as c:
        rows=c.execute("SELECT id,name,last_seen,status FROM bridges ORDER BY last_seen DESC").fetchall()
    return {"oracle":"online","bridges":[dict(r) for r in rows],"bridge_count":len(rows)}

@app.post("/api/bridge/register")
def register(data:Register, x_bootstrap_key:str|None=Header(default=None)):
    if not BOOTSTRAP_KEY or not secrets.compare_digest(x_bootstrap_key or "",BOOTSTRAP_KEY):
        raise HTTPException(401,"Valid bootstrap key required")
    bid=data.bridge_id or "vb-"+secrets.token_hex(6)
    token="vbt_"+secrets.token_urlsafe(32)
    with db() as c:
        if c.execute("SELECT 1 FROM bridges WHERE id=?",(bid,)).fetchone():
            raise HTTPException(409,"Bridge ID already registered")
        c.execute("INSERT INTO bridges VALUES(?,?,?,?,?,?)",(bid,data.name,hash_token(token),now(),"online",json.dumps(data.metadata)))
    return {"bridge_id":bid,"bridge_token":token,"registered":True,"issued_at":now()}

def auth_bridge(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401,"Bearer bridge token required")
    token=authorization[7:]
    with db() as c:
        row=c.execute("SELECT id FROM bridges WHERE token_hash=?",(hash_token(token),)).fetchone()
    if not row: raise HTTPException(401,"Invalid or revoked token")
    return row["id"]

@app.post("/api/bridge/heartbeat")
def heartbeat(data:Heartbeat, authorization:str|None=Header(default=None)):
    bid=auth_bridge(authorization)
    with db() as c:
        c.execute("UPDATE bridges SET last_seen=?,status=?,metadata=? WHERE id=?",
                  (now(),data.status,json.dumps(data.metadata),bid))
    return {"accepted":True,"bridge_id":bid,"server_time":now()}

@app.get("/api/bridge/me")
def bridge_me(authorization:str|None=Header(default=None)):
    bid=auth_bridge(authorization)
    with db() as c:
        r=c.execute("SELECT id,name,last_seen,status,metadata FROM bridges WHERE id=?",(bid,)).fetchone()
    return dict(r)

@app.post("/api/portal/session")
def create_guest(data:Guest):
    gid="guest-"+secrets.token_hex(5)
    with db() as c:
        c.execute("INSERT INTO guests VALUES(?,?,?,?)",(gid,data.nickname,data.bridge_id,now()))
    return {"session_id":gid,"nickname":data.nickname,"created_at":now(),"mode":"sandbox"}

@app.get("/api/portal/sessions")
def list_sessions():
    with db() as c:
        rows=c.execute("SELECT id,nickname,bridge_id,created_at FROM guests ORDER BY created_at DESC LIMIT 50").fetchall()
    return {"sessions":[dict(r) for r in rows]}
