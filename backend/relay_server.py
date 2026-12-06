"""
CIPHER-CHAT — Educational E2EE Relay Server (FastAPI + WebSocket).
Stores ONLY public X25519 keys and relays opaque AES-256-GCM ciphertexts + routing IDs.
Never sees private keys or plaintext messages.
"""
import os
import time
from collections import defaultdict, deque
from typing import Dict, List
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv(
        "ALLOWED_ORIGIN",
        "https://dhanesh686-m-cipher-chat.static.hf.space,http://localhost:8000",
    ).split(",")
    if o.strip() and o.strip() != "*"
]
RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX", "30"))
RATE_LIMIT_WINDOW_S = float(os.getenv("RATE_LIMIT_WINDOW_S", "10.0"))
TRUSTED_PROXIES = int(os.getenv("TRUSTED_PROXIES", "1"))

app = FastAPI(title="CIPHER-CHAT Educational E2EE Relay", version="3.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

# {username: {"public_key_jwk": dict, "fingerprint": str, "joined_at": float}}
users: Dict[str, dict] = {}
inboxes: Dict[str, List[dict]] = {}
active_ws: Dict[str, WebSocket] = {}
_rate_buckets: Dict[str, deque] = defaultdict(deque)


def check_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    q = _rate_buckets[client_ip]
    while q and now - q[0] > RATE_LIMIT_WINDOW_S:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    q.append(now)


class RegisterReq(BaseModel):
    username: str
    public_key_jwk: dict
    fingerprint: str


class RelayPacket(BaseModel):
    sender: str
    recipient: str
    counter: int
    iv: str
    ciphertext: str
    ttl_seconds: int = 0
    kind: str = "text"


@app.get("/health")
def health():
    return {"status": "ok", "service": "cipher-chat-relay", "online_users": len(users)}


def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if len(parts) >= TRUSTED_PROXIES:
            return parts[-TRUSTED_PROXIES]
    return request.client.host if request.client else "unknown"


@app.post("/api/register")
def register(req: RegisterReq, request: Request):
    check_rate_limit(get_client_ip(request))
    uname = req.username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="Username required")
    jwk = req.public_key_jwk
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "X25519" or not jwk.get("x"):
        raise HTTPException(status_code=400, detail="Valid X25519 JWK (kty=OKP, crv=X25519, x) required")
    users[uname] = {
        "username": uname,
        "public_key_jwk": jwk,
        "fingerprint": req.fingerprint,
        "joined_at": time.time(),
    }
    inboxes.setdefault(uname, [])
    return {"status": "registered", "username": uname, "users": list(users.values())}


@app.get("/api/users")
def list_users():
    return {"users": list(users.values())}


@app.post("/api/send")
async def send_packet(pkt: RelayPacket, request: Request):
    check_rate_limit(get_client_ip(request))
    if pkt.recipient not in users:
        raise HTTPException(status_code=404, detail="Recipient not registered")
    envelope = pkt.model_dump()
    envelope["ts"] = time.time()
    inboxes.setdefault(pkt.recipient, []).append(envelope)
    ws = active_ws.get(pkt.recipient)
    if ws:
        try:
            await ws.send_json({"type": "packet", "packet": envelope})
        except Exception:
            active_ws.pop(pkt.recipient, None)
    return {"relayed": True, "recipient": pkt.recipient, "ciphertext_bytes": len(pkt.ciphertext)}


@app.get("/api/inbox/{username}")
def pop_inbox(username: str):
    msgs = inboxes.pop(username, [])
    return {"messages": msgs}


@app.websocket("/ws/{username}")
async def ws_endpoint(websocket: WebSocket, username: str):
    await websocket.accept()
    active_ws[username] = websocket
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_ws.pop(username, None)
