"""
CIPHER-CHAT — Zero-Knowledge E2EE Relay Server (FastAPI + WebSocket).
Stores ONLY public keys and relays opaque RSA-OAEP + AES-256-GCM ciphertexts.
Never sees private keys or plaintext messages.
"""
import time
from typing import Dict, List
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="CIPHER-CHAT Zero-Knowledge Relay", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# {username: {"public_key_jwk": dict, "fingerprint": str, "joined_at": float}}
users: Dict[str, dict] = {}
inboxes: Dict[str, List[dict]] = {}
active_ws: Dict[str, WebSocket] = {}


class RegisterReq(BaseModel):
    username: str
    public_key_jwk: dict
    fingerprint: str


class RelayPacket(BaseModel):
    sender: str
    recipient: str
    encrypted_key: str
    iv: str
    ciphertext: str
    ttl_seconds: int = 0
    kind: str = "text"


@app.get("/health")
def health():
    return {"status": "ok", "service": "cipher-chat-relay", "online_users": len(users)}


@app.post("/api/register")
def register(req: RegisterReq):
    uname = req.username.strip()
    if not uname:
        raise HTTPException(status_code=400, detail="Username required")
    if not req.public_key_jwk.get("n") or not req.public_key_jwk.get("e"):
        raise HTTPException(status_code=400, detail="Valid RSA JWK (n, e) required")
    users[uname] = {
        "username": uname,
        "public_key_jwk": req.public_key_jwk,
        "fingerprint": req.fingerprint,
        "joined_at": time.time(),
    }
    inboxes.setdefault(uname, [])
    return {"status": "registered", "username": uname, "users": list(users.values())}


@app.get("/api/users")
def list_users():
    return {"users": list(users.values())}


@app.post("/api/send")
async def send_packet(pkt: RelayPacket):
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
