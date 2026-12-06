# CIPHER-CHAT — Educational E2EE Messenger

> **Educational Notice:** CIPHER-CHAT is an **educational prototype**, **not Signal**, and **has not been audited**. Do not use it for sensitive or production communications.

## Architecture

```mermaid
flowchart LR
  A["Browser A (X25519 + Symmetric Ratchet)"] -->|"Opaque AES-256-GCM + counter"| R["FastAPI Relay (Render)"]
  A <-->|"Multi-Tab / WebRTC P2P"| B["Browser B (X25519 + Symmetric Ratchet)"]
  R -->|"Opaque ciphertext + routing IDs"| B
```

## How to Run Locally
```powershell
# 1. JS tests
node --check hf_static\app.js hf_static\crypto_engine.js
node --test tests\crypto_engine.test.mjs

# 2. Relay tests & server
.\.venv\Scripts\python.exe tests\test_relay_server.py
.\.venv\Scripts\uvicorn.exe backend.relay_server:app --host 0.0.0.0 --port 8000
```

## What Is Verified vs. Simulated / Educational
| Component | Status | Verification / Notes |
| --- | --- | --- |
| X25519 ECDH + Symmetric Ratchet (`crypto_engine.js`) | **Verified** | `node --test tests\crypto_engine.test.mjs`: **9/9** passed (normal flow, replay rejection, out-of-order once, `MAX_SKIP=32`, tampered ciphertext, same display name, reflected message rejected, identical/all-zero key rejected, `buildRelayMessage()`). |
| FastAPI Relay (`backend/relay_server.py`) | **Verified** | `.\.venv\Scripts\python.exe tests\test_relay_server.py`: **4/4** passed (opaque ciphertext storage, strict CORS, `429` rate limiting, `X-Forwarded-For` last-trusted-hop). |
| QR Safety-Number Verification (`app.js`) | **Educational** | Renders `qrcode` canvas + manual `"MARK SAFETY NUMBER VERIFIED"` toggle; not verified in live browser UI. |
| Render Cold-Start Wake-Up (`app.js`) | **Educational** | 4-attempt retry loop with backoff; not tested against live Render cold start. |

## Limitations
- Implements X25519 ECDH + symmetric-key ratchet + `MAX_SKIP=32` replay/out-of-order handling, **without** Signal's DH ratchet step or X3DH prekey bundles.
- Keys are ephemeral in-memory `CryptoKey` objects (lost on tab close). See [THREAT_MODEL.md](THREAT_MODEL.md).
