# Architecture & Security Analysis — CIPHER-CHAT

## 1. Architecture
- **Frontend (`hf_static/`):** Static HTML/JS app using WebCrypto (`crypto_engine.js`), `BroadcastChannel` (multi-tab), WebRTC DataChannel (serverless P2P), and `fetch` polling (FastAPI relay).
- **Backend (`backend/relay_server.py`):** FastAPI + WebSocket relay storing in-memory `users`, `inboxes`, and `active_ws`.

## 2. Weak Spots & Security Issues
1. **No Forward Secrecy:** Every message wraps a fresh AES-256-GCM key with the recipient's static RSA-OAEP-2048 public key. Compromise of the long-term RSA private key decrypts all past captured ciphertexts.
2. **No Replay Protection or Ordering:** Envelopes lack sequence numbers (`counter`), sender ratchet state, or replay rejection. Re-sending an old `RelayPacket` decrypts and renders again.
3. **Weak Key Verification:** Safety numbers are text-only (`computeSafetyNumber`); there is no QR-code scan/display verification flow.
4. **Over-permissive Relay (`backend/relay_server.py`):**
   - `CORSMiddleware` uses `allow_origins=["*"]`.
   - No rate limiting on `/api/register` or `/api/send`.
   - In-memory state is lost on Render restarts, and `/api/register` overwrites existing usernames without authentication.
5. **Render Cold-Start UX:** `app.js` has no waking/loading retry loop for Render's free-tier cold start.
6. **In-Memory Ephemeral Keys:** Private keys live in JS memory (`identity.keyPair.privateKey`) and are lost on tab close/refresh.
7. **Overstated Claims:** UI and backend docstrings use `"Zero-Knowledge"` and `"proving no plaintext leaves your device"` without defining the threat model or noting that this is an educational prototype, not Signal.

## 3. Missing Tests & CI
- Zero unit tests for `crypto_engine.js` or `relay_server.py`.
- No GitHub Actions workflow for linting or tests.
