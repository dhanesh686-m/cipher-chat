# Threat Model — CIPHER-CHAT (Educational E2EE Prototype)

## 1. Scope & Definitions
In this repository, **"ciphertext-only relay"** means the FastAPI server (`backend/relay_server.py`) receives and stores only `sender`, `recipient`, `counter`, `iv`, and `ciphertext` (plus public X25519 JWKs), never plaintext or private keys. This is an **educational prototype, not Signal, and has not been audited**.

## 2. Browser Key Storage & Lifecycle
- **Where private keys live:** Ephemeral X25519 `CryptoKey` objects are held **in JavaScript memory only** (`identity.keyPair.privateKey` in `hf_static/app.js`).
- **Persistence:** Keys are **not** written to `localStorage`, `sessionStorage`, or `IndexedDB`.
- **On tab close / refresh:** All private keys and ratchet states are immediately lost; reconnecting generates a fresh X25519 identity.

## 3. What Is Protected
- **Message confidentiality & integrity:** AES-256-GCM with per-message keys derived from an HMAC-SHA-256 symmetric ratchet, bound to `sender|recipient|counter` via AAD.
- **Forward secrecy (within a session):** Compromising the current symmetric chain key does not reveal past message keys (HMAC one-way step).
- **Replay & out-of-order:** Monotonic `counter` + bounded `skippedKeys` cache (`MAX_SKIP = 32`) rejects replays and excessive skips.
- **Relay abuse:** Strict CORS (`ALLOWED_ORIGIN`) and per-IP sliding-window rate limiting (`429`).

## 4. What Is NOT Protected
- **No DH Ratchet Step / Break-in Recovery:** Unlike Signal's full Double Ratchet, there is no per-turn ephemeral DH ratchet step; compromise of a session's root/chain key exposes future messages in that session.
- **No X3DH / Prekey Bundles:** Both peers must be online to exchange X25519 public keys.
- **No Metadata Privacy:** The relay sees `sender`, `recipient`, timestamps, and message sizes.
- **No Username Authentication:** `/api/register` does not authenticate handle ownership.
- **XSS / Compromised Browser:** Malicious scripts in the origin can read in-memory keys.
