# Threat Model — CIPHER-CHAT (Educational E2EE Prototype)

## 1. Scope & Definitions
In this repository, **"ciphertext-only relay"** means the FastAPI server (`backend/relay_server.py`) receives and stores only `sender`, `recipient`, `counter`, `iv`, and `ciphertext` (plus public X25519 JWKs), never plaintext or private keys. This is an **educational prototype, not Signal, and has not been audited**.

## 2. Key & IV Hygiene
- **Ephemeral X25519 keypair:** Generated fresh in memory (`generateIdentity()`), never persisted to `localStorage`, `sessionStorage`, or `IndexedDB`; `exportKey` is called only on `publicKey`. All private keys and ratchet states are lost on tab close or refresh.
- **AES-GCM IVs:** Each message uses 12 random bytes from `crypto.getRandomValues(new Uint8Array(12))`, never derived from the counter alone.
- **HKDF Salt:** `hkdfRootKey` uses an all-zero 32-byte salt (`new Uint8Array(32)`) with both raw X25519 public keys bound into `info`.

## 3. What Is Protected
- **Message confidentiality & integrity:** AES-256-GCM with per-message keys derived from an HMAC-SHA-256 symmetric ratchet, bound to `sender|recipient|counter` via AAD.
- **Forward secrecy (limited):** Forward secrecy holds **only within a session and only for chain keys already deleted**.
- **Replay & out-of-order:** Monotonic `counter` + bounded `skippedKeys` cache (`MAX_SKIP = 32`) rejects replays and excessive skips.
- **Relay abuse:** Strict CORS (`ALLOWED_ORIGIN`) and per-IP sliding-window rate limiting (`429`) using the last `TRUSTED_PROXIES=1` `X-Forwarded-For` entry.
- **Strict CSP:** `script-src 'self'` with vendored `qrcode.min.js` and compiled `tailwind.css` (no runtime third-party scripts).

## 4. What Is NOT Protected
- **Key theft:** Theft of the in-memory X25519 private key or root secret lets an attacker recompute all chain keys from message 0.
- **No post-compromise security:** There is no DH ratchet step; compromise of a session's chain key exposes future messages in that session.
- **Skipped-message keys:** Up to `MAX_SKIP = 32` skipped-message keys stay in memory until used.
- **MITM by relay:** The relay can swap public keys; the safety-number check is the only defense.
- **No X3DH / Prekey Bundles, No Metadata Privacy, No Username Auth, No XSS Protection.**
