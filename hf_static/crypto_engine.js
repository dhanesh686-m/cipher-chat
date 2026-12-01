/* CIPHER-CHAT WebCrypto Engine: RSA-OAEP-2048 + AES-256-GCM + Safety Fingerprints */

const b64Encode = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64Decode = (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));

export async function generateIdentity() {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const fpHash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify(publicJwk))
  );
  const fingerprint = Array.from(new Uint8Array(fpHash))
    .slice(0, 8)
    .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
    .join(":");
  return { keyPair, publicJwk, fingerprint };
}

export async function importRecipientPublicKey(jwk) {
  return crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );
}

export async function computeSafetyNumber(fpA, fpB) {
  const sorted = [fpA, fpB].sort().join("|");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sorted));
  return Array.from(new Uint8Array(digest))
    .slice(0, 10)
    .map((b) => b.toString(10).padStart(3, "0").slice(-2))
    .join("-");
}

export async function encryptEnvelope(plaintext, recipientPublicKey) {
  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    encoded
  );
  const rawAes = await crypto.subtle.exportKey("raw", aesKey);
  const encryptedKey = await crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    recipientPublicKey,
    rawAes
  );
  return {
    encrypted_key: b64Encode(encryptedKey),
    iv: b64Encode(iv),
    ciphertext: b64Encode(ciphertext),
  };
}

export async function decryptEnvelope(envelope, myPrivateKey) {
  const rawAes = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    myPrivateKey,
    b64Decode(envelope.encrypted_key)
  );
  const aesKey = await crypto.subtle.importKey(
    "raw",
    rawAes,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64Decode(envelope.iv) },
    aesKey,
    b64Decode(envelope.ciphertext)
  );
  return new TextDecoder().decode(plainBuf);
}
