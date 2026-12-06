/* CIPHER-CHAT WebCrypto Engine: X25519 ECDH + HKDF-SHA256 + Symmetric Ratchet + AES-256-GCM */

const b64Encode = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64Decode = (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0));

export const MAX_SKIP = 32;

export async function generateIdentity() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "X25519" },
    true,
    ["deriveBits"]
  );
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const fpHash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify({ kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x }))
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
    { name: "X25519" },
    false,
    []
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

async function hkdfRootKey(sharedBits, infoStr) {
  const ikm = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(32),
      info: new TextEncoder().encode(infoStr),
    },
    ikm,
    256
  );
  return new Uint8Array(bits);
}

async function hmacStep(chainKeyBytes, labelByte) {
  const key = await crypto.subtle.importKey(
    "raw",
    chainKeyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new Uint8Array([labelByte]));
  return new Uint8Array(sig);
}

export async function createRatchetSession(myPrivateKey, peerPublicKey, myName, peerName) {
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: peerPublicKey },
    myPrivateKey,
    256
  );
  const [first, second] = [myName, peerName].sort();
  const rootA = await hkdfRootKey(sharedBits, `cipher-chat-v3:${first}->${second}`);
  const rootB = await hkdfRootKey(sharedBits, `cipher-chat-v3:${second}->${first}`);
  const isFirst = myName === first;
  return {
    sendChainKey: isFirst ? rootA : rootB,
    recvChainKey: isFirst ? rootB : rootA,
    sendCounter: 0,
    recvCounter: 0,
    skippedKeys: new Map(),
  };
}

export async function ratchetEncrypt(session, plaintext, sender, recipient) {
  const msgKeyBytes = await hmacStep(session.sendChainKey, 0x01);
  session.sendChainKey = await hmacStep(session.sendChainKey, 0x02);
  const counter = session.sendCounter++;

  const aesKey = await crypto.subtle.importKey("raw", msgKeyBytes, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(`${sender}|${recipient}|${counter}`);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    aesKey,
    new TextEncoder().encode(plaintext)
  );
  return {
    counter,
    iv: b64Encode(iv),
    ciphertext: b64Encode(ciphertext),
  };
}

export async function ratchetDecrypt(session, envelope, sender, recipient) {
  const counter = Number(envelope.counter);
  if (!Number.isInteger(counter) || counter < 0) {
    throw new Error("Invalid message counter");
  }

  let msgKeyBytes = session.skippedKeys.get(counter);
  if (msgKeyBytes) {
    session.skippedKeys.delete(counter);
  } else {
    if (counter < session.recvCounter) {
      throw new Error(`Replay detected for counter ${counter}`);
    }
    const skip = counter - session.recvCounter;
    if (skip > MAX_SKIP) {
      throw new Error(`Too many skipped messages (${skip} > ${MAX_SKIP})`);
    }
    while (session.recvCounter < counter) {
      const skippedKey = await hmacStep(session.recvChainKey, 0x01);
      session.recvChainKey = await hmacStep(session.recvChainKey, 0x02);
      session.skippedKeys.set(session.recvCounter, skippedKey);
      if (session.skippedKeys.size > MAX_SKIP) {
        const oldest = session.skippedKeys.keys().next().value;
        session.skippedKeys.delete(oldest);
      }
      session.recvCounter++;
    }
    msgKeyBytes = await hmacStep(session.recvChainKey, 0x01);
    session.recvChainKey = await hmacStep(session.recvChainKey, 0x02);
    session.recvCounter++;
  }

  const aesKey = await crypto.subtle.importKey("raw", msgKeyBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const aad = new TextEncoder().encode(`${sender}|${recipient}|${counter}`);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64Decode(envelope.iv), additionalData: aad },
    aesKey,
    b64Decode(envelope.ciphertext)
  );
  return new TextDecoder().decode(plainBuf);
}
