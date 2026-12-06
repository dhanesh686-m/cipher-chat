import test from "node:test";
import assert from "node:assert/strict";
import {
  MAX_SKIP,
  generateIdentity,
  importRecipientPublicKey,
  computeSafetyNumber,
  createRatchetSession,
  ratchetEncrypt,
  ratchetDecrypt,
} from "../hf_static/crypto_engine.js";

async function setupPair() {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const alicePub = await importRecipientPublicKey(alice.publicJwk);
  const bobPub = await importRecipientPublicKey(bob.publicJwk);
  const aliceSess = await createRatchetSession(alice.keyPair.privateKey, alice.keyPair.publicKey, bobPub);
  const bobSess = await createRatchetSession(bob.keyPair.privateKey, bob.keyPair.publicKey, alicePub);
  return { alice, bob, aliceSess, bobSess };
}

test("normal flow: X25519 + symmetric ratchet encrypts and decrypts in order", async () => {
  const { alice, bob, aliceSess, bobSess } = await setupPair();
  const sn1 = await computeSafetyNumber(alice.fingerprint, bob.fingerprint);
  const sn2 = await computeSafetyNumber(bob.fingerprint, alice.fingerprint);
  assert.equal(sn1, sn2);

  const env0 = await ratchetEncrypt(aliceSess, "hello bob", "alice", "bob");
  const env1 = await ratchetEncrypt(aliceSess, "second msg", "alice", "bob");
  assert.equal(env0.counter, 0);
  assert.equal(env1.counter, 1);

  assert.equal(await ratchetDecrypt(bobSess, env0, "alice", "bob"), "hello bob");
  assert.equal(await ratchetDecrypt(bobSess, env1, "alice", "bob"), "second msg");
});

test("replayed message is rejected", async () => {
  const { aliceSess, bobSess } = await setupPair();
  const env0 = await ratchetEncrypt(aliceSess, "once", "alice", "bob");
  assert.equal(await ratchetDecrypt(bobSess, env0, "alice", "bob"), "once");
  await assert.rejects(() => ratchetDecrypt(bobSess, env0, "alice", "bob"), /Replay detected/);
});

test("out-of-order message is accepted once and rejected on replay", async () => {
  const { aliceSess, bobSess } = await setupPair();
  const env0 = await ratchetEncrypt(aliceSess, "msg-0", "alice", "bob");
  const env1 = await ratchetEncrypt(aliceSess, "msg-1", "alice", "bob");
  const env2 = await ratchetEncrypt(aliceSess, "msg-2", "alice", "bob");

  assert.equal(await ratchetDecrypt(bobSess, env2, "alice", "bob"), "msg-2");
  assert.equal(await ratchetDecrypt(bobSess, env0, "alice", "bob"), "msg-0");
  assert.equal(await ratchetDecrypt(bobSess, env1, "alice", "bob"), "msg-1");
  await assert.rejects(() => ratchetDecrypt(bobSess, env0, "alice", "bob"), /Replay detected/);
});

test("too many skipped messages are rejected", async () => {
  const { aliceSess, bobSess } = await setupPair();
  for (let i = 0; i <= MAX_SKIP; i++) {
    await ratchetEncrypt(aliceSess, `skip-${i}`, "alice", "bob");
  }
  const envTooFar = await ratchetEncrypt(aliceSess, "too-far", "alice", "bob");
  await assert.rejects(() => ratchetDecrypt(bobSess, envTooFar, "alice", "bob"), /Too many skipped/);
});

test("tampered ciphertext is rejected", async () => {
  const { aliceSess, bobSess } = await setupPair();
  const env = await ratchetEncrypt(aliceSess, "authentic", "alice", "bob");
  const bytes = Uint8Array.from(atob(env.ciphertext), (c) => c.charCodeAt(0));
  bytes[0] ^= 0xff;
  env.ciphertext = btoa(String.fromCharCode(...bytes));
  await assert.rejects(() => ratchetDecrypt(bobSess, env, "alice", "bob"));
});

test("same display name for both users still produces matching chains", async () => {
  const { aliceSess, bobSess } = await setupPair();
  const env = await ratchetEncrypt(aliceSess, "same-name-ok", "Dhanesh", "Dhanesh");
  assert.equal(await ratchetDecrypt(bobSess, env, "Dhanesh", "Dhanesh"), "same-name-ok");
});

test("A->B counter 0 and B->A counter 0 use different keys and reflected message is rejected", async () => {
  const { aliceSess, bobSess } = await setupPair();
  const envA = await ratchetEncrypt(aliceSess, "from-A", "alice", "bob");
  const envB = await ratchetEncrypt(bobSess, "from-B", "bob", "alice");
  assert.equal(envA.counter, 0);
  assert.equal(envB.counter, 0);
  // Normal cross-direction works
  assert.equal(await ratchetDecrypt(bobSess, envA, "alice", "bob"), "from-A");
  assert.equal(await ratchetDecrypt(aliceSess, envB, "bob", "alice"), "from-B");
  // Reflecting A's own message back to A must fail
  await assert.rejects(() => ratchetDecrypt(aliceSess, envA, "alice", "bob"));
});

test("identical or all-zero X25519 public key is rejected", async () => {
  const alice = await generateIdentity();
  await assert.rejects(
    () => createRatchetSession(alice.keyPair.privateKey, alice.keyPair.publicKey, alice.keyPair.publicKey),
    /identical/
  );
  const zeroJwk = { kty: "OKP", crv: "X25519", x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
  const zeroPub = await importRecipientPublicKey(zeroJwk);
  await assert.rejects(
    () => createRatchetSession(alice.keyPair.privateKey, alice.keyPair.publicKey, zeroPub),
    /all-zero|low-order/
  );
});

test("relay POST payload contains only opaque ciphertext, iv, counter, and routing IDs", async () => {
  const { aliceSess } = await setupPair();
  const secret = "TOP_SECRET_PLAINTEXT_12345";
  const env = await ratchetEncrypt(aliceSess, secret, "alice", "bob");
  const packet = { sender: "alice", recipient: "bob", ...env, ttl_seconds: 0, kind: "text" };
  const json = JSON.stringify(packet);
  const parsed = JSON.parse(json);

  assert.deepEqual(Object.keys(parsed).sort(), [
    "ciphertext",
    "counter",
    "iv",
    "kind",
    "recipient",
    "sender",
    "ttl_seconds",
  ]);
  assert.equal(json.includes(secret), false);
  assert.equal("encrypted_key" in parsed, false);
  assert.equal("privateKey" in parsed, false);
});
