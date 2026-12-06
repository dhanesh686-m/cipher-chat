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
  const aliceSess = await createRatchetSession(alice.keyPair.privateKey, bobPub, "alice", "bob");
  const bobSess = await createRatchetSession(bob.keyPair.privateKey, alicePub, "bob", "alice");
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
