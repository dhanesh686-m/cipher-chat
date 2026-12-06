import {
  generateIdentity,
  importRecipientPublicKey,
  computeSafetyNumber,
  createRatchetSession,
  ratchetEncrypt,
  ratchetDecrypt,
  buildRelayMessage,
} from "./crypto_engine.js";

let identity = null;
let myUsername = "";
let selectedPeer = null;
const peers = new Map(); // username -> { username, public_key_jwk, fingerprint, keyObj }
const bc = new BroadcastChannel("cipher_chat_e2ee_v2");
let rtcPc = null;
let rtcChannel = null;
let relayPollTimer = null;

function getMode() {
  return document.getElementById("transport-mode").value;
}
function getRelayUrl() {
  return "https://cipher-chat-relay.onrender.com";
}

document.getElementById("transport-mode").addEventListener("change", (e) => {
  document.getElementById("webrtc-box").classList.toggle("hidden", e.target.value !== "webrtc");
});

function logWire(direction, packet) {
  const box = document.getElementById("wire-log");
  const card = document.createElement("div");
  card.className = "p-2 rounded-lg bg-black/70 border border-cyan-500/25 space-y-1 break-all";
  card.innerHTML = `
    <div class="text-cyan-300 font-bold">${direction} • ${packet.sender} → ${packet.recipient}</div>
    <div class="text-gray-400">counter: ${packet.counter} | iv: ${packet.iv.slice(0, 16)}...</div>
    <div class="text-green-400">cipher: ${packet.ciphertext.slice(0, 32)}...</div>
  `;
  box.prepend(card);
}

function appendChatMessage({ sender, text, isMe, ttl, file }) {
  const list = document.getElementById("chat-messages");
  const wrap = document.createElement("div");
  wrap.className = `flex flex-col ${isMe ? "items-end" : "items-start"}`;
  const bubble = document.createElement("div");
  bubble.className = `max-w-[85%] rounded-xl px-3 py-2 text-xs ${
    isMe ? "bg-green-500/20 border border-green-500/40 text-green-100" : "bg-white/10 border border-white/15 text-gray-100"
  }`;

  const meta = `<div class="mono text-[10px] ${isMe ? "text-green-400" : "text-cyan-300"} mb-1">${sender} • ${new Date().toLocaleTimeString()}${ttl > 0 ? ` • 🔥 ${ttl}s` : ""}</div>`;
  if (file) {
    bubble.innerHTML = `${meta}<a href="${file.dataUrl}" download="${file.name}" class="underline text-cyan-300">📎 ${file.name} (${file.size} B) — Download Decrypted</a>`;
  } else {
    const body = document.createElement("div");
    body.textContent = text;
    bubble.innerHTML = meta;
    bubble.appendChild(body);
  }
  wrap.appendChild(bubble);
  list.appendChild(wrap);
  list.scrollTop = list.scrollHeight;

  if (ttl > 0) {
    setTimeout(() => wrap.remove(), ttl * 1000);
  }
}

async function addPeer(userObj) {
  if (!userObj || userObj.username === myUsername) return;
  const jwk = userObj.public_key_jwk;
  if (jwk?.kty !== "OKP" || jwk?.crv !== "X25519" || !jwk?.x) return;
  try {
    const keyObj = await importRecipientPublicKey(jwk);
    const existing = peers.get(userObj.username);
    const session = existing?.fingerprint === userObj.fingerprint
      ? existing.session
      : await createRatchetSession(identity.keyPair.privateKey, identity.keyPair.publicKey, keyObj);
    peers.set(userObj.username, { ...userObj, keyObj, session, verified: existing?.verified || false });
    renderPeers();
  } catch { /* skip malformed peer key */ }
}

async function selectPeerByName(uname) {
  selectedPeer = peers.get(uname) || null;
  document.getElementById("active-peer").textContent = selectedPeer ? selectedPeer.username : "None selected";
  const safetyBox = document.getElementById("safety-box");
  const safetyText = document.getElementById("safety-text");
  const qrCanvas = document.getElementById("safety-qr");
  const verifyBtn = document.getElementById("btn-verify-peer");
  if (selectedPeer && identity) {
    const num = await computeSafetyNumber(identity.fingerprint, selectedPeer.fingerprint);
    const status = selectedPeer.verified ? " [VERIFIED]" : " [UNVERIFIED]";
    safetyText.textContent = `Safety Number (${myUsername} ↔ ${selectedPeer.username}): ${num}${status}`;
    if (window.QRCode && qrCanvas) {
      window.QRCode.toCanvas(qrCanvas, `cipher-chat:${num}`, { width: 120, margin: 1 }, (err) => {
        if (!err) qrCanvas.classList.remove("hidden");
      });
    }
    if (verifyBtn) {
      verifyBtn.textContent = selectedPeer.verified ? "VERIFIED ✓" : "MARK SAFETY NUMBER VERIFIED";
    }
    safetyBox.classList.remove("hidden");
  } else {
    safetyBox.classList.add("hidden");
  }
  renderPeers();
}

document.getElementById("btn-verify-peer")?.addEventListener("click", async () => {
  if (!selectedPeer) return;
  selectedPeer.verified = !selectedPeer.verified;
  await selectPeerByName(selectedPeer.username);
});

function renderPeers() {
  const el = document.getElementById("peers-list");
  if (!peers.size) {
    el.textContent = "No peers yet. Open a 2nd tab (Multi-Tab) or connect via WebRTC/Relay.";
    return;
  }
  el.innerHTML = "";
  for (const p of peers.values()) {
    const btn = document.createElement("button");
    const active = selectedPeer?.username === p.username;
    btn.className = `w-full text-left p-2 rounded-lg border ${
      active ? "bg-green-500/20 border-green-500 text-green-300" : "bg-black/50 border-white/10 text-gray-200 hover:border-cyan-400"
    }`;
    btn.innerHTML = `<div class="font-bold">${p.username}</div><div class="text-[10px] text-gray-400">FP: ${p.fingerprint}</div>`;
    btn.addEventListener("click", () => selectPeerByName(p.username));
    el.appendChild(btn);
  }
}

async function handleIncomingPacket(packet) {
  if (!identity || packet.recipient !== myUsername) return;
  logWire("RX", packet);
  const peer = peers.get(packet.sender);
  if (!peer?.session) {
    appendChatMessage({ sender: "SYSTEM", text: `Unknown peer ${packet.sender}; sync peers first.`, isMe: false, ttl: 0 });
    return;
  }
  try {
    const plain = await ratchetDecrypt(peer.session, packet, packet.sender, myUsername);
    if (packet.kind === "file") {
      const f = JSON.parse(plain);
      appendChatMessage({ sender: packet.sender, isMe: false, ttl: packet.ttl_seconds || 0, file: f });
    } else {
      appendChatMessage({ sender: packet.sender, text: plain, isMe: false, ttl: packet.ttl_seconds || 0 });
    }
  } catch (err) {
    appendChatMessage({ sender: "SYSTEM", text: `Decryption failed: ${err.message}`, isMe: false, ttl: 0 });
  }
}

bc.onmessage = async (ev) => {
  const msg = ev.data;
  if (!identity) return;
  if (msg.type === "announce" && msg.user.username !== myUsername) {
    await addPeer(msg.user);
    bc.postMessage({ type: "hello_ack", user: { username: myUsername, public_key_jwk: identity.publicJwk, fingerprint: identity.fingerprint } });
  } else if (msg.type === "hello_ack" && msg.user.username !== myUsername) {
    await addPeer(msg.user);
  } else if (msg.type === "packet") {
    await handleIncomingPacket(msg.packet);
  }
};

document.getElementById("btn-connect").addEventListener("click", async () => {
  const uname = document.getElementById("username-input").value.trim();
  if (!uname) return alert("Enter a handle first.");
  myUsername = uname;
  const badge = document.getElementById("conn-badge");
  try {
    identity = await generateIdentity();
  } catch (err) {
    badge.textContent = "BROWSER UNSUPPORTED: X25519 WebCrypto required";
    badge.className = "mono text-xs px-3 py-1.5 rounded-full bg-red-500/20 text-red-300 border border-red-500/40";
    document.getElementById("my-fp").textContent = `X25519 WebCrypto unavailable (${err.message})`;
    return;
  }
  document.getElementById("my-fp").textContent = identity.fingerprint;
  const mode = getMode();

  if (mode === "tab") {
    bc.postMessage({ type: "announce", user: { username: myUsername, public_key_jwk: identity.publicJwk, fingerprint: identity.fingerprint } });
    badge.textContent = `CONNECTED (MULTI-TAB): ${myUsername}`;
    badge.className = "mono text-xs px-3 py-1.5 rounded-full bg-green-500/20 text-green-300 border border-green-500/40";
  } else if (mode === "relay") {
    try {
      let res = null;
      for (let attempt = 1; attempt <= 4; attempt++) {
        badge.textContent = attempt === 1 ? "CONNECTING TO RELAY..." : `WAKING RENDER SERVER (RETRY ${attempt}/4)...`;
        badge.className = "mono text-xs px-3 py-1.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40";
        try {
          res = await fetch(`${getRelayUrl()}/api/register`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: myUsername, public_key_jwk: identity.publicJwk, fingerprint: identity.fingerprint }),
          });
          if (res.ok) break;
        } catch {
          if (attempt === 4) throw new Error("Relay unreachable after 4 attempts");
        }
        await new Promise((r) => setTimeout(r, attempt * 1500));
      }
      const data = await res.json();
      for (const u of data.users || []) await addPeer(u);
      if (relayPollTimer) clearInterval(relayPollTimer);
      relayPollTimer = setInterval(async () => {
        try {
          const r = await fetch(`${getRelayUrl()}/api/inbox/${encodeURIComponent(myUsername)}`);
          const d = await r.json();
          for (const p of d.messages || []) await handleIncomingPacket(p);
        } catch { /* ignore poll hiccup */ }
      }, 1500);
      badge.textContent = `RELAY CONNECTED: ${myUsername}`;
      badge.className = "mono text-xs px-3 py-1.5 rounded-full bg-green-500/20 text-green-300 border border-green-500/40";
    } catch (err) {
      badge.textContent = `RELAY ERROR: ${err.message}`;
      badge.className = "mono text-xs px-3 py-1.5 rounded-full bg-red-500/20 text-red-300 border border-red-500/40";
    }
  } else {
    badge.textContent = `WEBRTC READY: ${myUsername}`;
    badge.className = "mono text-xs px-3 py-1.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40";
  }
});

document.getElementById("btn-refresh-peers").addEventListener("click", async () => {
  if (!identity) return;
  if (getMode() === "tab") {
    bc.postMessage({ type: "announce", user: { username: myUsername, public_key_jwk: identity.publicJwk, fingerprint: identity.fingerprint } });
  } else if (getMode() === "relay") {
    const res = await fetch(`${getRelayUrl()}/api/users`);
    const data = await res.json();
    for (const u of data.users || []) await addPeer(u);
  }
});

// --- WEBRTC SERVERLESS P2P ---
function setupRtcChannel(ch) {
  rtcChannel = ch;
  ch.onopen = () => {
    ch.send(JSON.stringify({ type: "announce", user: { username: myUsername, public_key_jwk: identity.publicJwk, fingerprint: identity.fingerprint } }));
    document.getElementById("conn-badge").textContent = `WEBRTC P2P LINKED: ${myUsername}`;
  };
  ch.onmessage = async (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "announce") await addPeer(msg.user);
    else if (msg.type === "packet") await handleIncomingPacket(msg.packet);
  };
}

document.getElementById("btn-rtc-offer").addEventListener("click", async () => {
  if (!identity) return alert("Click GENERATE RSA-2048 & CONNECT first.");
  rtcPc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
  setupRtcChannel(rtcPc.createDataChannel("cipher-chat"));
  rtcPc.onicecandidate = (e) => {
    if (!e.candidate) document.getElementById("rtc-sdp").value = JSON.stringify(rtcPc.localDescription);
  };
  await rtcPc.setLocalDescription(await rtcPc.createOffer());
});

document.getElementById("btn-rtc-answer").addEventListener("click", async () => {
  if (!identity) return alert("Click GENERATE RSA-2048 & CONNECT first.");
  const offer = JSON.parse(document.getElementById("rtc-sdp").value);
  rtcPc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
  rtcPc.ondatachannel = (e) => setupRtcChannel(e.channel);
  rtcPc.onicecandidate = (e) => {
    if (!e.candidate) document.getElementById("rtc-sdp").value = JSON.stringify(rtcPc.localDescription);
  };
  await rtcPc.setRemoteDescription(offer);
  await rtcPc.setLocalDescription(await rtcPc.createAnswer());
});

document.getElementById("btn-rtc-finish").addEventListener("click", async () => {
  const answer = JSON.parse(document.getElementById("rtc-sdp").value);
  await rtcPc.setRemoteDescription(answer);
});

// --- SEND ENCRYPTED MESSAGE / FILE ---
async function sendEncryptedPayload(plaintext, kind = "text", fileMeta = null) {
  if (!identity || !selectedPeer) return alert("Connect and select a peer first.");
  const ttl = Number(document.getElementById("ttl-select").value);
  const env = await ratchetEncrypt(selectedPeer.session, plaintext, myUsername, selectedPeer.username);
  const packet = buildRelayMessage(myUsername, selectedPeer.username, env, ttl, kind);
  logWire("TX", packet);

  const mode = getMode();
  if (mode === "tab") {
    bc.postMessage({ type: "packet", packet });
  } else if (mode === "webrtc" && rtcChannel?.readyState === "open") {
    rtcChannel.send(JSON.stringify({ type: "packet", packet }));
  } else if (mode === "relay") {
    await fetch(`${getRelayUrl()}/api/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(packet),
    });
  }
  appendChatMessage({ sender: myUsername, text: plaintext, isMe: true, ttl, file: fileMeta });
}

document.getElementById("chat-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const inp = document.getElementById("msg-input");
  const txt = inp.value.trim();
  if (!txt) return;
  inp.value = "";
  await sendEncryptedPayload(txt, "text");
});

document.getElementById("file-input").addEventListener("change", (e) => {
  const f = e.target.files[0];
  if (!f) return;
  if (f.size > 512 * 1024) return alert("Max encrypted attachment size is 512 KB.");
  const reader = new FileReader();
  reader.onload = async () => {
    const fileObj = { name: f.name, size: f.size, dataUrl: reader.result };
    await sendEncryptedPayload(JSON.stringify(fileObj), "file", fileObj);
  };
  reader.readAsDataURL(f);
});
