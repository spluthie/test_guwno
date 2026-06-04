'use strict';

// ── Crypto helpers ────────────────────────────────────────────────────────────

const subtle = crypto.subtle;

function toBase64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}

function fromBase64(b64) {
  return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}

async function generateKeyPair() {
  return subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,           // public key must be exportable for exchange
    ['deriveBits']
  );
}

async function exportPublicKey(key) {
  const raw = await subtle.exportKey('raw', key);
  return toBase64(raw);
}

async function importPeerPublicKey(b64) {
  return subtle.importKey(
    'raw',
    fromBase64(b64),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
}

// ECDH -> HKDF-SHA256 -> AES-256-GCM
async function deriveSharedKey(myPrivate, peerPublic) {
  const sharedBits = await subtle.deriveBits(
    { name: 'ECDH', public: peerPublic },
    myPrivate,
    256
  );

  const hkdfKey = await subtle.importKey(
    'raw', sharedBits, { name: 'HKDF' }, false, ['deriveKey']
  );

  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),   // fixed zero salt (no out-of-band channel for random salt)
      info: new TextEncoder().encode('e2e-messenger-v1'),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// Safety number: SHA-256 of (sorted) both raw public keys concatenated.
// Sorting ensures both peers produce the identical value.
async function computeSafetyNumber(myPubB64, peerPubB64) {
  const [first, second] = [myPubB64, peerPubB64].sort();
  const combined = new TextEncoder().encode(first + second);
  const hash = await subtle.digest('SHA-256', combined);
  return toBase64(hash).slice(0, 10);
}

async function encryptMessage(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  return { iv: toBase64(iv), ct: toBase64(ct) };
}

async function decryptMessage(key, ivB64, ctB64) {
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(ivB64) },
    key,
    fromBase64(ctB64)
  );
  return new TextDecoder().decode(plain);
}

// ── State ─────────────────────────────────────────────────────────────────────

let ws          = null;
let myKeyPair   = null;
let myPubB64    = null;
let sharedKey   = null;
let currentRoom = null;

// ── DOM refs ──────────────────────────────────────────────────────────────────

const connectSection   = document.getElementById('connect-section');
const chatSection      = document.getElementById('chat-section');
const roomInput        = document.getElementById('room-input');
const connectBtn       = document.getElementById('connect-btn');
const roomLabel        = document.getElementById('room-label');
const statusIcon       = document.getElementById('status-icon');
const statusText       = document.getElementById('status-text');
const statusLine       = document.getElementById('status-line');
const fingerprintLine  = document.getElementById('fingerprint-line');
const fingerprintValue = document.getElementById('fingerprint-value');
const messagesEl       = document.getElementById('messages');
const msgInput         = document.getElementById('msg-input');
const sendBtn          = document.getElementById('send-btn');

// ── UI helpers ────────────────────────────────────────────────────────────────

function setStatus(text, state /* 'pending' | 'ok' | 'error' */) {
  statusText.textContent = text;
  statusLine.className = `status-line ${state}`;
}

function addBubble(text, role /* 'sent' | 'received' | 'system' */) {
  const div = document.createElement('div');
  div.className = `bubble ${role}`;
  if (role === 'system') {
    div.textContent = text;
  } else {
    const content = document.createElement('span');
    content.className = 'bubble-text';
    content.textContent = text;
    div.appendChild(content);
  }
  messagesEl.appendChild(div);
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

function enableChat() {
  msgInput.disabled = false;
  sendBtn.disabled  = false;
  msgInput.focus();
}

function disableChat() {
  msgInput.disabled = true;
  sendBtn.disabled  = true;
}

// ── WebSocket protocol ────────────────────────────────────────────────────────

function send(obj) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
}

async function onPeerPublicKey(peerPubB64) {
  const peerKey = await importPeerPublicKey(peerPubB64);
  sharedKey = await deriveSharedKey(myKeyPair.privateKey, peerKey);

  const fp = await computeSafetyNumber(myPubB64, peerPubB64);
  fingerprintValue.textContent = fp;
  fingerprintLine.hidden = false;

  setStatus('Secure session established', 'ok');
  addBubble('Keys exchanged. Messages are end-to-end encrypted.', 'system');
  enableChat();
}

async function handleMessage(msg) {
  switch (msg.type) {

    case 'joined':
      setStatus('Waiting for peer…', 'pending');
      // Always send our public key immediately after joining
      send({ type: 'pubkey', room: currentRoom, key: myPubB64 });
      break;

    case 'peer_joined':
      setStatus('Peer connected — exchanging keys…', 'pending');
      // Re-send public key so the late-joiner gets it
      send({ type: 'pubkey', room: currentRoom, key: myPubB64 });
      break;

    case 'pubkey':
      await onPeerPublicKey(msg.key);
      break;

    case 'msg':
      if (!sharedKey) { addBubble('[Received encrypted message before key exchange]', 'system'); return; }
      try {
        const text = await decryptMessage(sharedKey, msg.iv, msg.ct);
        addBubble(text, 'received');
      } catch {
        addBubble('[Decryption failed — message may be corrupted]', 'system');
      }
      break;

    case 'peer_left':
      sharedKey = null;
      fingerprintLine.hidden = true;
      disableChat();
      setStatus('Peer disconnected', 'error');
      addBubble('Peer disconnected.', 'system');
      break;

    case 'error':
      setStatus(`Error: ${msg.message}`, 'error');
      addBubble(`Error: ${msg.message}`, 'system');
      break;
  }
}

// ── Connect ───────────────────────────────────────────────────────────────────

connectBtn.addEventListener('click', connect);
roomInput.addEventListener('keydown', e => { if (e.key === 'Enter') connect(); });

async function connect() {
  const room = roomInput.value.trim();
  if (!room) { roomInput.focus(); return; }

  connectBtn.disabled = true;
  roomInput.disabled  = true;
  currentRoom = room;

  // Generate key pair before opening socket
  myKeyPair = await generateKeyPair();
  myPubB64  = await exportPublicKey(myKeyPair.publicKey);

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(`${proto}//${location.host}`);

  ws.onopen = () => {
    send({ type: 'join', room });
    roomLabel.textContent = `#${room}`;
    connectSection.hidden = true;
    chatSection.hidden    = false;
    setStatus('Connecting…', 'pending');
  };

  ws.onmessage = e => {
    let msg;
    try { msg = JSON.parse(e.data); } catch { return; }
    handleMessage(msg);
  };

  ws.onclose = () => {
    if (!chatSection.hidden) {
      disableChat();
      setStatus('Disconnected from server', 'error');
      addBubble('Disconnected from server.', 'system');
    } else {
      connectBtn.disabled = false;
      roomInput.disabled  = false;
    }
  };

  ws.onerror = () => {
    setStatus('Connection error', 'error');
  };
}

// ── Send message ──────────────────────────────────────────────────────────────

sendBtn.addEventListener('click', sendMessage);
msgInput.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); }
});

async function sendMessage() {
  const text = msgInput.value.trim();
  if (!text || !sharedKey) return;

  const { iv, ct } = await encryptMessage(sharedKey, text);
  send({ type: 'msg', room: currentRoom, iv, ct });
  addBubble(text, 'sent');
  msgInput.value = '';
}
