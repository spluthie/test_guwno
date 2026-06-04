const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const WebSocket = require('ws');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js':   'application/javascript; charset=utf-8',
  '.css':  'text/css; charset=utf-8',
};

const server = http.createServer((req, res) => {
  // Normalize URL, strip traversal attempts, default to index.html
  const urlPath = req.url.split('?')[0];
  const relativePath = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const file = path.resolve(path.join(__dirname, 'public'), relativePath);

  // Prevent path traversal outside public/
  if (!file.startsWith(path.resolve(__dirname, 'public'))) {
    res.writeHead(403); res.end('Forbidden'); return;
  }

  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); res.end('Not found'); return; }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'text/plain' });
    res.end(data);
  });
});

const wss = new WebSocket.Server({ server });

// rooms: Map<roomId, WebSocket[]>
const rooms = new Map();

wss.on('connection', (ws) => {
  let currentRoom = null;

  ws.on('message', (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }

    if (msg.type === 'join') {
      const room = String(msg.room || '').trim().slice(0, 64);
      if (!room) return;

      if (!rooms.has(room)) rooms.set(room, []);
      const peers = rooms.get(room);

      if (peers.length >= 2) {
        ws.send(JSON.stringify({ type: 'error', message: 'Room is full (max 2 clients).' }));
        return;
      }

      peers.push(ws);
      currentRoom = room;
      ws.send(JSON.stringify({ type: 'joined', peers: peers.length }));

      // Tell the other peer (if already waiting) that someone joined
      for (const peer of peers) {
        if (peer !== ws && peer.readyState === WebSocket.OPEN) {
          peer.send(JSON.stringify({ type: 'peer_joined' }));
        }
      }
      return;
    }

    // Relay every other message blindly to the other peer in the room
    if (!currentRoom) return;
    const peers = rooms.get(currentRoom);
    if (!peers) return;
    const out = JSON.stringify(msg);
    for (const peer of peers) {
      if (peer !== ws && peer.readyState === WebSocket.OPEN) {
        peer.send(out);
      }
    }
  });

  ws.on('close', () => {
    if (!currentRoom) return;
    const peers = rooms.get(currentRoom);
    if (!peers) return;
    const idx = peers.indexOf(ws);
    if (idx !== -1) peers.splice(idx, 1);
    for (const peer of peers) {
      if (peer.readyState === WebSocket.OPEN) {
        peer.send(JSON.stringify({ type: 'peer_left' }));
      }
    }
    if (peers.length === 0) rooms.delete(currentRoom);
  });

  ws.on('error', () => ws.terminate());
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Messenger relay running on http://localhost:${PORT}`);

  // Print all LAN addresses so other devices know what to open
  const nets = os.networkInterfaces();
  for (const iface of Object.values(nets)) {
    for (const addr of iface) {
      if (addr.family === 'IPv4' && !addr.internal) {
        console.log(`  LAN → http://${addr.address}:${PORT}`);
      }
    }
  }
  console.log('\nShare the LAN address with other devices on the same network.');
  console.log('Make sure port', PORT, 'is allowed in your firewall.');
});
