// Servidor de subscrições — Serviço de Streaming (com.samara.streaming)
// ZERO dependências externas: só node:http, node:crypto e node:fs.
// Arranque:  node server.js        (PORT via env, por omissão 3000)
// Dados em ./data/users.json e ./data/admins.json (JSON). Sessões em memória.

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');

const PORT = parseInt(process.env.PORT || '3000', 10);
const DATA_DIR = __dirname + '/data';
const USERS_FILE = DATA_DIR + '/users.json';
const ADMINS_FILE = DATA_DIR + '/admins.json';
const ADMIN_DIR = __dirname + '/../admin'; // painel de admin (ficheiros estáticos)
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // sessões válidas por 7 dias

// ---------------------------------------------------------------------------
// Armazenamento (ficheiros JSON)
// ---------------------------------------------------------------------------
function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return fallback;
  }
}

function writeJson(file, data) {
  ensureDataDir();
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}

function loadUsers() { return readJson(USERS_FILE, []); }
function saveUsers(users) { writeJson(USERS_FILE, users); }
function loadAdmins() { return readJson(ADMINS_FILE, []); }
function saveAdmins(admins) { writeJson(ADMINS_FILE, admins); }

// ---------------------------------------------------------------------------
// Palavras-passe: scrypt + salt por utilizador. Nunca se guarda texto simples.
// ---------------------------------------------------------------------------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return salt + ':' + hash;
}

function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const hash = crypto.scryptSync(password, parts[0], 64);
  const expected = Buffer.from(parts[1], 'hex');
  if (hash.length !== expected.length) return false;
  return crypto.timingSafeEqual(hash, expected);
}

// ---------------------------------------------------------------------------
// Sessões (em memória): token aleatório de 32 bytes (hex), válido 7 dias.
// ---------------------------------------------------------------------------
const sessions = new Map(); // token -> { type: 'admin'|'user', username, userId, expiresAt }

function createSession(type, username, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    type,
    username,
    userId: userId || null,
    expiresAt: Date.now() + TOKEN_TTL_MS,
  });
  return token;
}

function getSession(req) {
  const auth = req.headers['authorization'] || '';
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const s = sessions.get(m[1].trim());
  if (!s) return null;
  if (Date.now() > s.expiresAt) {
    sessions.delete(m[1].trim());
    return null;
  }
  return s;
}

function revokeUserSessions(userId) {
  for (const [token, s] of sessions) {
    if (s.type === 'user' && s.userId === userId) sessions.delete(token);
  }
}

// ---------------------------------------------------------------------------
// Utilitários HTTP
// ---------------------------------------------------------------------------
function daysLeft(expiresAt) {
  return Math.ceil((new Date(expiresAt).getTime() - Date.now()) / (24 * 60 * 60 * 1000));
}

function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    expiresAt: u.expiresAt,
    daysLeft: daysLeft(u.expiresAt),
    status: u.status,
    deviceId: u.deviceId,
    createdAt: u.createdAt,
    notes: u.notes || '',
  };
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  });
  res.end(body);
}

function sendText(res, status, text, contentType) {
  res.writeHead(status, {
    'Content-Type': contentType || 'text/html; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(text);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1024 * 1024) {
        // corpo demasiado grande
        req.destroy();
        reject(new Error('body_too_large'));
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (e) {
        reject(new Error('invalid_json'));
      }
    });
    req.on('error', reject);
  });
}

function newId() {
  return crypto.randomBytes(8).toString('hex');
}

// ---------------------------------------------------------------------------
// Ficheiros estáticos do painel de admin (../admin/)
// ---------------------------------------------------------------------------
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const PLACEHOLDER =
  '<!DOCTYPE html><html lang="pt"><head><meta charset="utf-8">' +
  '<title>Serviço de Streaming — Admin</title></head><body style="font-family:sans-serif;max-width:640px;margin:40px auto;padding:0 16px">' +
  '<h1>Serviço de Streaming — Painel de Admin</h1>' +
  '<p>O painel de administração ainda não está publicado nesta pasta.</p>' +
  '<p>O servidor de subscrições está a funcionar. Verifica <code>GET /api/health</code>.</p>' +
  '</body></html>';

function serveStatic(req, res) {
  let urlPath;
  try {
    urlPath = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  } catch (e) {
    return sendText(res, 400, 'Bad request', 'text/plain; charset=utf-8');
  }
  if (urlPath === '/') urlPath = '/index.html';
  // Proteção contra path traversal
  if (urlPath.includes('..')) return sendText(res, 400, 'Bad request', 'text/plain; charset=utf-8');

  const filePath = ADMIN_DIR + urlPath;
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    if (urlPath === '/index.html') return sendText(res, 200, PLACEHOLDER);
    return sendText(res, 404, 'Not found', 'text/plain; charset=utf-8');
  }
  const ext = urlPath.slice(urlPath.lastIndexOf('.')).toLowerCase();
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
}

// ---------------------------------------------------------------------------
// Rotas da API
// ---------------------------------------------------------------------------
async function handleApi(req, res, pathname) {
  // CORS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    });
    return res.end();
  }

  let body = {};
  if (req.method === 'POST' || req.method === 'DELETE') {
    try {
      body = await readBody(req);
    } catch (e) {
      return sendJson(res, 400, { error: 'invalid_json' });
    }
  }

  // GET /api/health
  if (req.method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, { ok: true });
  }

  // POST /api/admin/setup — cria o PRIMEIRO admin, só se ainda não existir nenhum
  if (req.method === 'POST' && pathname === '/api/admin/setup') {
    const admins = loadAdmins();
    if (admins.length > 0) return sendJson(res, 403, { error: 'admin_exists' });
    const username = (body.username || '').toString().trim();
    const password = (body.password || '').toString();
    if (!username) return sendJson(res, 400, { error: 'username_required' });
    if (password.length < 4) return sendJson(res, 400, { error: 'password_too_short' });
    admins.push({
      id: newId(),
      username,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    });
    saveAdmins(admins);
    return sendJson(res, 201, { ok: true, username });
  }

  // POST /api/admin/login
  if (req.method === 'POST' && pathname === '/api/admin/login') {
    const username = (body.username || '').toString().trim().toLowerCase();
    const password = (body.password || '').toString();
    const admin = loadAdmins().find((a) => a.username.toLowerCase() === username);
    if (!admin || !verifyPassword(password, admin.passwordHash)) {
      return sendJson(res, 401, { error: 'invalid' });
    }
    const token = createSession('admin', admin.username, null);
    return sendJson(res, 200, { token });
  }

  // ---- Rotas de admin protegidas ----
  const requireAdmin = () => {
    const s = getSession(req);
    if (!s || s.type !== 'admin') {
      sendJson(res, 401, { error: 'invalid' });
      return null;
    }
    return s;
  };

  // GET /api/admin/users
  if (req.method === 'GET' && pathname === '/api/admin/users') {
    if (!requireAdmin()) return;
    return sendJson(res, 200, loadUsers().map(publicUser));
  }

  // POST /api/admin/users — criar subscritor (days: 30 subscrição | 1 teste 24h)
  if (req.method === 'POST' && pathname === '/api/admin/users') {
    if (!requireAdmin()) return;
    const username = (body.username || '').toString().trim();
    const password = (body.password || '').toString();
    const days = body.days;
    const notes = (body.notes || '').toString();
    if (!username) return sendJson(res, 400, { error: 'username_required' });
    if (password.length < 4) return sendJson(res, 400, { error: 'password_too_short' });
    if (days !== 30 && days !== 1) return sendJson(res, 400, { error: 'invalid_days' });
    const users = loadUsers();
    if (users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
      return sendJson(res, 400, { error: 'username_exists' });
    }
    const now = new Date();
    const user = {
      id: newId(),
      username,
      passwordHash: hashPassword(password),
      expiresAt: new Date(now.getTime() + days * 24 * 60 * 60 * 1000).toISOString(),
      status: 'active',
      deviceId: null,
      createdAt: now.toISOString(),
      notes,
    };
    users.push(user);
    saveUsers(users);
    return sendJson(res, 201, publicUser(user));
  }

  // Rotas /api/admin/users/:id/...
  const userAction = pathname.match(/^\/api\/admin\/users\/([^/]+)\/(renew|disable|enable|password)$/);
  if (req.method === 'POST' && userAction) {
    if (!requireAdmin()) return;
    const id = userAction[1];
    const action = userAction[2];
    const users = loadUsers();
    const user = users.find((u) => u.id === id);
    if (!user) return sendJson(res, 404, { error: 'not_found' });

    if (action === 'renew') {
      const days = Number(body.days);
      if (!Number.isFinite(days) || days <= 0) return sendJson(res, 400, { error: 'invalid_days' });
      const base = Math.max(new Date(user.expiresAt).getTime(), Date.now());
      user.expiresAt = new Date(base + days * 24 * 60 * 60 * 1000).toISOString();
      saveUsers(users);
      return sendJson(res, 200, publicUser(user));
    }
    if (action === 'disable') {
      user.status = 'disabled';
      saveUsers(users);
      revokeUserSessions(user.id);
      return sendJson(res, 200, publicUser(user));
    }
    if (action === 'enable') {
      user.status = 'active';
      saveUsers(users);
      return sendJson(res, 200, publicUser(user));
    }
    if (action === 'password') {
      const password = (body.password || '').toString();
      if (password.length < 4) return sendJson(res, 400, { error: 'password_too_short' });
      user.passwordHash = hashPassword(password);
      saveUsers(users);
      revokeUserSessions(user.id);
      return sendJson(res, 200, publicUser(user));
    }
  }

  // DELETE /api/admin/users/:id
  const userDelete = pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
  if (req.method === 'DELETE' && userDelete) {
    if (!requireAdmin()) return;
    const id = userDelete[1];
    const users = loadUsers();
    const idx = users.findIndex((u) => u.id === id);
    if (idx === -1) return sendJson(res, 404, { error: 'not_found' });
    users.splice(idx, 1);
    saveUsers(users);
    revokeUserSessions(id);
    return sendJson(res, 200, { ok: true });
  }

  // POST /api/login — login do subscritor (liga o deviceId no primeiro login)
  if (req.method === 'POST' && pathname === '/api/login') {
    const username = (body.username || '').toString().trim().toLowerCase();
    const password = (body.password || '').toString();
    const deviceId = body.deviceId != null ? body.deviceId.toString() : null;
    const users = loadUsers();
    const user = users.find((u) => u.username.toLowerCase() === username);
    if (!user || !verifyPassword(password, user.passwordHash) || user.status === 'disabled') {
      return sendJson(res, 401, { error: 'invalid' });
    }
    if (new Date(user.expiresAt).getTime() <= Date.now()) {
      return sendJson(res, 403, { error: 'expired' });
    }
    if (user.deviceId) {
      if (!deviceId || deviceId !== user.deviceId) {
        return sendJson(res, 403, { error: 'device_mismatch' });
      }
    } else if (deviceId) {
      user.deviceId = deviceId; // vincular o dispositivo no primeiro login
      saveUsers(users);
    }
    const token = createSession('user', user.username, user.id);
    return sendJson(res, 200, {
      token,
      username: user.username,
      expiresAt: user.expiresAt,
      daysLeft: daysLeft(user.expiresAt),
    });
  }

  // GET /api/session — validar sessão do subscritor
  if (req.method === 'GET' && pathname === '/api/session') {
    const s = getSession(req);
    if (!s || s.type !== 'user') return sendJson(res, 401, { error: 'invalid' });
    const user = loadUsers().find((u) => u.id === s.userId);
    if (!user || user.status === 'disabled') return sendJson(res, 401, { error: 'invalid' });
    if (new Date(user.expiresAt).getTime() <= Date.now()) {
      return sendJson(res, 401, { error: 'expired' });
    }
    return sendJson(res, 200, {
      username: user.username,
      expiresAt: user.expiresAt,
      daysLeft: daysLeft(user.expiresAt),
    });
  }

  return sendJson(res, 404, { error: 'not_found' });
}

// ---------------------------------------------------------------------------
// Servidor
// ---------------------------------------------------------------------------
const server = http.createServer((req, res) => {
  const pathname = (() => {
    try {
      return new URL(req.url, 'http://localhost').pathname;
    } catch (e) {
      return req.url || '/';
    }
  })();

  if (pathname === '/api/health' || pathname.startsWith('/api/')) {
    handleApi(req, res, pathname).catch((err) => {
      console.error(err);
      if (!res.headersSent) sendJson(res, 500, { error: 'internal' });
    });
    return;
  }

  if (req.method === 'GET' || req.method === 'HEAD') {
    serveStatic(req, res);
    return;
  }

  sendJson(res, 404, { error: 'not_found' });
});

ensureDataDir();
server.listen(PORT, () => {
  console.log('Servidor de subscrições a correr em http://localhost:' + PORT);
});
