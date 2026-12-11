// Servidor de subscrições — Serviço de Streaming (com.samara.streaming)
// ZERO dependências externas: só node:http, node:crypto e node:fs.
// Arranque:  node server.js        (PORT via env, por omissão 3000)
// Dados em ./data/users.json e ./data/admins.json (JSON) ou no Firebase
// Realtime Database (quando as variáveis FIREBASE_* estão definidas).
// Sessões em memória.

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');

const PORT = parseInt(process.env.PORT || '3000', 10);
const DATA_DIR = __dirname + '/data';
const USERS_FILE = DATA_DIR + '/users.json';
const ADMINS_FILE = DATA_DIR + '/admins.json';
const SOURCES_FILE = DATA_DIR + '/sources.json';
const SESSIONS_FILE = DATA_DIR + '/sessions.json';
// Versão publicada da app (para as notificações de atualização in-app).
const APP_VERSION_FILE = DATA_DIR + '/app-version.json';
const ADMIN_DIR = __dirname + '/../admin'; // painel de admin (ficheiros estáticos)

// ---------------------------------------------------------------------------
// Armazenamento
// ---------------------------------------------------------------------------
// Dois motores, mesma interface (funções load*/save* assíncronas):
//   - "json": ficheiros em ./data/ (comportamento original). É o motor usado
//     quando o Firebase não está configurado.
//   - "firebase": Firebase Realtime Database (plano gratuito Spark), via a
//     sua API REST, autenticada com um JWT de conta de serviço (RS256,
//     assinado com node:crypto — sem dependências novas).
// O motor é escolhido no arranque: se as quatro variáveis FIREBASE_DB_URL,
// FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL e FIREBASE_PRIVATE_KEY
// estiverem definidas, usa o Firebase; senão, usa os ficheiros JSON.
//
// Mapeamento no Firebase (caminhos na base de dados):
//   /admins      <-> admins.json      (array)
//   /users       <-> users.json       (array)
//   /sources     <-> sources.json     (array)
//   /appVersion  <-> app-version.json (objeto)
// O Realtime Database guarda arrays como objetos com chaves numéricas
// ("0", "1", ...); na leitura, esses objetos são convertidos de volta
// para arrays, ordenados pela chave numérica.
// ---------------------------------------------------------------------------

// Ficheiro da chave (opcional, explícito via FIREBASE_KEY_FILE): só
// preenche os valores que ainda não vieram das variáveis de ambiente.
// A variável de ambiente tem SEMPRE prioridade — um ficheiro
// desatualizado nunca pode substituir uma chave definida por variável.
// (Não há leitura automática de firebase-key.json junto ao server.js:
// o Render espelha o ficheiro secreto para essa pasta e uma cópia
// corrompida dele estava a substituir a chave correta da variável.)
let FB_PROJECT_ID = (process.env.FIREBASE_PROJECT_ID || '').trim();
let FB_CLIENT_EMAIL = (process.env.FIREBASE_CLIENT_EMAIL || '').trim();
let FB_PRIVATE_KEY_RAW = (process.env.FIREBASE_PRIVATE_KEY || '');
const FB_KEY_FILE = (process.env.FIREBASE_KEY_FILE || '').trim();
if (FB_KEY_FILE && (!FB_PROJECT_ID || !FB_CLIENT_EMAIL || !FB_PRIVATE_KEY_RAW)) {
  try {
    const keyJson = JSON.parse(fs.readFileSync(FB_KEY_FILE, 'utf8'));
    if (!FB_PROJECT_ID && keyJson.project_id) FB_PROJECT_ID = String(keyJson.project_id).trim();
    if (!FB_CLIENT_EMAIL && keyJson.client_email) FB_CLIENT_EMAIL = String(keyJson.client_email).trim();
    if (!FB_PRIVATE_KEY_RAW && keyJson.private_key) FB_PRIVATE_KEY_RAW = String(keyJson.private_key);
    console.log('Chave Firebase lida de ficheiro: ' + FB_KEY_FILE);
  } catch (e) {
    console.error('Não foi possível ler o ficheiro da chave Firebase (' + FB_KEY_FILE + '): ' + (e && e.message ? e.message : e));
  }
}
const FB_DB_URL = (process.env.FIREBASE_DB_URL || '').trim().replace(/\/+$/, '');
// A chave privada chega normalmente com as quebras de linha escapadas (\n).
// Normaliza: remove \r (fim de linha Windows), converte \n literais em
// quebras reais e remove espaços em branco no início/fim — qualquer um
// destes faria a assinatura JWT falhar.
const FB_PRIVATE_KEY = FB_PRIVATE_KEY_RAW
  .replace(/\r/g, '')
  .replace(/\\n/g, '\n')
  .trim();
// URL do endpoint de token OAuth2 (só para testes locais, com um stub).
const FB_TOKEN_URL = (process.env.FIREBASE_TOKEN_URL || 'https://oauth2.googleapis.com/token').trim();
const USE_FIREBASE = Boolean(FB_DB_URL && FB_PROJECT_ID && FB_CLIENT_EMAIL && FB_PRIVATE_KEY);
const STORAGE_BACKEND = USE_FIREBASE ? 'firebase' : 'json';

// Erro de armazenamento: erro claro (HTTP 503), nunca confundido com uma
// lista vazia nem com um "não encontrado".
function storageError(code) {
  const err = new Error(code);
  err.code = 'storage_unavailable';
  err.storageCode = code;
  return err;
}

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

// ---- Firebase: token OAuth2 (conta de serviço, JWT RS256) ----
// O token de acesso é guardado em memória e reutilizado até 5 minutos
// antes de expirar; depois é pedido um novo.
let fbAccessToken = null;
let fbAccessTokenExpiresAt = 0;

function base64url(input) {
  return Buffer.from(input).toString('base64url');
}

async function firebaseAccessToken() {
  if (fbAccessToken && Date.now() < fbAccessTokenExpiresAt - 5 * 60 * 1000) {
    return fbAccessToken;
  }
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const claims = {
    iss: FB_CLIENT_EMAIL,
    // O scope userinfo.email é obrigatório: sem ele o token não traz o
    // email da conta de serviço e o Realtime Database rejeita-o com 401
    // «Unauthorized request», mesmo com o scope firebase.database.
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email',
    aud: FB_TOKEN_URL,
    exp: now + 3600,
    iat: now,
  };
  const signingInput = base64url(JSON.stringify(header)) + '.' + base64url(JSON.stringify(claims));
  let signature;
  try {
    signature = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), FB_PRIVATE_KEY);
  } catch (e) {
    console.error('Falha ao assinar JWT Firebase: ' + (e && e.message ? e.message : e));
    throw storageError('firebase_auth_failed');
  }
  const assertion = signingInput + '.' + base64url(signature);
  let res;
  try {
    res = await fetch(FB_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion,
      }).toString(),
    });
  } catch (e) {
    throw storageError('firebase_unavailable');
  }
  let data = {};
  try { data = await res.json(); } catch (e) { /* corpo inválido */ }
  if (!res.ok || !data || !data.access_token) {
    console.error('Falha ao obter token Firebase: HTTP ' + res.status + ' ' +
      (data && data.error ? data.error : '') + ' ' +
      (data && data.error_description ? data.error_description : ''));
    throw storageError('firebase_auth_failed');
  }
  fbAccessToken = data.access_token;
  const ttl = Number(data.expires_in) || 3600;
  fbAccessTokenExpiresAt = Date.now() + ttl * 1000;
  return fbAccessToken;
}

// ---- Firebase: API REST do Realtime Database ----
// Um 401 limpa o token guardado e repete o pedido uma vez com um token novo.
const FB_FETCH_TIMEOUT_MS = 20000;

async function firebaseFetch(path, init, retried) {
  const token = await firebaseAccessToken();
  const headers = Object.assign({}, (init && init.headers) || {}, {
    Authorization: 'Bearer ' + token,
  });
  let res;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FB_FETCH_TIMEOUT_MS);
    try {
      res = await fetch(FB_DB_URL + '/' + String(path).replace(/^\/+/, '') + '.json',
        Object.assign({}, init, { headers, signal: controller.signal }));
    } finally {
      clearTimeout(timer);
    }
  } catch (e) {
    throw storageError('firebase_unavailable');
  }
  if (res.status === 401 && !retried) {
    fbAccessToken = null;
    fbAccessTokenExpiresAt = 0;
    return firebaseFetch(path, init, true);
  }
  if (!res.ok) throw storageError('firebase_unavailable');
  return res;
}

async function firebaseGet(path) {
  const res = await firebaseFetch(path, {});
  try { return await res.json(); } catch (e) { return null; }
}

async function firebasePut(path, value) {
  await firebaseFetch(path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(value),
  });
}

// Converte o valor lido do RTDB para array: objetos com chaves
// numéricas ("0", "1", ...) voltam a ser arrays ordenados pela chave.
// null / objeto vazio / outro formato devolve o fallback.
function rtdbToArray(value, fallback) {
  if (value == null) return fallback;
  if (Array.isArray(value)) return value;
  if (typeof value === 'object') {
    const keys = Object.keys(value);
    if (keys.length === 0) return fallback;
    if (keys.every((k) => /^\d+$/.test(k))) {
      return keys.sort((a, b) => Number(a) - Number(b)).map((k) => value[k]);
    }
  }
  return fallback;
}

// ---- Interface única de armazenamento (assíncrona) ----
const STORE = {
  admins: { file: ADMINS_FILE, path: 'admins', isArray: true, fallback: [] },
  users: { file: USERS_FILE, path: 'users', isArray: true, fallback: [] },
  sources: { file: SOURCES_FILE, path: 'sources', isArray: true, fallback: [] },
  appVersion: { file: APP_VERSION_FILE, path: 'appVersion', isArray: false, fallback: null },
  sessions: { file: SESSIONS_FILE, path: 'sessions', isArray: false, fallback: {} },
};

async function loadStore(kind) {
  const def = STORE[kind];
  if (USE_FIREBASE) {
    const raw = await firebaseGet(def.path);
    if (!def.isArray) {
      return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : def.fallback;
    }
    return rtdbToArray(raw, def.fallback);
  }
  return readJson(def.file, def.fallback);
}

async function saveStore(kind, value) {
  const def = STORE[kind];
  if (USE_FIREBASE) {
    await firebasePut(def.path, value);
    return;
  }
  writeJson(def.file, value);
}

async function loadUsers() { return loadStore('users'); }
async function saveUsers(users) { return saveStore('users', users); }
async function loadAdmins() { return loadStore('admins'); }
async function saveAdmins(admins) { return saveStore('admins', admins); }
async function loadSources() { return loadStore('sources'); }
async function saveSources(sources) { return saveStore('sources', sources); }
async function loadAppVersion() { return loadStore('appVersion'); }
async function saveAppVersion(v) { return saveStore('appVersion', v); }
async function loadSessions() {
  const raw = await loadStore('sessions');
  return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
}
async function saveSessions(sessions) { return saveStore('sessions', sessions); }

// Vista pública do registo de versão (nunca inclui mais nada).
function publicAppVersion(v) {
  if (!v || typeof v !== 'object') return null;
  return {
    versionCode: v.versionCode,
    versionName: v.versionName || String(v.versionCode),
    apkUrl: v.apkUrl || '',
    notes: v.notes || '',
  };
}

// Vista pública de uma fonte (para o painel de admin): nunca inclui a palavra-passe.
function publicSource(s) {
  return {
    id: s.id,
    name: s.name,
    type: s.type,
    host: s.host || '',
    port: s.port != null ? s.port : null,
    username: s.username || '',
    url: s.url || '',
    epgUrl: s.epgUrl || '',
    enabled: s.enabled !== false,
    hasPassword: !!(s.password && s.password.length > 0),
    createdAt: s.createdAt,
  };
}

// Normaliza os campos de uma fonte vinda do painel (strings aparadas).
function normalizeSourceInput(body) {
  const type = (body.type || '').toString().trim().toLowerCase();
  const portRaw = body.port;
  let port = null;
  if (portRaw !== undefined && portRaw !== null && String(portRaw).trim() !== '') {
    const n = parseInt(portRaw, 10);
    if (Number.isFinite(n)) port = n;
  }
  return {
    name: (body.name || '').toString().trim(),
    type,
    host: (body.host || '').toString().trim(),
    port,
    username: (body.username || '').toString().trim(),
    password: body.password != null ? body.password.toString() : '',
    url: (body.url || '').toString().trim(),
    epgUrl: (body.epgUrl || '').toString().trim(),
    enabled: body.enabled === undefined ? undefined : body.enabled === true || body.enabled === 'true',
  };
}

// Valida uma fonte normalizada. Devolve null se válida, ou o código de erro.
function validateSource(input) {
  if (!input.name) return 'name_required';
  if (input.type !== 'xtream' && input.type !== 'm3u') return 'invalid_type';
  if (input.type === 'xtream') {
    if (!input.host) return 'host_required';
    if (input.port != null && (input.port < 1 || input.port > 65535)) return 'invalid_port';
    if (!input.username) return 'username_required';
  }
  if (input.type === 'm3u' && !input.url) return 'url_required';
  return null;
}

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
// Sessões persistentes (Firebase ou ficheiros JSON), SEM prazo de validade:
// a sessão dura até o utilizador terminar sessão na app (ou até a conta
// ser desativada / a palavra-passe mudar / a conta ser apagada). Antes
// eram só em memória — cada reinício do servidor apagava todas as
// sessões e obrigava toda a gente a iniciar sessão outra vez. Agora a
// sessão sobrevive a reinícios e a app mantém o utilizador ligado.
// (O prazo de 30 dias da subscrição continua a ser verificado à parte,
// no registo do utilizador — não é o prazo da sessão.)
// ---------------------------------------------------------------------------
async function createSession(type, username, userId, deviceId) {
  const token = crypto.randomBytes(32).toString('hex');
  const sessions = await loadSessions();
  sessions[token] = {
    type,
    username,
    userId: userId || null,
    // Aparelho ligado à sessão (v4.0): o deviceId fica guardado na
    // sessão e é verificado em cada pedido de subscritor, para um
    // token copiado não servir noutro aparelho.
    deviceId: deviceId || null,
  };
  await saveSessions(sessions);
  return token;
}

// Aparelho apresentado no pedido: ?deviceId= ou cabeçalho x-device-id.
// A app v4.0 envia-o em cada pedido com sessão de subscritor.
function requestDeviceId(req) {
  const fromHeader = req.headers && req.headers['x-device-id'];
  if (typeof fromHeader === 'string' && fromHeader.trim()) return fromHeader.trim();
  try {
    const q = new URL(req.url, 'http://localhost').searchParams.get('deviceId');
    if (q && q.trim()) return q.trim();
  } catch (e) { /* sem query */ }
  return null;
}

// Verifica o aparelho da sessão de subscritor em cada pedido.
// Devolve null se está tudo bem, ou 'device_mismatch' se rejeitar.
// Sessões antigas sem deviceId ligam-se ao aparelho do primeiro
// pedido que o apresenta (e passam a impô-lo daí em diante).
async function checkSessionDevice(req, session, user) {
  if (!session || session.type !== 'user') return 'device_mismatch';
  const presented = requestDeviceId(req);
  const bound = session.deviceId || (user && user.deviceId) || null;
  if (bound) {
    if (!presented || presented !== bound) return 'device_mismatch';
    return null;
  }
  if (!presented) return 'device_mismatch';
  const m = (req.headers['authorization'] || '').match(/^Bearer\s+(.+)$/i);
  const token = m ? m[1].trim() : null;
  if (!token) return 'device_mismatch';
  const sessions = await loadSessions();
  if (sessions[token]) {
    sessions[token].deviceId = presented;
    await saveSessions(sessions);
    session.deviceId = presented;
  }
  return null;
}

async function getSession(req) {
  const auth = req.headers['authorization'] || '';
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const token = m[1].trim();
  const sessions = await loadSessions();
  const s = sessions[token];
  if (!s) return null;
  return s;
}

async function revokeSession(req) {
  const auth = req.headers['authorization'] || '';
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return false;
  const token = m[1].trim();
  const sessions = await loadSessions();
  if (!sessions[token]) return false;
  delete sessions[token];
  await saveSessions(sessions);
  return true;
}

async function revokeUserSessions(userId) {
  const sessions = await loadSessions();
  let changed = false;
  for (const [token, s] of Object.entries(sessions)) {
    if (s && s.type === 'user' && s.userId === userId) {
      delete sessions[token];
      changed = true;
    }
  }
  if (changed) await saveSessions(sessions);
}

// ---------------------------------------------------------------------------
// Rate limiting de login (v3.9) — bloqueia tentativas excessivas de login.
// 5 falhas em 15 minutos a partir do mesmo IP ou para a mesma conta →
// bloqueio de 15 minutos (429 {error:"too_many_attempts"}). Só contam as
// falhas de credenciais (401); subscrição expirada ou dispositivo diferente
// não contam (a palavra-passe estava certa). Em memória: chega para uma
// instância; um reinício do servidor limpa os contadores.
// ---------------------------------------------------------------------------
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_BLOCK_MS = 15 * 60 * 1000;
const loginAttempts = new Map(); // chave -> {count, firstAt, blockedUntil}
// O IP do cliente é o ÚLTIMO valor de X-Forwarded-For: o Render
// acrescenta o IP real no fim da lista; os valores anteriores são
// escritos por quem faz o pedido e podem ser falsificados. Sem o
// cabeçalho, usa o endereço do socket.
function clientIp(req) {
  const fwd = req.headers && req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd) {
    const parts = fwd.split(',').map((p) => p.trim()).filter(Boolean);
    if (parts.length) return parts[parts.length - 1];
  }
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}
function loginBlocked(key) {
  const e = loginAttempts.get(key);
  if (!e) return 0;
  const now = Date.now();
  if (e.blockedUntil && now < e.blockedUntil) return Math.ceil((e.blockedUntil - now) / 1000);
  if (now - e.firstAt > LOGIN_WINDOW_MS) { loginAttempts.delete(key); return 0; }
  return 0;
}
function loginFailed(key) {
  const now = Date.now();
  let e = loginAttempts.get(key);
  if (!e || now - e.firstAt > LOGIN_WINDOW_MS) e = { count: 0, firstAt: now, blockedUntil: 0 };
  e.count += 1;
  if (e.count >= LOGIN_MAX_ATTEMPTS) e.blockedUntil = now + LOGIN_BLOCK_MS;
  loginAttempts.set(key, e);
}
function loginSucceeded(key) { loginAttempts.delete(key); }
function checkLoginRateLimit(req, username) {
  const ipKey = 'ip:' + clientIp(req);
  const userKey = 'user:' + (username || '').toLowerCase();
  const retryAfter = Math.max(loginBlocked(ipKey), loginBlocked(userKey));
  return { blocked: retryAfter > 0, retryAfter, ipKey, userKey };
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
    // Fontes atribuídas: null = todas as fontes ativas; array = só essas
    // (array vazio = nenhuma fonte).
    sourceIds: Array.isArray(u.sourceIds) ? u.sourceIds : null,
  };
}

// Normaliza uma lista de IDs de fontes vinda do painel: só IDs de fontes
// que existem são aceites. null/ausente = todas as fontes.
async function normalizeSourceIds(raw) {
  if (raw === null || raw === undefined) return null;
  if (!Array.isArray(raw)) return { error: 'invalid_source_ids' };
  const all = await loadSources();
  const valid = new Set(all.map((s) => String(s.id)));
  return raw.map((id) => String(id)).filter((id) => valid.has(id));
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Device-Id',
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
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Device-Id',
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

  // GET /api/app-version — versão publicada da app (público, sem login).
  // A app consulta-o para saber se há uma atualização. Sem registo
  // guardado, responde 404 {error:"no_version"}.
  if (req.method === 'GET' && pathname === '/api/app-version') {
    const v = publicAppVersion(await loadAppVersion());
    if (!v) return sendJson(res, 404, { error: 'no_version' });
    return sendJson(res, 200, v);
  }

  // POST /api/admin/setup — cria o PRIMEIRO admin, só se ainda não existir nenhum
  if (req.method === 'POST' && pathname === '/api/admin/setup') {
    const admins = await loadAdmins();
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
    await saveAdmins(admins);
    return sendJson(res, 201, { ok: true, username });
  }

  // POST /api/admin/login
  if (req.method === 'POST' && pathname === '/api/admin/login') {
    const username = (body.username || '').toString().trim().toLowerCase();
    const password = (body.password || '').toString();
    const rl = checkLoginRateLimit(req, username);
    if (rl.blocked) {
      return sendJson(res, 429, { error: 'too_many_attempts', retryAfter: rl.retryAfter });
    }
    const admin = (await loadAdmins()).find((a) => a.username.toLowerCase() === username);
    if (!admin || !verifyPassword(password, admin.passwordHash)) {
      loginFailed(rl.ipKey);
      loginFailed(rl.userKey);
      return sendJson(res, 401, { error: 'invalid' });
    }
    loginSucceeded(rl.ipKey);
    loginSucceeded(rl.userKey);
    const token = await createSession('admin', admin.username, null);
    return sendJson(res, 200, { token });
  }

  // ---- Rotas de admin protegidas ----
  const requireAdmin = async () => {
    const s = await getSession(req);
    if (!s || s.type !== 'admin') {
      sendJson(res, 401, { error: 'invalid' });
      return null;
    }
    return s;
  };

  // GET /api/admin/users
  if (req.method === 'GET' && pathname === '/api/admin/users') {
    if (!(await requireAdmin())) return;
    return sendJson(res, 200, (await loadUsers()).map(publicUser));
  }

  // POST /api/admin/users — criar subscritor (days: 30 subscrição | 1 teste 24h)
  if (req.method === 'POST' && pathname === '/api/admin/users') {
    if (!(await requireAdmin())) return;
    const username = (body.username || '').toString().trim();
    const password = (body.password || '').toString();
    const days = body.days;
    const notes = (body.notes || '').toString();
    if (!username) return sendJson(res, 400, { error: 'username_required' });
    if (password.length < 4) return sendJson(res, 400, { error: 'password_too_short' });
    if (days !== 30 && days !== 1) return sendJson(res, 400, { error: 'invalid_days' });
    const users = await loadUsers();
    if (users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
      return sendJson(res, 400, { error: 'username_exists' });
    }
    const sourceIds = await normalizeSourceIds(body.sourceIds);
    if (sourceIds && sourceIds.error) return sendJson(res, 400, { error: sourceIds.error });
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
      sourceIds,
    };
    users.push(user);
    await saveUsers(users);
    return sendJson(res, 201, publicUser(user));
  }

  // Rotas /api/admin/users/:id/...
  const userAction = pathname.match(/^\/api\/admin\/users\/([^/]+)\/(renew|disable|enable|password)$/);
  if (req.method === 'POST' && userAction) {
    if (!(await requireAdmin())) return;
    const id = userAction[1];
    const action = userAction[2];
    const users = await loadUsers();
    const user = users.find((u) => u.id === id);
    if (!user) return sendJson(res, 404, { error: 'not_found' });

    if (action === 'renew') {
      const days = Number(body.days);
      if (!Number.isFinite(days) || days <= 0) return sendJson(res, 400, { error: 'invalid_days' });
      const base = Math.max(new Date(user.expiresAt).getTime(), Date.now());
      user.expiresAt = new Date(base + days * 24 * 60 * 60 * 1000).toISOString();
      await saveUsers(users);
      return sendJson(res, 200, publicUser(user));
    }
    if (action === 'disable') {
      user.status = 'disabled';
      await saveUsers(users);
      await revokeUserSessions(user.id);
      return sendJson(res, 200, publicUser(user));
    }
    if (action === 'enable') {
      user.status = 'active';
      await saveUsers(users);
      return sendJson(res, 200, publicUser(user));
    }
    if (action === 'password') {
      const password = (body.password || '').toString();
      if (password.length < 4) return sendJson(res, 400, { error: 'password_too_short' });
      user.passwordHash = hashPassword(password);
      await saveUsers(users);
      await revokeUserSessions(user.id);
      return sendJson(res, 200, publicUser(user));
    }
  }

  // POST /api/admin/users/:id/sources — atribuir fontes a um subscritor.
  // body: { sourceIds: null | string[] } — null = todas as fontes ativas;
  // array (mesmo vazio) = só essas fontes. IDs inexistentes são ignorados.
  // A atribuição aplica-se no próximo login/sincronização da app.
  const userSources = pathname.match(/^\/api\/admin\/users\/([^/]+)\/sources$/);
  if (req.method === 'POST' && userSources) {
    if (!(await requireAdmin())) return;
    const id = userSources[1];
    const users = await loadUsers();
    const user = users.find((u) => u.id === id);
    if (!user) return sendJson(res, 404, { error: 'not_found' });
    const sourceIds = await normalizeSourceIds(body.sourceIds);
    if (sourceIds && sourceIds.error) return sendJson(res, 400, { error: sourceIds.error });
    user.sourceIds = sourceIds;
    await saveUsers(users);
    return sendJson(res, 200, publicUser(user));
  }

  // DELETE /api/admin/users/:id
  const userDelete = pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
  if (req.method === 'DELETE' && userDelete) {
    if (!(await requireAdmin())) return;
    const id = userDelete[1];
    const users = await loadUsers();
    const idx = users.findIndex((u) => u.id === id);
    if (idx === -1) return sendJson(res, 404, { error: 'not_found' });
    users.splice(idx, 1);
    await saveUsers(users);
    await revokeUserSessions(id);
    return sendJson(res, 200, { ok: true });
  }

  // ---- Fontes IPTV (geridas pela administradora) ----

  // GET /api/admin/sources — lista as fontes SEM as palavras-passe
  if (req.method === 'GET' && pathname === '/api/admin/sources') {
    if (!(await requireAdmin())) return;
    return sendJson(res, 200, (await loadSources()).map(publicSource));
  }

  // POST /api/admin/sources — criar uma fonte
  if (req.method === 'POST' && pathname === '/api/admin/sources') {
    if (!(await requireAdmin())) return;
    const input = normalizeSourceInput(body);
    const err = validateSource(input);
    if (err) return sendJson(res, 400, { error: err });
    if (input.type === 'xtream' && !input.password) {
      return sendJson(res, 400, { error: 'password_required' });
    }
    const now = new Date().toISOString();
    const source = {
      id: newId(),
      name: input.name,
      type: input.type,
      host: input.type === 'xtream' ? input.host : '',
      port: input.type === 'xtream' ? (input.port != null ? input.port : 80) : null,
      username: input.type === 'xtream' ? input.username : '',
      password: input.type === 'xtream' ? input.password : '',
      url: input.type === 'm3u' ? input.url : '',
      epgUrl: input.type === 'm3u' ? input.epgUrl : '',
      enabled: input.enabled !== undefined ? input.enabled : true,
      createdAt: now,
    };
    const sources = await loadSources();
    sources.push(source);
    await saveSources(sources);
    return sendJson(res, 201, publicSource(source));
  }

  // POST /api/admin/sources/:id — atualizar uma fonte
  // (palavra-passe vazia ou ausente mantém a palavra-passe guardada)
  const sourceUpdate = pathname.match(/^\/api\/admin\/sources\/([^/]+)$/);
  if (req.method === 'POST' && sourceUpdate) {
    if (!(await requireAdmin())) return;
    const id = sourceUpdate[1];
    const sources = await loadSources();
    const source = sources.find((s) => s.id === id);
    if (!source) return sendJson(res, 404, { error: 'not_found' });
    const input = normalizeSourceInput(body);
    // A validação usa os valores guardados para os campos não enviados.
    const merged = {
      name: input.name || source.name,
      type: input.type || source.type,
      host: input.host || source.host,
      port: input.port != null ? input.port : source.port,
      username: input.username || source.username,
      url: input.url || source.url,
      epgUrl: input.epgUrl || source.epgUrl,
      password: input.password,
      enabled: input.enabled,
    };
    const err = validateSource(merged);
    if (err) return sendJson(res, 400, { error: err });
    if (merged.type === 'xtream' && !input.password && !source.password) {
      return sendJson(res, 400, { error: 'password_required' });
    }
    source.name = merged.name;
    source.type = merged.type;
    if (merged.type === 'xtream') {
      source.host = merged.host;
      source.port = merged.port != null ? merged.port : 80;
      source.username = merged.username;
      source.url = '';
      source.epgUrl = '';
      if (input.password) source.password = input.password; // vazia = manter
    } else {
      source.host = '';
      source.port = null;
      source.username = '';
      source.password = '';
      source.url = merged.url;
      source.epgUrl = merged.epgUrl || '';
    }
    if (input.enabled !== undefined) source.enabled = input.enabled;
    await saveSources(sources);
    return sendJson(res, 200, publicSource(source));
  }

  // POST /api/admin/sources/:id/enable | /disable — ativar/desativar uma fonte
  const sourceToggle = pathname.match(/^\/api\/admin\/sources\/([^/]+)\/(enable|disable)$/);
  if (req.method === 'POST' && sourceToggle) {
    if (!(await requireAdmin())) return;
    const id = sourceToggle[1];
    const action = sourceToggle[2];
    const sources = await loadSources();
    const source = sources.find((s) => s.id === id);
    if (!source) return sendJson(res, 404, { error: 'not_found' });
    source.enabled = action === 'enable';
    await saveSources(sources);
    return sendJson(res, 200, publicSource(source));
  }

  // DELETE /api/admin/sources/:id
  const sourceDelete = pathname.match(/^\/api\/admin\/sources\/([^/]+)$/);
  if (req.method === 'DELETE' && sourceDelete) {
    if (!(await requireAdmin())) return;
    const id = sourceDelete[1];
    const sources = await loadSources();
    const idx = sources.findIndex((s) => s.id === id);
    if (idx === -1) return sendJson(res, 404, { error: 'not_found' });
    sources.splice(idx, 1);
    await saveSources(sources);
    return sendJson(res, 200, { ok: true });
  }

  // ---- Versão da app (notificações de atualização in-app) ----

  // GET /api/admin/app-version — registo guardado (ou objeto vazio)
  if (req.method === 'GET' && pathname === '/api/admin/app-version') {
    if (!(await requireAdmin())) return;
    const v = publicAppVersion(await loadAppVersion());
    return sendJson(res, 200, v || {});
  }

  // POST /api/admin/app-version — guardar a versão publicada
  if (req.method === 'POST' && pathname === '/api/admin/app-version') {
    if (!(await requireAdmin())) return;
    const raw = body.versionCode;
    let versionCode = NaN;
    if (typeof raw === 'number') versionCode = raw;
    else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
      versionCode = parseInt(raw.trim(), 10);
    }
    if (!Number.isInteger(versionCode) || versionCode < 0) {
      return sendJson(res, 400, { error: 'invalid_version_code' });
    }
    const apkUrl = (body.apkUrl || '').toString().trim();
    if (!apkUrl.toLowerCase().startsWith('https://')) {
      return sendJson(res, 400, { error: 'invalid_apk_url' });
    }
    if (body.notes !== undefined && typeof body.notes !== 'string') {
      return sendJson(res, 400, { error: 'invalid_notes' });
    }
    const versionName = (body.versionName || '').toString().trim() || String(versionCode);
    const record = {
      versionCode,
      versionName,
      apkUrl,
      notes: (body.notes || '').toString(),
    };
    await saveAppVersion(record);
    return sendJson(res, 200, publicAppVersion(record));
  }

  // POST /api/login — login do subscritor (liga o deviceId no primeiro login)
  if (req.method === 'POST' && pathname === '/api/login') {
    const username = (body.username || '').toString().trim().toLowerCase();
    const password = (body.password || '').toString();
    const deviceId = body.deviceId != null ? body.deviceId.toString() : null;
    const rl = checkLoginRateLimit(req, username);
    if (rl.blocked) {
      return sendJson(res, 429, { error: 'too_many_attempts', retryAfter: rl.retryAfter });
    }
    const users = await loadUsers();
    const user = users.find((u) => u.username.toLowerCase() === username);
    if (!user || !verifyPassword(password, user.passwordHash) || user.status === 'disabled') {
      loginFailed(rl.ipKey);
      loginFailed(rl.userKey);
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
      await saveUsers(users);
    }
    loginSucceeded(rl.ipKey);
    loginSucceeded(rl.userKey);
    const token = await createSession('user', user.username, user.id, user.deviceId);
    return sendJson(res, 200, {
      token,
      username: user.username,
      expiresAt: user.expiresAt,
      daysLeft: daysLeft(user.expiresAt),
    });
  }

  // GET /api/session — validar sessão do subscritor
  if (req.method === 'GET' && pathname === '/api/session') {
    const s = await getSession(req);
    if (!s || s.type !== 'user') return sendJson(res, 401, { error: 'invalid' });
    const user = (await loadUsers()).find((u) => u.id === s.userId);
    if (!user || user.status === 'disabled') return sendJson(res, 401, { error: 'invalid' });
    if (new Date(user.expiresAt).getTime() <= Date.now()) {
      return sendJson(res, 401, { error: 'expired' });
    }
    // Aparelho verificado em cada pedido: um token copiado não serve
    // noutro aparelho nem sem aparelho.
    const devErr = await checkSessionDevice(req, s, user);
    if (devErr) return sendJson(res, 403, { error: devErr });
    return sendJson(res, 200, {
      username: user.username,
      expiresAt: user.expiresAt,
      daysLeft: daysLeft(user.expiresAt),
    });
  }

  // POST /api/logout — terminar sessão: apaga o token do servidor.
  // A app chama-o quando o utilizador termina sessão (sem bloquear: se
  // falhar, a sessão local já foi apagada na app e o token fica órfão).
  if (req.method === 'POST' && pathname === '/api/logout') {
    await revokeSession(req);
    return sendJson(res, 200, { ok: true });
  }

  // GET /api/sources — fontes IPTV para a app (só com sessão válida).
  // A app precisa das credenciais para construir os endereços dos canais.
  // Sem sessão de subscritor válida e dentro do prazo, nada é servido.
  // Se o subscritor tem fontes atribuídas (sourceIds), recebe só essas;
  // sem atribuição, recebe todas as ativas. A resposta é um objeto
  // {sources, restricted}: restricted=true significa que a lista é a
  // atribuição do utilizador e a app deve usá-la tal como está, mesmo
  // vazia (sem voltar às fontes embutidas). Versões antigas da app
  // esperavam um array e mantêm as fontes embutidas com esta resposta.
  if (req.method === 'GET' && pathname === '/api/sources') {
    const s = await getSession(req);
    if (!s || s.type !== 'user') return sendJson(res, 401, { error: 'invalid' });
    const user = (await loadUsers()).find((u) => u.id === s.userId);
    if (!user || user.status === 'disabled') return sendJson(res, 401, { error: 'invalid' });
    if (new Date(user.expiresAt).getTime() <= Date.now()) {
      return sendJson(res, 401, { error: 'expired' });
    }
    // Aparelho verificado em cada pedido: as fontes só saem para o
    // aparelho ligado à sessão.
    const devErr = await checkSessionDevice(req, s, user);
    if (devErr) return sendJson(res, 403, { error: devErr });
    const enabled = (await loadSources()).filter((src) => src.enabled !== false);
    const restricted = Array.isArray(user.sourceIds);
    const list = restricted
      ? enabled.filter((src) => user.sourceIds.map(String).includes(String(src.id)))
      : enabled;
    return sendJson(res, 200, {
      sources: list.map((src) => ({
        id: src.id,
        name: src.name,
        type: src.type,
        host: src.host || '',
        port: src.port != null ? src.port : null,
        username: src.username || '',
        password: src.password || '',
        url: src.url || '',
        epgUrl: src.epgUrl || '',
        enabled: true,
      })),
      restricted,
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
      if (!res.headersSent) {
        if (err && err.code === 'storage_unavailable') {
          return sendJson(res, 503, { error: 'storage_unavailable' });
        }
        sendJson(res, 500, { error: 'internal' });
      }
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
  console.log('Armazenamento: ' + STORAGE_BACKEND +
    (USE_FIREBASE ? ' (Firebase Realtime Database)' : ' (ficheiros JSON em ./data)'));
  if (USE_FIREBASE) {
    // Diagnóstico sem segredos: só a impressão digital (hash) da chave,
    // o comprimento e a forma — nunca o conteúdo da chave.
    const fp = crypto.createHash('sha256').update(FB_PRIVATE_KEY, 'utf8').digest('hex').slice(0, 16);
    console.log('Chave Firebase: comprimento=' + FB_PRIVATE_KEY.length +
      ' impressao=' + fp +
      ' formato_pem=' + (/^-----BEGIN PRIVATE KEY-----\n/.test(FB_PRIVATE_KEY) &&
        /-----END PRIVATE KEY-----\n?$/.test(FB_PRIVATE_KEY)));
  }
});
