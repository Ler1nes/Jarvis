// Jarvis local API server (zero external dependencies).
// Implements the endpoints the Next.js frontend expects:
//   POST /api/v1/auth/login, POST /api/v1/auth/logout, GET /api/v1/auth/me
//   GET  /api/v1/incidents, GET /api/v1/incidents/:id, POST /api/v1/incidents
//   GET  /api/v1/threats, GET /api/v1/threats/stats, GET /api/v1/health
//
// Threat data is read from Jarvis/data/threat-intel/normalized/threats.json
// (produced by server/threat-intel/collector.mjs). If the snapshot is missing,
// the built-in demo list below is used.
//
// Run:  node server/jarvis-api.mjs
// Env:  PORT (default 8080), JARVIS_JWT_SECRET (default: generated once and stored
//       in server/data/.jwt-secret), JARVIS_TOKEN_TTL_SECONDS (default 1800)

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, 'data');
const ACCOUNTS_FILE = path.join(DATA_DIR, 'accounts.json');
const PORT = Number(process.env.PORT || 8080);
const TOKEN_TTL = Number(process.env.JARVIS_TOKEN_TTL_SECONDS || 1800);

// Секрет подписи токенов: из env или генерируется один раз и хранится в
// server/data/.jwt-secret, чтобы сессии переживали перезапуск API.
function loadJwtSecret() {
  if (process.env.JARVIS_JWT_SECRET) return process.env.JARVIS_JWT_SECRET;
  const secretFile = path.join(DATA_DIR, '.jwt-secret');
  try {
    const existing = fs.readFileSync(secretFile, 'utf8').trim();
    if (existing.length >= 32) return existing;
  } catch {
    // create below
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretFile, generated, { encoding: 'utf8', mode: 0o600 });
  return generated;
}

const JWT_SECRET = loadJwtSecret();
const MAX_BODY_BYTES = 16 * 1024;
const ALLOWED_ORIGINS = new Set(['http://localhost:3000', 'http://127.0.0.1:3000']);

// --- password hashing (scrypt, per-user random salt) ------------------------
const SCRYPT_PARAMS = { N: 32768, r: 8, p: 1, keylen: 64, maxmem: 64 * 1024 * 1024 };

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, SCRYPT_PARAMS.keylen, {
    N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p, maxmem: SCRYPT_PARAMS.maxmem,
  });
  return [
    'scrypt', SCRYPT_PARAMS.N, SCRYPT_PARAMS.r, SCRYPT_PARAMS.p,
    salt.toString('base64'), derived.toString('base64'),
  ].join('$');
}

function verifyPassword(password, encoded) {
  try {
    const parts = String(encoded).split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]); const r = Number(parts[2]); const p = Number(parts[3]);
    if (N !== SCRYPT_PARAMS.N || r !== SCRYPT_PARAMS.r || p !== SCRYPT_PARAMS.p) return false;
    const salt = Buffer.from(parts[4], 'base64');
    const expected = Buffer.from(parts[5], 'base64');
    const actual = crypto.scryptSync(password, salt, expected.length, { N, r, p, maxmem: SCRYPT_PARAMS.maxmem });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// Password policy mirrors config/jarvis.yaml (security.authentication.password_policy).
export function validatePasswordPolicy(password) {
  return typeof password === 'string' &&
    password.length >= 12 &&
    /[A-Z]/.test(password) && /[a-z]/.test(password) &&
    /[0-9]/.test(password) && /[^A-Za-z0-9]/.test(password);
}

// --- accounts ---------------------------------------------------------------
const SEED_ACCOUNTS = [
  { email: 'admin@jarvis.local', name: 'Администратор', role: 'admin', password: 'Jarvis#Admin2026!' },
  { email: 'analyst@jarvis.local', name: 'Аналитик Соколов', role: 'analyst', password: 'Jarvis#Analyst2026!' },
  { email: 'viewer@jarvis.local', name: 'Наблюдатель Орлова', role: 'viewer', password: 'Jarvis#Viewer2026!' },
];

const ROLE_PERMISSIONS = {
  admin: new Set(['all']),
  analyst: new Set(['read_incidents', 'write_incidents', 'execute_response']),
  viewer: new Set(['read_incidents', 'read_analytics']),
  auditor: new Set(['read_audit_logs']),
};

function can(role, permission) {
  const perms = ROLE_PERMISSIONS[role];
  return Boolean(perms && (perms.has('all') || perms.has(permission)));
}

function loadAccounts() {
  try {
    const raw = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, 'utf8'));
    if (Array.isArray(raw) && raw.length > 0) return raw;
  } catch {
    // fall through to seeding
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const seeded = SEED_ACCOUNTS.map((u) => {
    if (!validatePasswordPolicy(u.password)) throw new Error('seed password violates policy');
    return {
      id: crypto.randomUUID(),
      email: u.email.toLowerCase(),
      name: u.name,
      role: u.role,
      passwordHash: hashPassword(u.password),
      disabled: false,
    };
  });
  fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(seeded, null, 2), { encoding: 'utf8', mode: 0o600 });
  console.log(`[jarvis-api] seeded ${seeded.length} accounts -> ${ACCOUNTS_FILE}`);
  return seeded;
}

const accounts = loadAccounts();

// --- data -------------------------------------------------------------------
const incidents = [
  { id: 'INC-001', title: 'Ransomware detected', description: 'Обнаружено шифрование файлов на хосте FIN-WS-042.', severity: 'critical', status: 'investigation', type: 'malware', assignee: 'Иванов И.И.', created: '2026-12-20 14:32', updated: '2026-12-20 14:45' },
  { id: 'INC-002', title: 'Phishing campaign', description: 'Массовая рассылка фишинговых писем сотрудникам бухгалтерии.', severity: 'high', status: 'triage', type: 'phishing', assignee: 'Петров А.С.', created: '2026-12-20 13:10', updated: '2026-12-20 13:40' },
  { id: 'INC-003', title: 'DDoS attack on API gateway', description: 'Аномальная нагрузка на публичный API со стороны ботнета.', severity: 'medium', status: 'containment', type: 'ddos', assignee: 'Сидоров Д.В.', created: '2026-12-20 11:05', updated: '2026-12-20 12:20' },
  { id: 'INC-004', title: 'Suspicious PowerShell execution', description: 'Запуск обфусцированного PowerShell-скрипта на сервере DEV-APP-07.', severity: 'high', status: 'new', type: 'endpoint', created: '2026-12-20 10:18', updated: '2026-12-20 10:18' },
  { id: 'INC-005', title: 'Brute-force login attempts', description: 'Множественные неудачные попытки входа в VPN.', severity: 'low', status: 'closed', type: 'identity', assignee: 'Козлов Н.П.', created: '2026-12-19 22:54', updated: '2026-12-20 00:15' },
];

const threats = [
  { id: 'THR-001', name: 'LockBit 3.0', type: 'ransomware', severity: 'critical', detected: '2026-12-20 14:30', source: 'endpoint-sensor' },
  { id: 'THR-002', name: 'Credential stuffing', type: 'identity', severity: 'high', detected: '2026-12-20 12:12', source: 'identity-sensor' },
  { id: 'THR-003', name: 'Cobalt Strike beacon', type: 'c2', severity: 'critical', detected: '2026-12-20 09:48', source: 'network-sensor' },
  { id: 'THR-004', name: 'DNS tunnelling', type: 'exfiltration', severity: 'medium', detected: '2026-12-19 23:05', source: 'network-sensor' },
];

// --- threat-intel snapshot --------------------------------------------------
const THREAT_INTEL_DIR = process.env.JARVIS_THREAT_INTEL_DIR
  || path.join(__dirname, '..', 'Jarvis', 'data', 'threat-intel');
const THREAT_SNAPSHOT = path.join(THREAT_INTEL_DIR, 'normalized', 'threats.json');
const THREAT_MANIFEST = path.join(THREAT_INTEL_DIR, 'manifest.json');
let threatCache = { mtimeMs: -1, data: null };

function readJsonFile(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function loadThreatIntel() {
  let stat;
  try {
    stat = fs.statSync(THREAT_SNAPSHOT);
  } catch {
    return { items: threats, meta: { fallback: true, generated_at: null, sources: [] } };
  }
  if (threatCache.mtimeMs === stat.mtimeMs && threatCache.data) {
    return threatCache.data;
  }
  const items = readJsonFile(THREAT_SNAPSHOT);
  if (!Array.isArray(items)) {
    return { items: threats, meta: { fallback: true, generated_at: null, sources: [] } };
  }
  const manifest = readJsonFile(THREAT_MANIFEST) || {};
  const data = {
    items,
    meta: {
      fallback: false,
      generated_at: manifest.generated_at || stat.mtime.toISOString(),
      sources: Array.isArray(manifest.sources) ? manifest.sources : [],
    },
  };
  threatCache = { mtimeMs: stat.mtimeMs, data };
  return data;
}

function threatStats(items) {
  const bySeverity = {};
  const byType = {};
  const bySource = {};
  const byCountry = {};
  for (const item of items) {
    bySeverity[item.severity || 'unknown'] = (bySeverity[item.severity || 'unknown'] || 0) + 1;
    byType[item.type || 'unknown'] = (byType[item.type || 'unknown'] || 0) + 1;
    bySource[item.source || 'unknown'] = (bySource[item.source || 'unknown'] || 0) + 1;
    const country = item.country || (Array.isArray(item.countries) ? item.countries[0] : null);
    if (country) byCountry[country] = (byCountry[country] || 0) + 1;
  }
  return { bySeverity, byType, bySource, byCountry };
}

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const STATUSES = new Set(['new', 'triage', 'investigation', 'containment', 'closed']);

// --- tokens (JWT HS256) -----------------------------------------------------
const revoked = new Set();

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function signToken(user) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({
    sub: user.id, email: user.email, name: user.name, role: user.role,
    iat: now, exp: now + TOKEN_TTL, jti: crypto.randomUUID(),
  }));
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

function verifyToken(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest();
  let actual;
  try { actual = Buffer.from(sig, 'base64url'); } catch { return null; }
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  let claims;
  try {
    const h = JSON.parse(Buffer.from(header, 'base64url').toString('utf8'));
    if (h.alg !== 'HS256') return null;
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch { return null; }
  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp <= now) return null;
  if (revoked.has(claims.jti)) return null;
  return claims;
}

// --- brute-force protection -------------------------------------------------
const loginAttempts = new Map(); // key -> { count, resetAt }
const accountFailures = new Map(); // email -> { count, lockedUntil }
const WINDOW_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS_PER_WINDOW = 10;
const MAX_FAILURES_PER_ACCOUNT = 5;
const LOCK_MS = 5 * 60 * 1000;

function clientIp(req) {
  return req.socket.remoteAddress || 'unknown';
}

function rateLimited(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry) return false;
  if (entry.resetAt <= now) {
    loginAttempts.delete(ip);
    return false;
  }
  return entry.count >= MAX_ATTEMPTS_PER_WINDOW;
}

function recordIpFailure(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + WINDOW_MS });
    return;
  }
  entry.count += 1;
}

function accountLocked(email) {
  const entry = accountFailures.get(email);
  if (!entry) return false;
  if (entry.lockedUntil && entry.lockedUntil > Date.now()) return true;
  if (entry.lockedUntil && entry.lockedUntil <= Date.now()) accountFailures.delete(email);
  return false;
}

function recordFailure(email) {
  const entry = accountFailures.get(email) || { count: 0, lockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= MAX_FAILURES_PER_ACCOUNT) {
    entry.lockedUntil = Date.now() + LOCK_MS;
    entry.count = 0;
  }
  accountFailures.set(email, entry);
}

// --- http helpers -----------------------------------------------------------
function setCommonHeaders(res, origin) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  }
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('payload too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (size === 0) return resolve({});
      try {
        const type = String(req.headers['content-type'] || '');
        if (!type.toLowerCase().includes('application/json')) {
          return reject(Object.assign(new Error('unsupported media type'), { status: 415 }));
        }
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(Object.assign(new Error('invalid payload'), { status: 400 }));
        }
        resolve(parsed);
      } catch (e) {
        reject(Object.assign(new Error('invalid json'), { status: e.status || 400 }));
      }
    });
    req.on('error', reject);
  });
}

function authenticate(req) {
  const header = req.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return null;
  const claims = verifyToken(header.slice(7).trim());
  if (!claims) return null;
  const user = accounts.find((a) => a.id === claims.sub && !a.disabled);
  return user ? { user, claims } : null;
}

// --- routes -----------------------------------------------------------------
async function handle(req, res) {
  const origin = req.headers.origin;
  setCommonHeaders(res, origin);
  if (req.method === 'OPTIONS') {
    res.writeHead(origin && ALLOWED_ORIGINS.has(origin) ? 204 : 403);
    res.end();
    return;
  }

  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  if (req.method === 'GET' && pathname === '/api/v1/health') {
    return sendJson(res, 200, { status: 'ok', service: 'jarvis-api' });
  }

  if (req.method === 'POST' && pathname === '/api/v1/auth/login') {
    const ip = clientIp(req);
    if (rateLimited(ip)) {
      return sendJson(res, 429, { message: 'Слишком много попыток входа. Повторите позже.' });
    }
    let body;
    try { body = await readJsonBody(req); } catch (e) { return sendJson(res, e.status || 400, { message: 'Некорректный запрос' }); }
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!email || !password || email.length > 254 || password.length > 1024) {
      return sendJson(res, 400, { message: 'Укажите email и пароль' });
    }
    if (accountLocked(email)) {
      recordIpFailure(ip);
      return sendJson(res, 423, { message: 'Учётная запись временно заблокирована. Повторите позже.' });
    }
    const user = accounts.find((a) => a.email === email && !a.disabled);
    // Always run a KDF to reduce user-enumeration timing differences.
    const stored = user ? user.passwordHash : hashPassword('dummy-password-for-timing');
    const ok = verifyPassword(password, stored) && Boolean(user);
    if (!ok) {
      recordIpFailure(ip);
      recordFailure(email);
      return sendJson(res, 401, { message: 'Неверный email или пароль' });
    }
    accountFailures.delete(email);
    const token = signToken(user);
    return sendJson(res, 200, {
      token, access_token: token, token_type: 'Bearer', expires_in: TOKEN_TTL,
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
    });
  }

  if (req.method === 'POST' && pathname === '/api/v1/auth/logout') {
    const auth = authenticate(req);
    if (!auth) return sendJson(res, 401, { message: 'Требуется авторизация' });
    revoked.add(auth.claims.jti);
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'GET' && pathname === '/api/v1/auth/me') {
    const auth = authenticate(req);
    if (!auth) return sendJson(res, 401, { message: 'Требуется авторизация' });
    const { id, email, name, role } = auth.user;
    return sendJson(res, 200, { id, email, name, role });
  }

  if (pathname === '/api/v1/incidents') {
    const auth = authenticate(req);
    if (!auth) return sendJson(res, 401, { message: 'Требуется авторизация' });
    if (!can(auth.user.role, 'read_incidents')) return sendJson(res, 403, { message: 'Недостаточно прав' });

    if (req.method === 'GET') {
      let result = incidents.slice();
      const severity = url.searchParams.get('severity');
      const status = url.searchParams.get('status');
      const type = url.searchParams.get('type');
      const search = url.searchParams.get('search');
      if (severity) result = result.filter((i) => i.severity === severity);
      if (status) result = result.filter((i) => i.status === status);
      if (type) result = result.filter((i) => i.type === type);
      if (search) {
        const q = search.toLowerCase();
        result = result.filter((i) => i.title.toLowerCase().includes(q) || i.description.toLowerCase().includes(q));
      }
      return sendJson(res, 200, result);
    }

    if (req.method === 'POST') {
      if (!can(auth.user.role, 'write_incidents')) return sendJson(res, 403, { message: 'Недостаточно прав' });
      let body;
      try { body = await readJsonBody(req); } catch (e) { return sendJson(res, e.status || 400, { message: 'Некорректный запрос' }); }
      const title = typeof body.title === 'string' ? body.title.trim() : '';
      const description = typeof body.description === 'string' ? body.description.trim() : '';
      const severity = body.severity;
      const status = body.status ?? 'new';
      const type = typeof body.type === 'string' && body.type.trim() ? body.type.trim().slice(0, 64) : 'other';
      if (!title || title.length > 200 || description.length > 4000 || !SEVERITIES.has(severity) || !STATUSES.has(status)) {
        return sendJson(res, 400, { message: 'Некорректные данные инцидента' });
      }
      const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
      const next = incidents.length ? Math.max(...incidents.map((i) => Number(i.id.split('-')[1]) || 0)) + 1 : 1;
      const incident = {
        id: `INC-${String(next).padStart(3, '0')}`, title, description, severity, status, type,
        assignee: typeof body.assignee === 'string' ? body.assignee.slice(0, 100) : undefined,
        created: now, updated: now,
      };
      incidents.unshift(incident);
      return sendJson(res, 201, incident);
    }
    return sendJson(res, 405, { message: 'Method Not Allowed' });
  }

  const incidentMatch = pathname.match(/^\/api\/v1\/incidents\/([^/]+)$/);
  if (req.method === 'GET' && incidentMatch) {
    const auth = authenticate(req);
    if (!auth) return sendJson(res, 401, { message: 'Требуется авторизация' });
    if (!can(auth.user.role, 'read_incidents')) return sendJson(res, 403, { message: 'Недостаточно прав' });
    const id = decodeURIComponent(incidentMatch[1]);
    const incident = incidents.find((i) => i.id === id);
    if (!incident) return sendJson(res, 404, { message: 'Инцидент не найден' });
    return sendJson(res, 200, incident);
  }

  if (req.method === 'GET' && pathname === '/api/v1/threats/stats') {
    const auth = authenticate(req);
    if (!auth) return sendJson(res, 401, { message: 'Требуется авторизация' });
    if (!can(auth.user.role, 'read_incidents')) return sendJson(res, 403, { message: 'Недостаточно прав' });
    const { items, meta } = loadThreatIntel();
    return sendJson(res, 200, {
      total: items.length,
      generated_at: meta.generated_at,
      fallback: meta.fallback,
      sources: meta.sources,
      ...threatStats(items),
    });
  }

  if (req.method === 'GET' && pathname === '/api/v1/threats') {
    const auth = authenticate(req);
    if (!auth) return sendJson(res, 401, { message: 'Требуется авторизация' });
    if (!can(auth.user.role, 'read_incidents')) return sendJson(res, 403, { message: 'Недостаточно прав' });

    const { items, meta } = loadThreatIntel();
    let result = items.slice();
    const severity = url.searchParams.get('severity');
    const type = url.searchParams.get('type');
    const source = url.searchParams.get('source');
    const country = url.searchParams.get('country');
    const search = url.searchParams.get('search');
    if (severity) result = result.filter((t) => t.severity === severity);
    if (type) result = result.filter((t) => t.type === type);
    if (source) result = result.filter((t) => t.source === source);
    if (country) result = result.filter((t) => t.country === country || (Array.isArray(t.countries) && t.countries.includes(country)));
    if (search) {
      const q = search.toLowerCase();
      result = result.filter((t) =>
        String(t.name || '').toLowerCase().includes(q) ||
        String(t.description || '').toLowerCase().includes(q) ||
        String(t.cve || '').toLowerCase().includes(q));
    }
    const requestedLimit = Number(url.searchParams.get('limit'));
    const limit = Number.isFinite(requestedLimit) && requestedLimit > 0 ? Math.min(requestedLimit, 2000) : 500;
    res.setHeader('X-Threats-Generated-At', meta.generated_at || 'demo');
    res.setHeader('X-Threats-Fallback', meta.fallback ? '1' : '0');
    return sendJson(res, 200, result.slice(0, limit));
  }

  return sendJson(res, 404, { message: 'Not Found' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    console.error('[jarvis-api] request failed:', err);
    if (!res.headersSent) sendJson(res, 500, { message: 'Внутренняя ошибка сервера' });
    else res.end();
  });
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`[jarvis-api] listening on http://127.0.0.1:${PORT}`);
  console.log(`[jarvis-api] token TTL: ${TOKEN_TTL}s`);
});
