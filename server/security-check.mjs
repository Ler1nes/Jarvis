// Automated security/functional check of server/jarvis-api.mjs
// Run: node server/security-check.mjs

const BASE = process.env.JARVIS_API_URL || 'http://127.0.0.1:8080';
let passed = 0;
let failed = 0;

function check(name, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`PASS  ${name}`);
  } else {
    failed += 1;
    console.log(`FAIL  ${name}${detail ? ` — ${detail}` : ''}`);
  }
}

async function request(method, path, { token, body, headers = {} } = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  return { status: res.status, data, headers: res.headers };
}

const ADMIN = { email: 'admin@jarvis.local', password: 'Jarvis#Admin2026!' };
const ANALYST = { email: 'analyst@jarvis.local', password: 'Jarvis#Analyst2026!' };
const VIEWER = { email: 'viewer@jarvis.local', password: 'Jarvis#Viewer2026!' };

// 1. Health + security headers
const health = await request('GET', '/api/v1/health');
check('health endpoint responds 200', health.status === 200);
check('X-Content-Type-Options: nosniff', health.headers.get('x-content-type-options') === 'nosniff');
check('X-Frame-Options: DENY', health.headers.get('x-frame-options') === 'DENY');
check('Cache-Control: no-store', health.headers.get('cache-control') === 'no-store');

// 1b. Account lockout (fake account to avoid locking demo users; before other logins hit the IP limit)
for (let i = 0; i < 5; i += 1) {
  await request('POST', '/api/v1/auth/login', { body: { email: 'locktest@jarvis.local', password: 'bad-password-123' } });
}
let r = await request('POST', '/api/v1/auth/login', { body: { email: 'locktest@jarvis.local', password: 'bad-password-123' } });
check('account locked after 5 failed attempts (423)', r.status === 423);

// 2. Login validation
r = await request('POST', '/api/v1/auth/login', { body: { email: ADMIN.email, password: 'wrong-password-123' } });
check('wrong password rejected 401', r.status === 401);
r = await request('POST', '/api/v1/auth/login', { body: { email: 'nobody@jarvis.local', password: 'whatever-123456' } });
check('unknown user rejected 401 with generic message', r.status === 401 && r.data.message === 'Неверный email или пароль');
r = await request('POST', '/api/v1/auth/login', { body: { email: ADMIN.email } });
check('missing password rejected 400', r.status === 400);

// 3. Valid logins
const adminLogin = await request('POST', '/api/v1/auth/login', { body: ADMIN });
check('admin login 200 with token', adminLogin.status === 200 && typeof adminLogin.data.token === 'string');
const adminToken = adminLogin.data.token;

const analystLogin = await request('POST', '/api/v1/auth/login', { body: ANALYST });
check('analyst login 200', analystLogin.status === 200);
const analystToken = analystLogin.data.token;

const viewerLogin = await request('POST', '/api/v1/auth/login', { body: VIEWER });
check('viewer login 200', viewerLogin.status === 200);
const viewerToken = viewerLogin.data.token;

// 4. Auth enforcement
r = await request('GET', '/api/v1/incidents');
check('incidents without token rejected 401', r.status === 401);
r = await request('GET', '/api/v1/threats');
check('threats without token rejected 401', r.status === 401);
r = await request('GET', '/api/v1/incidents', { token: `${adminToken.slice(0, -2)}xx` });
check('tampered JWT rejected 401', r.status === 401);
const parts = adminToken.split('.');
const forgedPayload = Buffer.from(JSON.stringify({ sub: 'x', role: 'admin', exp: 9999999999 })).toString('base64url');
r = await request('GET', '/api/v1/incidents', { token: `${parts[0]}.${forgedPayload}.${parts[2]}` });
check('forged JWT payload rejected 401', r.status === 401);
r = await request('GET', '/api/v1/auth/me', { token: adminToken });
check('/auth/me returns profile with role', r.status === 200 && r.data.role === 'admin' && !('passwordHash' in r.data));

// 5. Data access + RBAC
r = await request('GET', '/api/v1/incidents', { token: viewerToken });
check('viewer can list incidents', r.status === 200 && Array.isArray(r.data) && r.data.length === 5);
r = await request('GET', '/api/v1/incidents?severity=critical', { token: viewerToken });
check('incidents filter by severity works', r.status === 200 && r.data.every((i) => i.severity === 'critical'));
r = await request('POST', '/api/v1/incidents', { token: viewerToken, body: { title: 'test', description: 'x', severity: 'low' } });
check('viewer cannot create incident (403)', r.status === 403);
r = await request('POST', '/api/v1/incidents', { token: analystToken, body: { title: 'Security check incident', description: 'Created by automated check', severity: 'low' } });
check('analyst can create incident (201)', r.status === 201 && /^INC-\d{3}$/.test(r.data.id ?? ''));
const createdId = r.data?.id;
r = await request('GET', `/api/v1/incidents/${createdId}`, { token: viewerToken });
check('created incident readable by id', r.status === 200 && r.data.title === 'Security check incident');
r = await request('GET', '/api/v1/incidents/INC-999', { token: viewerToken });
check('nonexistent incident 404', r.status === 404);
r = await request('GET', "/api/v1/incidents/'%20OR%201=1--", { token: viewerToken });
check('injection-like id safely returns 404', r.status === 404);
r = await request('GET', '/api/v1/threats', { token: viewerToken });
check('threats list available to authenticated viewer', r.status === 200 && Array.isArray(r.data) && r.data.length > 0);
r = await request('POST', '/api/v1/incidents', { token: analystToken, body: { title: 'x', description: 'y', severity: 'invalid' } });
check('invalid severity rejected 400', r.status === 400);

// 6. Logout / token revocation
r = await request('POST', '/api/v1/auth/logout', { token: analystToken });
check('logout 200', r.status === 200);
r = await request('GET', '/api/v1/incidents', { token: analystToken });
check('revoked token rejected 401', r.status === 401);

// 7. CORS
r = await request('OPTIONS', '/api/v1/incidents', { headers: { Origin: 'http://evil.example', 'Access-Control-Request-Method': 'GET' } });
check('CORS preflight from foreign origin denied', r.status === 403);
r = await request('OPTIONS', '/api/v1/incidents', { headers: { Origin: 'http://localhost:3000', 'Access-Control-Request-Method': 'GET' } });
check('CORS preflight from localhost:3000 allowed', r.status === 204 && r.headers.get('access-control-allow-origin') === 'http://localhost:3000');

// 8. IP rate limit (10 attempts / 5 min)
let limited = false;
for (let i = 0; i < 15; i += 1) {
  const resp = await request('POST', '/api/v1/auth/login', { body: { email: `ratelimit${i}@jarvis.local`, password: 'bad-password-123' } });
  if (resp.status === 429) { limited = true; break; }
}
check('login rate limit triggers 429', limited);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
