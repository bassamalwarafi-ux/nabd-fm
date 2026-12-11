// Minimal HTTP toolkit: router, JSON/body parsing, errors, CORS and static files.
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';
import { verifyToken, rateLimit } from './security.js';

export class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}
export const bad = (msg, extra) => new HttpError(400, msg, extra);

export function createRouter() {
  const routes = [];
  const add = (method, pattern, ...handlers) => {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '/?$');
    routes.push({ method, re, keys, handlers });
  };
  return {
    get: (p, ...h) => add('GET', p, ...h),
    post: (p, ...h) => add('POST', p, ...h),
    put: (p, ...h) => add('PUT', p, ...h),
    del: (p, ...h) => add('DELETE', p, ...h),
    match(method, pathname) {
      let allowed = false;
      for (const r of routes) {
        const m = r.re.exec(pathname);
        if (!m) continue;
        allowed = true;
        if (r.method !== method) continue;
        const params = {};
        r.keys.forEach((k, i) => (params[k] = decodeURIComponent(m[i + 1])));
        return { handlers: r.handlers, params };
      }
      return allowed ? 'method' : null;
    },
  };
}

export function clientIp(req) {
  if (config.trustProxy) {
    const f = req.headers['x-forwarded-for'];
    if (f) return String(f).split(',')[0].trim();
  }
  return req.socket.remoteAddress || '';
}

export function readBody(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => {
      size += c.length;
      if (size > limit) { reject(new HttpError(413, 'الطلب أكبر من الحد المسموح')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

export async function readJson(req) {
  const ct = req.headers['content-type'] || '';
  if (!ct.includes('application/json')) throw new HttpError(415, 'يجب إرسال JSON');
  const buf = await readBody(req);
  try { return JSON.parse(buf.toString('utf8') || '{}'); }
  catch { throw bad('JSON غير صالح'); }
}

export function send(res, status, data, headers = {}) {
  const body = data === undefined ? '' : JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}

/* ---------- middleware helpers ---------- */
export const auth = (...roles) => ctx => {
  const h = ctx.req.headers.authorization || '';
  const user = verifyToken(h.startsWith('Bearer ') ? h.slice(7) : '');
  if (!user) throw new HttpError(401, 'يلزم تسجيل الدخول');
  if (roles.length && !roles.includes(user.role)) throw new HttpError(403, 'لا تملك صلاحية لهذا الإجراء');
  // Re-check the account is still active on every request.
  const row = ctx.db.prepare('SELECT active, bank_id FROM users WHERE id = ?').get(user.sub);
  if (!row || !row.active) throw new HttpError(401, 'الحساب غير مفعّل');
  ctx.user = { ...user, bank_id: row.bank_id };
};
export const limit = (bucket, max, windowMs) => ctx => {
  if (!rateLimit(`${bucket}|${ctx.ip}`, max, windowMs)) throw new HttpError(429, 'محاولات كثيرة، حاول لاحقاً');
};

/* ---------- validation ---------- */
export function str(v, name, { min = 1, max = 2000, optional = false, oneOf } = {}) {
  if (v === undefined || v === null || v === '') {
    if (optional) return null;
    throw bad(`الحقل ${name} مطلوب`, { field: name });
  }
  const s = String(v).trim();
  if (s.length < min) throw bad(`الحقل ${name} قصير جداً`, { field: name });
  if (s.length > max) throw bad(`الحقل ${name} طويل جداً`, { field: name });
  if (oneOf && !oneOf.includes(s)) throw bad(`قيمة غير مقبولة في ${name}`, { field: name });
  return s;
}
export const int = (v, name, { min = -Infinity, max = Infinity, optional = false } = {}) => {
  if ((v === undefined || v === null || v === '') && optional) return null;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw bad(`قيمة غير صالحة في ${name}`, { field: name });
  return n;
};

/* ---------- CORS & security headers ---------- */
export function corsHeaders(req) {
  const origin = req.headers.origin;
  if (!origin || !config.corsOrigins.includes(origin)) return {};
  return {
    'Access-Control-Allow-Origin': origin,
    'Vary': 'Origin',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Device-Id',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  };
}
export const securityHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'SAMEORIGIN',
  'Permissions-Policy': 'camera=(), geolocation=()',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob: https:; connect-src 'self'",
};

/* ---------- static files for the website ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.webp': 'image/webp', '.ico': 'image/x-icon', '.json': 'application/json' };
export function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const file = path.resolve(config.webDir, rel);
  if (!file.startsWith(path.resolve(config.webDir) + path.sep)) return false;
  let stat;
  try { stat = fs.statSync(file); } catch { return false; }
  if (!stat.isFile()) return false;
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Content-Length': stat.size, 'Cache-Control': rel.endsWith('.html') ? 'no-cache' : 'public, max-age=86400', ...securityHeaders });
  if (req.method === 'HEAD') { res.end(); return true; }
  fs.createReadStream(file).pipe(res);
  return true;
}
