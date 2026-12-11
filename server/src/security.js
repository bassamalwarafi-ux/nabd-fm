// Passwords, staff tokens, field encryption, PII scrubbing and rate limiting.
import { scryptSync, randomBytes, timingSafeEqual, createHmac, createHash, createCipheriv, createDecipheriv } from 'node:crypto';
import { config } from './config.js';

/* ---------- passwords (scrypt) ---------- */
export function hashPassword(pw) {
  const salt = randomBytes(16);
  const key = scryptSync(pw, salt, 64);
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}
export function verifyPassword(pw, stored) {
  const [alg, s, k] = String(stored).split('$');
  if (alg !== 'scrypt') return false;
  const key = scryptSync(pw, Buffer.from(s, 'base64'), 64);
  const want = Buffer.from(k, 'base64');
  return want.length === key.length && timingSafeEqual(key, want);
}

/* ---------- signed tokens (JWT, HS256) ---------- */
const b64u = b => Buffer.from(b).toString('base64url');
export function signToken(payload) {
  const head = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const exp = Math.floor(Date.now() / 1000) + config.tokenHours * 3600;
  const body = b64u(JSON.stringify({ ...payload, exp }));
  const sig = createHmac('sha256', config.authSecret).update(`${head}.${body}`).digest('base64url');
  return `${head}.${body}.${sig}`;
}
export function verifyToken(tok) {
  const [h, b, s] = String(tok || '').split('.');
  if (!h || !b || !s) return null;
  const want = createHmac('sha256', config.authSecret).update(`${h}.${b}`).digest('base64url');
  if (want.length !== s.length || !timingSafeEqual(Buffer.from(want), Buffer.from(s))) return null;
  try {
    const p = JSON.parse(Buffer.from(b, 'base64url').toString());
    return p.exp > Date.now() / 1000 ? p : null;
  } catch { return null; }
}

/* ---------- field encryption (AES-256-GCM) ---------- */
const dataKey = createHash('sha256').update(config.dataKey).digest();
export function encrypt(text) {
  if (!text) return null;
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', dataKey, iv);
  const enc = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return `${iv.toString('base64')}.${c.getAuthTag().toString('base64')}.${enc.toString('base64')}`;
}
export function decrypt(blob) {
  if (!blob) return null;
  try {
    const [iv, tag, enc] = blob.split('.').map(x => Buffer.from(x, 'base64'));
    const d = createDecipheriv('aes-256-gcm', dataKey, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(enc), d.final()]).toString('utf8');
  } catch { return null; }
}
export const maskPhone = p => (p ? p.replace(/\d(?=\d{3})/g, '•') : null);

/* ---------- hashes ---------- */
export const sha256 = s => createHash('sha256').update(String(s)).digest('hex');
export const voterKey = (deviceId, ip) => sha256(`${config.voterSalt}|${deviceId || ''}|${deviceId ? '' : ip}`);

/* ---------- PII scrubbing ----------
   Listeners are told not to write account or card numbers; anything that still looks like one
   (long digit runs, IBAN-like strings, OTP mentions with digits) is masked before storage. */
const arabicDigits = s => s.replace(/[٠-٩]/g, d => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)));
export function scrubPII(text) {
  let t = arabicDigits(String(text || ''));
  t = t.replace(/\b(?:\d[ -]?){12,19}\b/g, '[رقم محذوف]');            // card / account numbers
  t = t.replace(/\bYE\d{2}[A-Z0-9]{10,30}\b/gi, '[رقم حساب محذوف]');   // IBAN-like
  t = t.replace(/(رمز|كود|otp|pin)[^\d]{0,12}\d{4,8}/gi, '$1 [محذوف]'); // codes
  t = t.replace(/\b[\w.+-]+@[\w-]+\.[\w.]+\b/g, '[بريد محذوف]');
  return t.trim();
}
export const looksLikeCardNumber = text => /(?:\d[ -]?){12,19}/.test(arabicDigits(String(text || '')));

/* ---------- rate limiting (in-memory, per IP + bucket) ---------- */
const hits = new Map();
export function rateLimit(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now);
  hits.set(key, arr);
  if (hits.size > 50000) for (const [k, v] of hits) if (!v.length || now - v[v.length - 1] > 3600e3) hits.delete(k);
  return arr.length <= max;
}
