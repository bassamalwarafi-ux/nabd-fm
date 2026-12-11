// Central configuration, read once from environment variables.
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const env = process.env;

const isProd = env.NODE_ENV === 'production';

function secret(name) {
  if (env[name]) return env[name];
  if (isProd) throw new Error(`${name} must be set in production`);
  // Dev only: a random secret per process (tokens and encrypted data won't survive a restart).
  return randomBytes(32).toString('hex');
}

export const config = {
  isProd,
  port: Number(env.PORT || 8080),
  host: env.HOST || '0.0.0.0',
  dbPath: env.DB_PATH || path.join(root, 'data', 'nabd.db'),
  uploadDir: env.UPLOAD_DIR || path.join(root, 'data', 'uploads'),
  webDir: env.WEB_DIR || path.resolve(root, '..', 'web'),
  // Signs staff login tokens.
  authSecret: secret('AUTH_SECRET'),
  // Encrypts phone numbers at rest (AES-256-GCM).
  dataKey: secret('DATA_KEY'),
  // Salts the anonymous voter fingerprint.
  voterSalt: secret('VOTER_SALT'),
  tokenHours: Number(env.TOKEN_HOURS || 12),
  streamUrl: env.STREAM_URL || '',
  corsOrigins: (env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean),
  demo: env.NABD_DEMO === '1',
  adminEmail: env.ADMIN_EMAIL || 'admin@nabd.fm',
  adminPassword: env.ADMIN_PASSWORD || '',
  maxAudioBytes: Number(env.MAX_AUDIO_BYTES || 3 * 1024 * 1024),
  trustProxy: env.TRUST_PROXY === '1',
};
