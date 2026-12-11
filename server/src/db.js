// SQLite storage via Node's built-in node:sqlite (no external packages).
// The SQL is kept portable so it can move to PostgreSQL later with minor changes.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';

export function openDb(file = config.dbPath) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  migrate(db);
  return db;
}

const MIGRATIONS = [
`CREATE TABLE banks (
  id INTEGER PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'bank' CHECK (kind IN ('bank','wallet','exchange','mfi')),
  sponsor_package TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','editor','bank_agent')),
  bank_id INTEGER REFERENCES banks(id),
  pass_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (role <> 'bank_agent' OR bank_id IS NOT NULL)
);
CREATE TABLE tickets (
  id INTEGER PRIMARY KEY,
  ref TEXT UNIQUE NOT NULL,
  pin_hash TEXT NOT NULL,
  type TEXT NOT NULL,
  category TEXT NOT NULL,
  governorate TEXT NOT NULL,
  bank_id INTEGER REFERENCES banks(id),
  bank_text TEXT,
  message TEXT NOT NULL,
  phone_enc TEXT,
  reply_channel TEXT NOT NULL,
  consent_air INTEGER NOT NULL DEFAULT 0,
  consent_share INTEGER NOT NULL,
  stage INTEGER NOT NULL DEFAULT 1 CHECK (stage BETWEEN 0 AND 5), -- number of completed steps out of 5
  outcome TEXT CHECK (outcome IN ('resolved','escalated_cby','unresolved','rejected')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  referred_at TEXT,
  responded_at TEXT,
  closed_at TEXT
);
CREATE INDEX tickets_bank ON tickets(bank_id, stage);
CREATE TABLE ticket_events (
  id INTEGER PRIMARY KEY,
  ticket_id INTEGER NOT NULL REFERENCES tickets(id),
  stage INTEGER NOT NULL,
  note TEXT,
  public INTEGER NOT NULL DEFAULT 0,
  actor_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE questions (
  id INTEGER PRIMARY KEY,
  category TEXT NOT NULL,
  body TEXT NOT NULL,
  bank_id INTEGER REFERENCES banks(id),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','published','rejected')),
  votes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  published_at TEXT
);
CREATE TABLE answers (
  id INTEGER PRIMARY KEY,
  question_id INTEGER UNIQUE NOT NULL REFERENCES questions(id),
  body TEXT NOT NULL,
  bank_id INTEGER REFERENCES banks(id),
  by_label TEXT NOT NULL,
  agent_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE question_votes (
  question_id INTEGER NOT NULL REFERENCES questions(id),
  voter TEXT NOT NULL,
  PRIMARY KEY (question_id, voter)
);
CREATE TABLE schedule (
  id INTEGER PRIMARY KEY,
  start_h REAL NOT NULL,
  end_h REAL NOT NULL,
  name TEXT NOT NULL,
  segments TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '',
  sponsor_note TEXT NOT NULL DEFAULT '',
  color TEXT NOT NULL DEFAULT '#E8B04B'
);
CREATE TABLE polls (
  id INTEGER PRIMARY KEY,
  question TEXT NOT NULL,
  options TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE poll_votes (
  poll_id INTEGER NOT NULL REFERENCES polls(id),
  voter TEXT NOT NULL,
  option_idx INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (poll_id, voter)
);
CREATE TABLE opinions (
  id INTEGER PRIMARY KEY,
  body TEXT,
  place TEXT,
  audio_file TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','aired')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE leads (
  id INTEGER PRIMARY KEY,
  org TEXT NOT NULL,
  contact_name TEXT NOT NULL,
  contact TEXT NOT NULL,
  package TEXT NOT NULL,
  note TEXT,
  status TEXT NOT NULL DEFAULT 'new',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  actor_id INTEGER,
  action TEXT NOT NULL,
  entity TEXT NOT NULL,
  entity_id TEXT,
  meta TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);`,
];

function migrate(db) {
  db.exec('CREATE TABLE IF NOT EXISTS _migrations (n INTEGER PRIMARY KEY, at TEXT DEFAULT (datetime(\'now\')))');
  const done = db.prepare('SELECT COALESCE(MAX(n),0) AS n FROM _migrations').get().n;
  MIGRATIONS.slice(done).forEach((sql, i) => {
    tx(db, () => {
      db.exec(sql);
      db.prepare('INSERT INTO _migrations (n) VALUES (?)').run(done + i + 1);
    });
  });
}

export function tx(db, fn) {
  db.exec('BEGIN');
  try { const r = fn(); db.exec('COMMIT'); return r; }
  catch (e) { db.exec('ROLLBACK'); throw e; }
}

export function audit(db, actorId, action, entity, entityId, meta) {
  db.prepare('INSERT INTO audit (actor_id, action, entity, entity_id, meta) VALUES (?,?,?,?,?)')
    .run(actorId ?? null, action, entity, entityId == null ? null : String(entityId), meta ? JSON.stringify(meta) : null);
}
