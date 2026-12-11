// All API routes. Public routes need no login; /api/staff/* need a staff token.
import fs from 'node:fs';
import path from 'node:path';
import { randomInt, randomUUID } from 'node:crypto';
import { config } from './config.js';
import { tx, audit } from './db.js';
import { createRouter, readJson, readBody, auth, limit, str, int, bad, HttpError } from './http.js';
import { hashPassword, verifyPassword, signToken, encrypt, decrypt, maskPhone, sha256, voterKey, scrubPII, looksLikeCardNumber } from './security.js';

export const TICKET_TYPES = ['شكوى', 'استفسار', 'اقتراح', 'بلاغ احتيال'];
export const CATEGORIES = ['المحافظ الإلكترونية', 'الحوالات', 'الحسابات والرسوم', 'الصراف الآلي والبطاقات', 'التمويل والقروض', 'خدمة العملاء والتأخير', 'أخرى'];
export const Q_CATEGORIES = ['الاحتيال', 'المحافظ', 'الحسابات', 'الحوالات', 'الصراف', 'التمويل', 'أخرى'];
export const GOVERNORATES = ['عدن', 'لحج', 'أبين', 'الضالع', 'تعز', 'حضرموت', 'شبوة', 'المهرة', 'مأرب', 'سقطرى', 'أخرى'];
export const CHANNELS = ['على الهواء دون ذكر اسمي', 'اتصال من الجهة المعنية', 'رسالة نصية بالرقم المرجعي'];
// Stage = number of completed steps (see web/index.html "flow").
export const STAGES = ['استلام الطلب', 'مراجعة تحريرية', 'إحالة لنقطة الاتصال', 'رد الجهة', 'متابعة وإغلاق'];
const MIN = 60e3;

const newRef = db => {
  const yy = String(new Date().getUTCFullYear()).slice(2);
  for (;;) {
    const ref = `NBD-${yy}-${randomInt(100000, 999999)}`;
    if (!db.prepare('SELECT 1 FROM tickets WHERE ref = ?').get(ref)) return ref;
  }
};
const parseSchedule = r => ({ id: r.id, start: r.start_h, end: r.end_h, name: r.name, segments: JSON.parse(r.segments), description: r.description, sponsorNote: r.sponsor_note, color: r.color });
const monthRange = m => {
  const [y, mo] = (m || new Date().toISOString().slice(0, 7)).split('-').map(Number);
  if (!y || !mo || mo > 12) throw bad('صيغة الشهر YYYY-MM');
  const from = `${y}-${String(mo).padStart(2, '0')}-01`;
  const to = mo === 12 ? `${y + 1}-01-01` : `${y}-${String(mo + 1).padStart(2, '0')}-01`;
  return { from, to, label: from.slice(0, 7) };
};
// Small counts are suppressed in reports so no single listener can be singled out.
const kAnon = rows => rows.map(r => ({ ...r, n: r.n < 3 ? '<3' : r.n }));

export function buildRoutes() {
  const r = createRouter();

  /* ================= public ================= */
  r.get('/api/health', ({ db }) => ({ ok: true, db: !!db.prepare('SELECT 1 AS x').get().x, time: new Date().toISOString() }));

  r.get('/api/stream', () => ({ url: config.streamUrl || null, live: !!config.streamUrl }));

  r.get('/api/schedule', ({ db }) => db.prepare('SELECT * FROM schedule ORDER BY start_h').all().map(parseSchedule));

  r.get('/api/banks', ({ db }) => db.prepare('SELECT id, name, kind FROM banks WHERE active = 1 ORDER BY name').all());

  r.get('/api/meta', () => ({ types: TICKET_TYPES, categories: CATEGORIES, questionCategories: Q_CATEGORIES, governorates: GOVERNORATES, channels: CHANNELS, stages: STAGES }));

  r.get('/api/stats', ({ db }) => {
    const { from, to } = monthRange();
    const q = db.prepare(`SELECT COUNT(*) n, SUM(a.id IS NOT NULL) answered, AVG((julianday(a.created_at)-julianday(q.published_at))*24) hrs
      FROM questions q LEFT JOIN answers a ON a.question_id=q.id WHERE q.status='published' AND q.created_at>=? AND q.created_at<?`).get(from, to);
    const banks = db.prepare('SELECT COUNT(*) n FROM banks WHERE active=1').get().n;
    return { questionsThisMonth: q.n, answerRate: q.n ? Math.round((q.answered / q.n) * 100) : 0, avgAnswerHours: q.hrs ? Math.round(q.hrs) : null, participatingBanks: banks };
  });

  // --- صوتك مسموع: tickets ---
  r.post('/api/tickets', limit('ticket', 5, 30 * MIN), async ({ db, req }) => {
    const b = await readJson(req);
    const type = str(b.type, 'type', { oneOf: TICKET_TYPES });
    const category = str(b.category, 'category', { oneOf: CATEGORIES });
    const governorate = str(b.governorate, 'governorate', { oneOf: GOVERNORATES });
    const raw = str(b.message, 'message', { min: 15, max: 2000 });
    if (looksLikeCardNumber(raw)) throw bad('يبدو أن الرسالة تحتوي رقم حساب أو بطاقة — احذفه حفاظاً على أمانك', { field: 'message' });
    if (b.consentShare !== true) throw bad('الموافقة على مشاركة الطلب مع الجهة المعنية مطلوبة', { field: 'consentShare' });
    const channel = str(b.channel, 'channel', { oneOf: CHANNELS });
    const phone = b.phone ? str(b.phone, 'phone', { max: 20 }).replace(/[^\d+]/g, '') : null;
    if (phone && !/^\+?\d{7,15}$/.test(phone)) throw bad('رقم الهاتف غير صالح', { field: 'phone' });
    if (channel !== CHANNELS[0] && !phone) throw bad('طريقة الرد المختارة تحتاج رقم هاتف', { field: 'phone' });
    const bankId = int(b.bankId, 'bankId', { min: 1, optional: true });
    if (bankId && !db.prepare('SELECT 1 FROM banks WHERE id=? AND active=1').get(bankId)) throw bad('الجهة غير موجودة', { field: 'bankId' });
    const ref = newRef(db);
    const pin = String(randomInt(0, 1e6)).padStart(6, '0');
    tx(db, () => {
      const t = db.prepare(`INSERT INTO tickets (ref, pin_hash, type, category, governorate, bank_id, bank_text, message, phone_enc, reply_channel, consent_air, consent_share, stage)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,1,1)`).run(ref, sha256(pin), type, category, governorate, bankId, str(b.bankText, 'bankText', { optional: true, max: 120 }), scrubPII(raw), encrypt(phone), channel, b.consentAir === true ? 1 : 0);
      db.prepare('INSERT INTO ticket_events (ticket_id, stage, note, public) VALUES (?,1,?,1)').run(t.lastInsertRowid, 'تم استلام الطلب');
    });
    return [201, { ref, pin, stage: 1, stages: STAGES }];
  });

  r.post('/api/tickets/track', limit('track', 20, 10 * MIN), async ({ db, req }) => {
    const b = await readJson(req);
    const ref = str(b.ref, 'ref', { max: 20 }).toUpperCase();
    const pin = str(b.pin, 'pin', { max: 8 });
    const t = db.prepare('SELECT id, ref, pin_hash, type, category, stage, outcome, created_at FROM tickets WHERE ref = ?').get(ref);
    if (!t || t.pin_hash !== sha256(pin)) throw new HttpError(404, 'لم نجد طلباً بهذا الرقم والرمز');
    const events = db.prepare('SELECT stage, note, created_at FROM ticket_events WHERE ticket_id=? AND public=1 ORDER BY id').all(t.id);
    return { ref: t.ref, type: t.type, category: t.category, stage: t.stage, outcome: t.outcome, createdAt: t.created_at, events, stages: STAGES };
  });

  // --- البنوك تجيب: public Q&A ---
  r.get('/api/questions', ({ db, url }) => {
    const cat = url.searchParams.get('category');
    const rows = db.prepare(`SELECT q.id, q.category, q.body, q.votes, q.published_at, COALESCE(b.name,'كل البنوك') AS "to",
        a.body AS answer, a.by_label, ROUND((julianday(a.created_at)-julianday(q.published_at))*24) AS hours
      FROM questions q LEFT JOIN banks b ON b.id=q.bank_id LEFT JOIN answers a ON a.question_id=q.id
      WHERE q.status='published' AND (? IS NULL OR q.category=?) ORDER BY q.votes DESC, q.id DESC LIMIT 200`).all(cat, cat);
    return rows.map(x => ({ id: x.id, category: x.category, question: x.body, to: x.to, votes: x.votes, answer: x.answer ? { body: x.answer, by: x.by_label, hours: Math.max(1, x.hours || 1) } : null }));
  });

  r.post('/api/questions', limit('question', 5, 30 * MIN), async ({ db, req }) => {
    const b = await readJson(req);
    const body = str(b.question, 'question', { min: 10, max: 400 });
    if (looksLikeCardNumber(body)) throw bad('لا تكتب أرقام حسابات أو بطاقات في سؤال عام');
    const category = str(b.category, 'category', { optional: true, oneOf: Q_CATEGORIES }) || 'أخرى';
    const bankId = int(b.bankId, 'bankId', { min: 1, optional: true });
    const q = db.prepare('INSERT INTO questions (category, body, bank_id) VALUES (?,?,?)').run(category, scrubPII(body), bankId);
    return [201, { id: Number(q.lastInsertRowid), status: 'pending', message: 'سيُنشر سؤالك بعد المراجعة التحريرية' }];
  });

  r.post('/api/questions/:id/vote', limit('qvote', 60, 10 * MIN), ({ db, req, params, ip }) => {
    const id = int(params.id, 'id', { min: 1 });
    if (!db.prepare("SELECT 1 FROM questions WHERE id=? AND status='published'").get(id)) throw new HttpError(404, 'السؤال غير موجود');
    const voter = voterKey(req.headers['x-device-id'], ip);
    return tx(db, () => {
      const had = db.prepare('DELETE FROM question_votes WHERE question_id=? AND voter=?').run(id, voter).changes;
      if (!had) db.prepare('INSERT INTO question_votes (question_id, voter) VALUES (?,?)').run(id, voter);
      db.prepare('UPDATE questions SET votes = votes + ? WHERE id=?').run(had ? -1 : 1, id);
      return { voted: !had, votes: db.prepare('SELECT votes FROM questions WHERE id=?').get(id).votes };
    });
  });

  // --- نبض الشارع: poll + opinions ---
  r.get('/api/polls/active', ({ db, req, ip }) => {
    const p = db.prepare('SELECT * FROM polls WHERE active=1 ORDER BY id DESC LIMIT 1').get();
    if (!p) return null;
    const opts = JSON.parse(p.options);
    const counts = Array(opts.length).fill(0);
    db.prepare('SELECT option_idx i, COUNT(*) n FROM poll_votes WHERE poll_id=? GROUP BY option_idx').all(p.id).forEach(x => (counts[x.i] = x.n));
    const mine = db.prepare('SELECT option_idx i FROM poll_votes WHERE poll_id=? AND voter=?').get(p.id, voterKey(req.headers['x-device-id'], ip));
    return { id: p.id, question: p.question, options: opts, counts, total: counts.reduce((a, b) => a + b, 0), myVote: mine ? mine.i : null };
  });

  r.post('/api/polls/:id/vote', limit('pvote', 10, 10 * MIN), async ({ db, req, params, ip }) => {
    const id = int(params.id, 'id', { min: 1 });
    const p = db.prepare('SELECT options FROM polls WHERE id=? AND active=1').get(id);
    if (!p) throw new HttpError(404, 'الاستطلاع غير متاح');
    const b = await readJson(req);
    const opt = int(b.option, 'option', { min: 0, max: JSON.parse(p.options).length - 1 });
    db.prepare(`INSERT INTO poll_votes (poll_id, voter, option_idx) VALUES (?,?,?)
      ON CONFLICT(poll_id, voter) DO UPDATE SET option_idx=excluded.option_idx`).run(id, voterKey(req.headers['x-device-id'], ip), opt);
    return { ok: true };
  });

  r.get('/api/opinions', ({ db }) => db.prepare("SELECT id, body, place, created_at FROM opinions WHERE status IN ('approved','aired') AND body IS NOT NULL ORDER BY id DESC LIMIT 50").all());

  r.post('/api/opinions', limit('opinion', 5, 30 * MIN), async ({ db, req }) => {
    const b = await readJson(req);
    const body = scrubPII(str(b.body, 'body', { min: 3, max: 160 }));
    const place = str(b.place, 'place', { optional: true, max: 40 });
    const o = db.prepare('INSERT INTO opinions (body, place) VALUES (?,?)').run(body, place);
    return [201, { id: Number(o.lastInsertRowid), status: 'pending' }];
  });

  r.post('/api/opinions/audio', limit('audio', 3, 60 * MIN), async ({ db, req }) => {
    const ct = String(req.headers['content-type'] || '');
    const ext = { 'audio/mpeg': 'mp3', 'audio/mp4': 'm4a', 'audio/x-m4a': 'm4a', 'audio/aac': 'aac', 'audio/ogg': 'ogg', 'audio/webm': 'webm', 'audio/wav': 'wav', 'audio/x-wav': 'wav', 'audio/amr': 'amr', 'audio/3gpp': '3gp' }[ct.split(';')[0].trim()];
    if (!ext) throw new HttpError(415, 'صيغة الصوت غير مدعومة');
    const buf = await readBody(req, config.maxAudioBytes);
    if (buf.length < 1000) throw bad('التسجيل فارغ أو قصير جداً');
    fs.mkdirSync(config.uploadDir, { recursive: true });
    const name = `${randomUUID()}.${ext}`;
    fs.writeFileSync(path.join(config.uploadDir, name), buf);
    const o = db.prepare('INSERT INTO opinions (audio_file, place) VALUES (?,?)').run(name, null);
    return [201, { id: Number(o.lastInsertRowid), status: 'pending' }];
  });

  // --- partnership leads ---
  r.post('/api/leads', limit('lead', 5, 60 * MIN), async ({ db, req }) => {
    const b = await readJson(req);
    const l = db.prepare('INSERT INTO leads (org, contact_name, contact, package, note) VALUES (?,?,?,?,?)').run(
      str(b.org, 'org', { max: 160 }), str(b.contactName, 'contactName', { max: 120 }), str(b.contact, 'contact', { max: 160 }),
      str(b.package, 'package', { max: 120 }), str(b.note, 'note', { optional: true, max: 1000 }));
    return [201, { id: Number(l.lastInsertRowid) }];
  });

  /* ================= staff auth ================= */
  r.post('/api/auth/login', limit('login', 10, 15 * MIN), async ({ db, req, ip }) => {
    const b = await readJson(req);
    const email = str(b.email, 'email', { max: 160 }).toLowerCase();
    const u = db.prepare('SELECT * FROM users WHERE email=? AND active=1').get(email);
    if (!u || !verifyPassword(String(b.password || ''), u.pass_hash)) {
      audit(db, null, 'login_failed', 'user', email, { ip });
      throw new HttpError(401, 'البريد أو كلمة المرور غير صحيحة');
    }
    audit(db, u.id, 'login', 'user', u.id, { ip });
    const bank = u.bank_id ? db.prepare('SELECT name FROM banks WHERE id=?').get(u.bank_id) : null;
    return { token: signToken({ sub: u.id, role: u.role, name: u.name }), user: { id: u.id, name: u.name, role: u.role, bank: bank?.name || null } };
  });

  r.get('/api/auth/me', auth(), ({ db, user }) => {
    const u = db.prepare('SELECT u.id, u.name, u.email, u.role, b.name bank FROM users u LEFT JOIN banks b ON b.id=u.bank_id WHERE u.id=?').get(user.sub);
    return u;
  });

  /* ================= staff: tickets ================= */
  const ticketScope = (user) => user.role === 'bank_agent'
    ? { where: 'AND t.bank_id = ? AND t.stage >= 3 AND t.consent_share = 1', args: [user.bank_id] }
    : { where: '', args: [] };

  r.get('/api/staff/tickets', auth('admin', 'editor', 'bank_agent'), ({ db, user, url }) => {
    const s = ticketScope(user);
    const stage = url.searchParams.get('stage');
    const rows = db.prepare(`SELECT t.ref, t.type, t.category, t.governorate, t.stage, t.outcome, t.reply_channel, t.consent_air, t.created_at, t.referred_at,
        COALESCE(b.name, t.bank_text) bank FROM tickets t LEFT JOIN banks b ON b.id=t.bank_id
        WHERE 1=1 ${s.where} ${stage ? 'AND t.stage = ?' : ''} ORDER BY t.id DESC LIMIT 300`).all(...s.args, ...(stage ? [Number(stage)] : []));
    return rows;
  });

  const loadTicket = (db, user, ref) => {
    const s = ticketScope(user);
    const t = db.prepare(`SELECT t.*, COALESCE(b.name, t.bank_text) bank FROM tickets t LEFT JOIN banks b ON b.id=t.bank_id WHERE t.ref=? ${s.where}`).get(ref, ...s.args);
    if (!t) throw new HttpError(404, 'الطلب غير موجود أو خارج صلاحيتك');
    return t;
  };

  r.get('/api/staff/tickets/:ref', auth('admin', 'editor', 'bank_agent'), ({ db, user, params }) => {
    const t = loadTicket(db, user, params.ref);
    const phone = decrypt(t.phone_enc);
    // Bank agents see the number only when the listener asked to be called or texted.
    const showPhone = user.role === 'bank_agent' && t.reply_channel !== CHANNELS[0];
    audit(db, user.sub, 'view', 'ticket', t.ref);
    const events = db.prepare('SELECT e.stage, e.note, e.public, e.created_at, u.name actor FROM ticket_events e LEFT JOIN users u ON u.id=e.actor_id WHERE e.ticket_id=? ORDER BY e.id').all(t.id);
    return { ref: t.ref, type: t.type, category: t.category, governorate: t.governorate, bank: t.bank, bankId: t.bank_id, message: t.message, phone: showPhone ? phone : maskPhone(phone), replyChannel: t.reply_channel, consentAir: !!t.consent_air, stage: t.stage, outcome: t.outcome, createdAt: t.created_at, events };
  });

  r.post('/api/staff/tickets/:ref/refer', auth('admin', 'editor'), async ({ db, user, params, req }) => {
    const t = loadTicket(db, user, params.ref);
    if (t.stage >= 3) throw bad('الطلب مُحال مسبقاً');
    const b = await readJson(req);
    const bankId = int(b.bankId, 'bankId', { min: 1 });
    if (!db.prepare('SELECT 1 FROM banks WHERE id=? AND active=1').get(bankId)) throw bad('الجهة غير موجودة');
    const message = b.message ? scrubPII(str(b.message, 'message', { min: 10, max: 2000 })) : t.message;
    tx(db, () => {
      db.prepare("UPDATE tickets SET bank_id=?, message=?, stage=3, referred_at=datetime('now') WHERE id=?").run(bankId, message, t.id);
      db.prepare('INSERT INTO ticket_events (ticket_id, stage, note, public, actor_id) VALUES (?,2,?,1,?),(?,3,?,1,?)')
        .run(t.id, 'تمت المراجعة التحريرية', user.sub, t.id, 'أُحيل الطلب إلى نقطة الاتصال المخوّلة', user.sub);
      audit(db, user.sub, 'refer', 'ticket', t.ref, { bankId });
    });
    return { ok: true, stage: 3 };
  });

  r.post('/api/staff/tickets/:ref/respond', auth('bank_agent'), async ({ db, user, params, req }) => {
    const t = loadTicket(db, user, params.ref);
    if (t.stage !== 3) throw bad('لا يمكن الرد على هذا الطلب الآن');
    const b = await readJson(req);
    const note = scrubPII(str(b.response, 'response', { min: 10, max: 2000 }));
    tx(db, () => {
      db.prepare("UPDATE tickets SET stage=4, responded_at=datetime('now') WHERE id=?").run(t.id);
      db.prepare('INSERT INTO ticket_events (ticket_id, stage, note, public, actor_id) VALUES (?,4,?,1,?)').run(t.id, note, user.sub);
      audit(db, user.sub, 'respond', 'ticket', t.ref);
    });
    return { ok: true, stage: 4 };
  });

  r.post('/api/staff/tickets/:ref/close', auth('admin', 'editor'), async ({ db, user, params, req }) => {
    const t = loadTicket(db, user, params.ref);
    if (t.stage === 5) throw bad('الطلب مغلق');
    const b = await readJson(req);
    const outcome = str(b.outcome, 'outcome', { oneOf: ['resolved', 'escalated_cby', 'unresolved', 'rejected'] });
    const note = { resolved: 'تم حل الطلب', escalated_cby: 'نوصيك بالتصعيد إلى إدارة حماية العملاء بالبنك المركزي', unresolved: 'أُغلق الطلب دون حل — يمكنك التصعيد للبنك المركزي', rejected: 'لم يُقبل الطلب لعدم اكتمال المعلومات' }[outcome];
    tx(db, () => {
      db.prepare("UPDATE tickets SET stage=5, outcome=?, closed_at=datetime('now') WHERE id=?").run(outcome, t.id);
      db.prepare('INSERT INTO ticket_events (ticket_id, stage, note, public, actor_id) VALUES (?,5,?,1,?)').run(t.id, str(b.note, 'note', { optional: true, max: 500 }) || note, user.sub);
      audit(db, user.sub, 'close', 'ticket', t.ref, { outcome });
    });
    return { ok: true, stage: 5 };
  });

  r.post('/api/staff/tickets/:ref/note', auth('admin', 'editor', 'bank_agent'), async ({ db, user, params, req }) => {
    const t = loadTicket(db, user, params.ref);
    const b = await readJson(req);
    db.prepare('INSERT INTO ticket_events (ticket_id, stage, note, public, actor_id) VALUES (?,?,?,0,?)').run(t.id, t.stage, scrubPII(str(b.note, 'note', { max: 1000 })), user.sub);
    return [201, { ok: true }];
  });

  /* ================= staff: questions ================= */
  r.get('/api/staff/questions', auth('admin', 'editor', 'bank_agent'), ({ db, user, url }) => {
    if (user.role === 'bank_agent') {
      return db.prepare(`SELECT q.id, q.category, q.body, q.votes, q.created_at FROM questions q LEFT JOIN answers a ON a.question_id=q.id
        WHERE q.status='published' AND a.id IS NULL AND (q.bank_id IS NULL OR q.bank_id=?) ORDER BY q.votes DESC`).all(user.bank_id);
    }
    const status = url.searchParams.get('status') || 'pending';
    return db.prepare(`SELECT q.id, q.category, q.body, q.status, q.votes, q.created_at, q.bank_id, COALESCE(b.name,'كل البنوك') "to", a.id IS NOT NULL answered
      FROM questions q LEFT JOIN banks b ON b.id=q.bank_id LEFT JOIN answers a ON a.question_id=q.id WHERE q.status=? ORDER BY q.id DESC LIMIT 300`).all(status);
  });

  r.post('/api/staff/questions/:id/moderate', auth('admin', 'editor'), async ({ db, user, params, req }) => {
    const id = int(params.id, 'id', { min: 1 });
    const b = await readJson(req);
    const action = str(b.action, 'action', { oneOf: ['publish', 'reject'] });
    const q = db.prepare('SELECT * FROM questions WHERE id=?').get(id);
    if (!q) throw new HttpError(404, 'السؤال غير موجود');
    const category = str(b.category, 'category', { optional: true, oneOf: Q_CATEGORIES }) || q.category;
    const body = b.body ? scrubPII(str(b.body, 'body', { min: 10, max: 400 })) : q.body;
    const bankId = b.bankId === null ? null : int(b.bankId, 'bankId', { min: 1, optional: true }) ?? q.bank_id;
    db.prepare(`UPDATE questions SET status=?, category=?, body=?, bank_id=?, published_at=CASE WHEN ?='published' THEN datetime('now') ELSE published_at END WHERE id=?`)
      .run(action === 'publish' ? 'published' : 'rejected', category, body, bankId, action === 'publish' ? 'published' : '', id);
    audit(db, user.sub, action, 'question', id);
    return { ok: true };
  });

  r.post('/api/staff/questions/:id/answer', auth('bank_agent', 'admin', 'editor'), async ({ db, user, params, req }) => {
    const id = int(params.id, 'id', { min: 1 });
    const q = db.prepare("SELECT * FROM questions WHERE id=? AND status='published'").get(id);
    if (!q) throw new HttpError(404, 'السؤال غير موجود');
    if (user.role === 'bank_agent' && q.bank_id && q.bank_id !== user.bank_id) throw new HttpError(403, 'السؤال موجّه لجهة أخرى');
    if (db.prepare('SELECT 1 FROM answers WHERE question_id=?').get(id)) throw new HttpError(409, 'تمت الإجابة مسبقاً');
    const b = await readJson(req);
    const body = scrubPII(str(b.answer, 'answer', { min: 10, max: 1500 }));
    let label = 'نقطة الاتصال المخوّلة';
    if (user.role === 'bank_agent') label += ' · ' + db.prepare('SELECT name FROM banks WHERE id=?').get(user.bank_id).name;
    else label = str(b.byLabel, 'byLabel', { optional: true, max: 80 }) || 'رد مشترك من البنوك المشاركة';
    db.prepare('INSERT INTO answers (question_id, body, bank_id, by_label, agent_id) VALUES (?,?,?,?,?)').run(id, body, user.bank_id ?? null, label, user.sub);
    audit(db, user.sub, 'answer', 'question', id);
    return [201, { ok: true }];
  });

  /* ================= staff: content ================= */
  r.put('/api/staff/schedule', auth('admin', 'editor'), async ({ db, user, req }) => {
    const b = await readJson(req);
    if (!Array.isArray(b) || !b.length || b.length > 30) throw bad('أرسل مصفوفة البرامج');
    const rows = b.map((p, i) => {
      const start = Number(p.start), end = Number(p.end);
      if (!(start >= 0 && end <= 24 && end > start)) throw bad(`توقيت غير صالح في البرنامج ${i + 1}`);
      return [start, end, str(p.name, 'name', { max: 80 }), JSON.stringify((p.segments || []).map(s => String(s).slice(0, 60)).slice(0, 10)),
        str(p.description, 'description', { optional: true, max: 300 }) || '', str(p.sponsorNote, 'sponsorNote', { optional: true, max: 200 }) || '',
        /^#[0-9a-f]{6}$/i.test(p.color) ? p.color : '#E8B04B'];
    });
    rows.sort((a, b2) => a[0] - b2[0]).forEach((x, i) => { if (i && x[0] < rows[i - 1][1]) throw bad('يوجد تداخل في الأوقات'); });
    tx(db, () => {
      db.exec('DELETE FROM schedule');
      const ins = db.prepare('INSERT INTO schedule (start_h, end_h, name, segments, description, sponsor_note, color) VALUES (?,?,?,?,?,?,?)');
      rows.forEach(x => ins.run(...x));
      audit(db, user.sub, 'update', 'schedule', null, { count: rows.length });
    });
    return { ok: true, count: rows.length };
  });

  r.post('/api/staff/polls', auth('admin', 'editor'), async ({ db, user, req }) => {
    const b = await readJson(req);
    const question = str(b.question, 'question', { max: 200 });
    if (!Array.isArray(b.options) || b.options.length < 2 || b.options.length > 8) throw bad('بين 2 و8 خيارات');
    const options = b.options.map((o, i) => str(o, `option ${i + 1}`, { max: 80 }));
    const p = tx(db, () => {
      db.exec('UPDATE polls SET active=0');
      return db.prepare('INSERT INTO polls (question, options) VALUES (?,?)').run(question, JSON.stringify(options));
    });
    audit(db, user.sub, 'create', 'poll', p.lastInsertRowid);
    return [201, { id: Number(p.lastInsertRowid) }];
  });

  r.get('/api/staff/opinions', auth('admin', 'editor'), ({ db, url }) =>
    db.prepare('SELECT id, body, place, audio_file, status, created_at FROM opinions WHERE status=? ORDER BY id DESC LIMIT 300').all(url.searchParams.get('status') || 'pending'));

  r.post('/api/staff/opinions/:id', auth('admin', 'editor'), async ({ db, user, params, req }) => {
    const b = await readJson(req);
    const status = str(b.status, 'status', { oneOf: ['approved', 'rejected', 'aired'] });
    const n = db.prepare('UPDATE opinions SET status=? WHERE id=?').run(status, int(params.id, 'id', { min: 1 })).changes;
    if (!n) throw new HttpError(404, 'غير موجود');
    audit(db, user.sub, status, 'opinion', params.id);
    return { ok: true };
  });

  r.get('/api/staff/opinions/:id/audio', auth('admin', 'editor'), ({ db, params, res }) => {
    const o = db.prepare('SELECT audio_file FROM opinions WHERE id=?').get(int(params.id, 'id', { min: 1 }));
    if (!o?.audio_file) throw new HttpError(404, 'لا يوجد تسجيل');
    const file = path.join(config.uploadDir, path.basename(o.audio_file));
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${path.basename(file)}"` });
    fs.createReadStream(file).pipe(res);
    return undefined; // streamed
  });

  /* ================= admin ================= */
  r.get('/api/staff/leads', auth('admin'), ({ db }) => db.prepare('SELECT * FROM leads ORDER BY id DESC').all());

  r.get('/api/staff/banks', auth('admin', 'editor'), ({ db }) => db.prepare('SELECT * FROM banks ORDER BY id').all());

  r.post('/api/staff/banks', auth('admin'), async ({ db, user, req }) => {
    const b = await readJson(req);
    const x = db.prepare('INSERT INTO banks (code, name, kind, sponsor_package) VALUES (?,?,?,?)').run(
      str(b.code, 'code', { max: 20 }).toUpperCase(), str(b.name, 'name', { max: 120 }), str(b.kind, 'kind', { optional: true, oneOf: ['bank', 'wallet', 'exchange', 'mfi'] }) || 'bank', str(b.sponsorPackage, 'sponsorPackage', { optional: true, max: 60 }));
    audit(db, user.sub, 'create', 'bank', x.lastInsertRowid);
    return [201, { id: Number(x.lastInsertRowid) }];
  });

  r.get('/api/staff/users', auth('admin'), ({ db }) => db.prepare('SELECT u.id, u.email, u.name, u.role, u.active, b.name bank FROM users u LEFT JOIN banks b ON b.id=u.bank_id ORDER BY u.id').all());

  r.post('/api/staff/users', auth('admin'), async ({ db, user, req }) => {
    const b = await readJson(req);
    const role = str(b.role, 'role', { oneOf: ['admin', 'editor', 'bank_agent'] });
    const pw = str(b.password, 'password', { min: 10, max: 200 });
    const bankId = role === 'bank_agent' ? int(b.bankId, 'bankId', { min: 1 }) : null;
    const x = db.prepare('INSERT INTO users (email, name, role, bank_id, pass_hash) VALUES (?,?,?,?,?)').run(
      str(b.email, 'email', { max: 160 }).toLowerCase(), str(b.name, 'name', { max: 120 }), role, bankId, hashPassword(pw));
    audit(db, user.sub, 'create', 'user', x.lastInsertRowid, { role, bankId });
    return [201, { id: Number(x.lastInsertRowid) }];
  });

  r.post('/api/staff/users/:id/active', auth('admin'), async ({ db, user, params, req }) => {
    const b = await readJson(req);
    const id = int(params.id, 'id', { min: 1 });
    if (id === user.sub) throw bad('لا يمكنك تعطيل حسابك');
    db.prepare('UPDATE users SET active=? WHERE id=?').run(b.active ? 1 : 0, id);
    audit(db, user.sub, b.active ? 'activate' : 'deactivate', 'user', id);
    return { ok: true };
  });

  r.get('/api/staff/audit', auth('admin'), ({ db }) => db.prepare('SELECT a.*, u.name actor FROM audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 500').all());

  /* ================= reports (aggregated, anonymised) ================= */
  r.get('/api/reports/monthly', auth('admin', 'editor', 'bank_agent'), ({ db, user, url }) => {
    const { from, to, label } = monthRange(url.searchParams.get('month'));
    const bankOnly = user.role === 'bank_agent';
    const w = `created_at >= ? AND created_at < ?${bankOnly ? ' AND bank_id = ?' : ''}`;
    const a = [from, to, ...(bankOnly ? [user.bank_id] : [])];
    const one = (sql) => db.prepare(sql).get(...a);
    const many = (sql) => db.prepare(sql).all(...a);
    const totals = one(`SELECT COUNT(*) tickets, SUM(stage=5) closed, SUM(outcome='resolved') resolved, SUM(outcome='escalated_cby') escalated,
      AVG(CASE WHEN responded_at IS NOT NULL THEN (julianday(responded_at)-julianday(referred_at))*24 END) avgBankResponseHours FROM tickets WHERE ${w}`);
    const report = {
      month: label,
      scope: bankOnly ? 'bank' : 'all',
      tickets: { ...totals, avgBankResponseHours: totals.avgBankResponseHours ? Math.round(totals.avgBankResponseHours) : null,
        resolvedWithin14DaysPct: (() => { const x = one(`SELECT COUNT(*) n, SUM((julianday(closed_at)-julianday(created_at))<=14 AND outcome='resolved') ok FROM tickets WHERE ${w} AND stage=5`); return x.n ? Math.round((x.ok / x.n) * 100) : null; })() },
      byCategory: kAnon(many(`SELECT category, COUNT(*) n FROM tickets WHERE ${w} GROUP BY category ORDER BY n DESC`)),
      byGovernorate: kAnon(many(`SELECT governorate, COUNT(*) n FROM tickets WHERE ${w} GROUP BY governorate ORDER BY n DESC`)),
      byType: kAnon(many(`SELECT type, COUNT(*) n FROM tickets WHERE ${w} GROUP BY type ORDER BY n DESC`)),
      questions: db.prepare(`SELECT COUNT(*) published, SUM(a.id IS NOT NULL) answered FROM questions q LEFT JOIN answers a ON a.question_id=q.id
        WHERE q.status='published' AND q.created_at>=? AND q.created_at<?${bankOnly ? ' AND (q.bank_id=? OR q.bank_id IS NULL)' : ''}`).get(...a),
    };
    if (!bankOnly) {
      report.byBank = db.prepare(`SELECT b.name bank, COUNT(t.id) n, SUM(t.stage>=4) responded,
          ROUND(AVG(CASE WHEN t.responded_at IS NOT NULL THEN (julianday(t.responded_at)-julianday(t.referred_at))*24 END)) avgHours
        FROM banks b LEFT JOIN tickets t ON t.bank_id=b.id AND t.created_at>=? AND t.created_at<? GROUP BY b.id ORDER BY n DESC`).all(from, to);
      report.poll = db.prepare('SELECT p.question, COUNT(v.voter) votes FROM polls p LEFT JOIN poll_votes v ON v.poll_id=p.id WHERE p.active=1 GROUP BY p.id').get() || null;
      report.leads = db.prepare('SELECT COUNT(*) n FROM leads WHERE created_at>=? AND created_at<?').get(from, to).n;
    }
    audit(db, user.sub, 'report', 'monthly', label);
    return report;
  });

  return r;
}
