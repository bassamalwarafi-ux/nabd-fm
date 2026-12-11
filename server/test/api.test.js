// End-to-end API tests: run with `npm test` (uses an in-memory database with demo data).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';

process.env.NABD_DEMO = '1';
process.env.ADMIN_PASSWORD = 'admin-pass-123456';
process.env.UPLOAD_DIR = (await import('node:os')).tmpdir() + '/nabd-test-uploads';
const { createApp } = await import('../src/server.js');
const { openDb } = await import('../src/db.js');

let base, server;
before(async () => {
  ({ server } = createApp({ db: openDb(':memory:'), log: () => {} }));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const api = async (method, path, body, token, headers = {}) => {
  const r = await fetch(base + path, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => null) };
};
const login = async (email, password = 'demo-pass-2026') => (await api('POST', '/api/auth/login', { email, password })).data.token;

test('health, schedule, meta and website', async () => {
  assert.equal((await api('GET', '/api/health')).data.ok, true);
  const s = await api('GET', '/api/schedule');
  assert.equal(s.data.length, 9);
  assert.equal(s.data[2].name, 'صوتك مسموع');
  const page = await fetch(base + '/');
  assert.equal(page.status, 200);
  assert.match(await page.text(), /نبض/);
});

test('ticket lifecycle: create → refer → bank responds → close → track', async () => {
  const bad = await api('POST', '/api/tickets', { type: 'شكوى', category: 'الحوالات', governorate: 'عدن', message: 'رقم بطاقتي 4111 1111 1111 1111 لم يعمل', channel: 'على الهواء دون ذكر اسمي', consentShare: true });
  assert.equal(bad.status, 400, 'card numbers are refused');

  const noConsent = await api('POST', '/api/tickets', { type: 'شكوى', category: 'الحوالات', governorate: 'عدن', message: 'حوالة متأخرة منذ أسبوع كامل', channel: 'على الهواء دون ذكر اسمي' });
  assert.equal(noConsent.status, 400);

  const c = await api('POST', '/api/tickets', { type: 'شكوى', category: 'الحوالات', governorate: 'لحج', message: 'حوالة متأخرة منذ أسبوع كامل ولم أستلمها', channel: 'اتصال من الجهة المعنية', phone: '771112233', consentShare: true, consentAir: true });
  assert.equal(c.status, 201);
  const { ref, pin } = c.data;
  assert.match(ref, /^NBD-\d{2}-\d{6}$/);

  assert.equal((await api('POST', '/api/tickets/track', { ref, pin: '000000' })).status, 404, 'wrong PIN');
  assert.equal((await api('POST', '/api/tickets/track', { ref, pin })).data.stage, 1);

  const editor = await login('editor@nabd.fm');
  const agentA = await login('agent.a@nabd.fm');
  const agentD = await login('agent.d@nabd.fm');

  // Bank agent cannot see it before referral.
  assert.equal((await api('GET', `/api/staff/tickets/${ref}`, undefined, agentA)).status, 404);
  const det = await api('GET', `/api/staff/tickets/${ref}`, undefined, editor);
  assert.equal(det.data.phone, '••••••233', 'editors see a masked phone');

  const banks = (await api('GET', '/api/banks')).data;
  const bankA = banks.find(b => b.name.includes('(أ)')).id;
  assert.equal((await api('POST', `/api/staff/tickets/${ref}/refer`, { bankId: bankA }, editor)).data.stage, 3);

  assert.equal((await api('GET', `/api/staff/tickets/${ref}`, undefined, agentD)).status, 404, 'other banks cannot see it');
  const forA = await api('GET', `/api/staff/tickets/${ref}`, undefined, agentA);
  assert.equal(forA.data.phone, '771112233', 'assigned bank sees the phone when a call was requested');

  assert.equal((await api('POST', `/api/staff/tickets/${ref}/respond`, { response: 'تم تتبع الحوالة وستصل خلال 24 ساعة' }, agentA)).data.stage, 4);
  assert.equal((await api('POST', `/api/staff/tickets/${ref}/close`, { outcome: 'resolved' }, editor)).data.stage, 5);

  const tr = await api('POST', '/api/tickets/track', { ref, pin });
  assert.equal(tr.data.stage, 5);
  assert.ok(tr.data.events.some(e => e.note.includes('24 ساعة')));
});

test('questions: submit → moderate → bank answers → public board, votes toggle', async () => {
  const q = await api('POST', '/api/questions', { question: 'هل يمكن فتح حساب ادخار للأطفال باسم الأم؟', category: 'الحسابات' });
  assert.equal(q.status, 201);
  const before = (await api('GET', '/api/questions')).data;
  assert.ok(!before.some(x => x.id === q.data.id), 'pending questions are hidden');

  const editor = await login('editor@nabd.fm');
  await api('POST', `/api/staff/questions/${q.data.id}/moderate`, { action: 'publish' }, editor);
  const agent = await login('agent.a@nabd.fm');
  const pending = (await api('GET', '/api/staff/questions', undefined, agent)).data;
  assert.ok(pending.some(x => x.id === q.data.id));
  assert.equal((await api('POST', `/api/staff/questions/${q.data.id}/answer`, { answer: 'نعم، يمكن للأم فتح حساب قاصر بوثيقة ميلاد الطفل وهويتها.' }, agent)).status, 201);

  const pub = (await api('GET', '/api/questions')).data.find(x => x.id === q.data.id);
  assert.match(pub.answer.by, /بنك مشارك \(أ\)/);

  const h = { 'X-Device-Id': 'device-1' };
  assert.equal((await api('POST', `/api/questions/${q.data.id}/vote`, undefined, null, h)).data.voted, true);
  assert.equal((await api('POST', `/api/questions/${q.data.id}/vote`, undefined, null, h)).data.voted, false);
});

test('poll: one vote per device, can change', async () => {
  const p = (await api('GET', '/api/polls/active')).data;
  const h = { 'X-Device-Id': 'device-2' };
  await api('POST', `/api/polls/${p.id}/vote`, { option: 1 }, null, h);
  await api('POST', `/api/polls/${p.id}/vote`, { option: 2 }, null, h);
  const after = (await fetch(`${base}/api/polls/active`, { headers: h }).then(r => r.json()));
  assert.equal(after.total, 1);
  assert.equal(after.myVote, 2);
});

test('roles, reports and audit', async () => {
  const agent = await login('agent.a@nabd.fm');
  assert.equal((await api('GET', '/api/staff/users', undefined, agent)).status, 403);
  assert.equal((await api('GET', '/api/staff/tickets')).status, 401);

  const admin = await login('admin@nabd.fm', 'admin-pass-123456');
  const rep = (await api('GET', '/api/reports/monthly', undefined, admin)).data;
  assert.ok(rep.tickets.tickets >= 1);
  assert.ok(Array.isArray(rep.byBank));
  // Small groups are suppressed.
  assert.ok(rep.byGovernorate.every(g => g.n === '<3' || g.n >= 3));

  const mine = (await api('GET', '/api/reports/monthly', undefined, agent)).data;
  assert.equal(mine.scope, 'bank');
  assert.equal(mine.byBank, undefined);

  const log = (await api('GET', '/api/staff/audit', undefined, admin)).data;
  assert.ok(log.some(a => a.action === 'refer'));
});

test('opinions and leads', async () => {
  assert.equal((await api('POST', '/api/opinions', { body: 'نريد فروعاً أكثر في الأرياف', place: 'أبين' })).status, 201);
  assert.equal((await api('POST', '/api/leads', { org: 'بنك تجريبي', contactName: 'مدير التسويق', contact: 'x@y.com', package: 'راعي برنامج' })).status, 201);
  const audio = await fetch(base + '/api/opinions/audio', { method: 'POST', headers: { 'Content-Type': 'audio/webm' }, body: Buffer.alloc(5000, 1) });
  assert.equal(audio.status, 201);
});
