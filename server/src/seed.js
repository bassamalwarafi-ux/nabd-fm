// First-run data: the broadcast schedule (Annex 1), the first poll, the admin account,
// and — only when NABD_DEMO=1 — sample banks, staff, questions and a demo ticket.
import { randomBytes } from 'node:crypto';
import { config } from './config.js';
import { tx } from './db.js';
import { hashPassword, encrypt, sha256 } from './security.js';

export const SCHEDULE = [
  [8, 10, 'صباح عدن', ['معاملتك ببساطة', 'مصطلح على السريع', 'نشرة الخدمة', 'تجربة عميل', 'دليل الخدمة'], 'افتتاح وخدمة موثّقة وشرح مالي مبسّط وتجربة عميل مجهّلة.', 'رعاية تعليمية · النشرة مستقلة', '#E8B04B'],
  [10, 11, 'سوقنا', ['قبل ما تشتكي', 'قواعد الاتصال'], 'مدفوعات التجار، وكيف تجهّز شكواك، وخصوصيتك.', 'رعاية عامة · لا رعاية لحالة', '#5B8DB8'],
  [11, 13, 'صوتك مسموع', ['شكاوى مباشرة', 'تواصل مخوّل', 'خطوة متابعة'], 'الخط المفتوح: شكاوى مباشرة وتواصل مع نقاط الاتصال المخوّلة.', 'بلا رعاية حصرية أو تدخل · بموافقة المتصل', '#FF5A5F'],
  [13, 14, 'خلاصة الظهيرة', ['فلوسك بوعي'], 'موجز وميزانية وادخار وتمويل ومكافحة الاحتيال.', 'رعاية تعليمية · لا إعلان داخل تحديث شكوى', '#3E7CB1'],
  [14, 15, 'ضيف الخدمة', ['حوار مختص', 'البنوك تجيب', 'موجز'], 'حوار مع مختص، وقراءة ردود البنوك على أسئلة الجمهور.', 'رعاية معلنة دون اختيار الإجابات', '#E8B04B'],
  [15, 16, 'نشرة العصر', ['دكان عدن', 'أمان بمحفظتك'], 'مستجدات ودفع التجار وحماية رقمية.', 'النشرة مستقلة · لا ترويج في نصائح الأمان', '#5B8DB8'],
  [16, 17, 'من الميدان', ['نبض الشارع', 'استراحة ومعلومة'], 'تقرير ميداني عن الوصول والجودة، وسؤال الأسبوع من الشارع.', 'دعم الإنتاج لا اختيار الشهادات', '#FF5A5F'],
  [17, 18, 'بالبلدي', ['ملف اليوم'], 'شرح مالي بلهجة محلية ومتابعة الحالات عبر القناة الرسمية.', 'لا رعاية مرتبطة بحالة أو نتيجة', '#3E7CB1'],
  [18, 20, 'عيادة الخدمة', ['نشرة المساء', 'سؤال اليوم', 'أقوى ما سمعنا', 'حصاد بكرة'], 'حوار مختص ومسابقة وموجز اليوم.', 'النشرة مستقلة · الرعاية معلنة · بلا بيانات شخصية', '#E8B04B'],
];

export function seed(db, log = console.log) {
  const out = {};
  tx(db, () => {
    if (!db.prepare('SELECT 1 FROM schedule').get()) {
      const ins = db.prepare('INSERT INTO schedule (start_h, end_h, name, segments, description, sponsor_note, color) VALUES (?,?,?,?,?,?,?)');
      SCHEDULE.forEach(s => ins.run(s[0], s[1], s[2], JSON.stringify(s[3]), s[4], s[5], s[6]));
    }
    if (!db.prepare('SELECT 1 FROM polls').get()) {
      db.prepare('INSERT INTO polls (question, options) VALUES (?,?)').run('ما أكثر ما يمنعك من استخدام المحفظة الإلكترونية؟',
        JSON.stringify(['لا أثق بأمانها', 'لا أعرف طريقة الاستخدام', 'الرسوم غير واضحة', 'التجار لا يقبلونها', 'أستخدمها فعلاً']));
    }
    if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
      const pw = config.adminPassword || randomBytes(9).toString('base64url');
      db.prepare("INSERT INTO users (email, name, role, pass_hash) VALUES (?,?,'admin',?)").run(config.adminEmail, 'مدير المنصة', hashPassword(pw));
      out.admin = { email: config.adminEmail, password: config.adminPassword ? '(from ADMIN_PASSWORD)' : pw };
      log(`\n  Admin account created: ${config.adminEmail}  password: ${out.admin.password}\n  Change it after first login.\n`);
    }
    if (config.demo && !db.prepare('SELECT 1 FROM banks').get()) out.demo = seedDemo(db, log);
  });
  return out;
}

function seedDemo(db, log) {
  const banks = [['A', 'بنك مشارك (أ)', 'bank'], ['B', 'بنك مشارك (ب)', 'bank'], ['C', 'بنك مشارك (ج)', 'bank'], ['D', 'محفظة مشاركة (د)', 'wallet']];
  const ids = banks.map(b => Number(db.prepare('INSERT INTO banks (code, name, kind) VALUES (?,?,?)').run(...b).lastInsertRowid));
  const pw = 'demo-pass-2026';
  db.prepare("INSERT INTO users (email, name, role, pass_hash) VALUES (?,?,'editor',?)").run('editor@nabd.fm', 'المحرر المناوب', hashPassword(pw));
  db.prepare("INSERT INTO users (email, name, role, bank_id, pass_hash) VALUES (?,?,'bank_agent',?,?)").run('agent.a@nabd.fm', 'نقطة اتصال بنك (أ)', ids[0], hashPassword(pw));
  db.prepare("INSERT INTO users (email, name, role, bank_id, pass_hash) VALUES (?,?,'bank_agent',?,?)").run('agent.d@nabd.fm', 'نقطة اتصال محفظة (د)', ids[3], hashPassword(pw));

  const Q = [
    ['الاحتيال', 'وصلتني رسالة باسم البنك تطلب رمز التحقق لتحديث البطاقة، ماذا أفعل؟', null, 311, 'لا يطلب أي بنك رمز التحقق أو الرقم السري عبر رسالة أو اتصال. لا تضغط الرابط، احذف الرسالة، وأبلغ مركز الاتصال الرسمي فوراً.', 'رد مشترك من البنوك المشاركة', 4],
    ['المحافظ', 'هل يحق للمحفظة خصم رسوم عند سحب حوالة واردة من الخارج؟', ids[3], 142, 'تُعلن الرسوم في جدول الرسوم قبل تنفيذ العملية، ولا يجوز خصم رسم غير معلن. استلام الحوالة في المحفظة مجاني، ورسم السحب النقدي يظهر لك قبل التأكيد.', 'نقطة الاتصال المخوّلة · محفظة مشاركة (د)', 18],
    ['الحسابات', 'جُمّد حسابي لأن وثيقة الهوية منتهية، كيف أعيد تفعيله؟', ids[0], 97, 'بتحديث بيانات «اعرف عميلك» في أي فرع أو عبر التطبيق بوثيقة سارية، ويتم خلال يوم عمل دون رسوم.', 'نقطة الاتصال المخوّلة · بنك مشارك (أ)', 26],
    ['التمويل', 'هل توجد تمويلات صغيرة للنساء بدون ضامن؟', null, 76],
    ['الحوالات', 'ما الفرق بين الحوالة عبر البنك وعبر شركة الصرافة من حيث الأمان؟', ids[2], 64, 'كلاهما آمن إذا كانت الجهة مرخّصة من البنك المركزي. تحقق من الترخيص، واحتفظ بإيصال برقم مرجعي واسم المستفيد كاملاً.', 'نقطة الاتصال المخوّلة · بنك مشارك (ج)', 41],
    ['الصراف', 'سحبت من الصراف ولم تخرج النقود لكن المبلغ خُصم، كم يستغرق الاسترداد؟', ids[0], 58],
  ];
  for (const q of Q) {
    const qid = db.prepare("INSERT INTO questions (category, body, bank_id, status, votes, published_at) VALUES (?,?,?,'published',?,datetime('now','-2 days'))").run(q[0], q[1], q[2], q[3]).lastInsertRowid;
    if (q[4]) db.prepare("INSERT INTO answers (question_id, body, bank_id, by_label, created_at) VALUES (?,?,?,?,datetime('now','-2 days', ?))").run(qid, q[4], q[2], q[5], `+${q[6]} hours`);
  }
  db.prepare("INSERT INTO questions (category, body) VALUES ('أخرى','هل يحق للبنك خصم رسوم على حساب خامل؟')").run();

  const opinions = [['أتمنى البنوك تشرح الرسوم قبل ما نفتح الحساب', 'عدن · المعلا'], ['المحفظة سهّلت عليّ استلام حوالة ابني من السعودية', 'لحج'], ['نحتاج نقاط سحب أكثر في الأرياف', 'أبين'], ['تعلمت ما أعطي الرمز لأي أحد', 'عدن · الشيخ عثمان']];
  opinions.forEach(o => db.prepare("INSERT INTO opinions (body, place, status) VALUES (?,?,'approved')").run(...o));

  // Demo ticket NBD-26-1042 / PIN 104200, already referred to bank (A).
  const t = db.prepare(`INSERT INTO tickets (ref, pin_hash, type, category, governorate, bank_id, message, phone_enc, reply_channel, consent_air, consent_share, stage, created_at, referred_at)
    VALUES ('NBD-26-1042', ?, 'شكوى', 'المحافظ الإلكترونية', 'عدن', ?, 'حوّلت مبلغاً عبر المحفظة قبل ثلاثة أيام ولم يصل للمستفيد، وتواصلت مع خدمة العملاء دون رد.', ?, 'اتصال من الجهة المعنية', 1, 1, 3, datetime('now','-3 days'), datetime('now','-2 days'))`)
    .run(sha256('104200'), ids[0], encrypt('771234567')).lastInsertRowid;
  const ev = db.prepare("INSERT INTO ticket_events (ticket_id, stage, note, public, created_at) VALUES (?,?,?,1,datetime('now',?))");
  ev.run(t, 1, 'تم استلام الطلب', '-3 days'); ev.run(t, 2, 'تمت المراجعة التحريرية', '-2 days'); ev.run(t, 3, 'أُحيل الطلب إلى نقطة الاتصال المخوّلة', '-2 days');

  log(`  Demo data loaded. Staff password for editor@nabd.fm, agent.a@nabd.fm, agent.d@nabd.fm: ${pw}\n  Demo ticket: NBD-26-1042  PIN 104200\n`);
  return { staffPassword: pw };
}
