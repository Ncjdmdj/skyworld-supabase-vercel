// One-time import of the old local data into Supabase.
// Usage (Node 20.6+):  node --env-file=.env scripts/import-old.js "D:\skyworld-secure"
// .env needs SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY. Optional: scripts/plot-defaults.json (array) for the "Reset" button.
const fs = require('fs');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');

const old = process.argv[2];
if (!old) { console.error('Usage: node --env-file=.env scripts/import-old.js <old project folder>'); process.exit(1); }
const sb = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
const dataDir = process.env.OLD_DATA_DIR || path.join(old, 'data');
const uploads = fs.existsSync(path.join(dataDir, 'uploads')) ? path.join(dataDir, 'uploads') : path.join(old, 'uploads');
const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const must = (label, r) => { if (r.error) { console.error(label, 'FAILED:', r.error.message); process.exit(1); } console.log(label, 'ok'); };
const MIME = { jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif', mp4: 'video/mp4', webm: 'video/webm' };

(async () => {
  const db = readJson(path.join(dataDir, 'db.json'), {});
  const plotRow = (p) => ({ id: p.id, zone: p.zone, zone_label: p.zoneLabel, size: p.size, price: p.price, monthly: p.monthly, facing: p.facing || 'ទិសខាងកើត' });

  const plots = db.plots || [];
  if (plots.length) must('plots', await sb.from('plots').upsert(plots.map((p) => ({ ...plotRow(p), status: p.status || 'available' }))));
  const defs = readJson(path.join(__dirname, 'plot-defaults.json'), plots);
  if (defs.length) must('plot_defaults', await sb.from('plot_defaults').upsert(defs.map(plotRow)));

  const gal = [];
  for (const g of db.gallery || []) {
    const file = path.basename(g.file);
    const fp = path.join(uploads, file);
    if (!fs.existsSync(fp)) { console.warn('missing upload, skipped:', file); continue; }
    const ext = file.split('.').pop();
    must('upload ' + file, await sb.storage.from('gallery').upload(file, fs.readFileSync(fp), { contentType: MIME[ext], upsert: true }));
    gal.push({ id: g.id, title: g.title, badge: g.badge || '', descr: g.desc || '', type: g.type || 'image', category: g.category || 'site', file, src: sb.storage.from('gallery').getPublicUrl(file).data.publicUrl });
  }
  if (gal.length) must('gallery', await sb.from('gallery').upsert(gal));

  const bk = (db.bookings || []).map((b) => ({ id: b.id, name: b.name, phone: b.phone, plot_id: b.plotId, payment: b.payment || '', type: b.type || '', visit_date: b.date || '', notes: b.notes || '', created_at: b.time || new Date().toISOString() }));
  if (bk.length) must('bookings', await sb.from('bookings').upsert(bk));

  if (db.settings && Object.keys(db.settings).length) must('settings', await sb.from('settings').upsert({ id: 1, data: db.settings }));

  const adminUser = process.env.ADMIN_USER || 'admin';
  const users = readJson(path.join(dataDir, 'users.json'), []).filter((u) => u.username !== adminUser).map(({ username, hash, role }) => ({ username, hash, role }));
  if (users.length) must('admin_users', await sb.from('admin_users').upsert(users));

  try {
    const rows = fs.readFileSync(path.join(dataDir, 'activity.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).map((r) => ({ t: r.t, u: r.u, a: r.a, d: r.d || '', ip: r.ip || '' }));
    if (rows.length) must('activity', await sb.from('activity').insert(rows));
  } catch { /* no log */ }
  console.log('Done.');
})();
