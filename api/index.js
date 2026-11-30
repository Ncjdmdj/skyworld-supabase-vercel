const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const bcrypt = require('bcryptjs');
const { createClient } = require('@supabase/supabase-js');

const {
  SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SUPABASE_ANON_KEY = '',
  ADMIN_USER = 'admin', ADMIN_PASSWORD_HASH, SESSION_SECRET,
} = process.env;
const IS_PROD = process.env.NODE_ENV === 'production';
const SESSION_HOURS = 8;
const COOKIE = 'sw_admin';
const BUCKET = 'gallery';
const MAX_IMAGE = 5 * 1024 * 1024;
const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
const DUMMY_HASH = '$2b$12$TGIwLPl9MzLo29PHNg/bl.zkeMv8taVsWBvbcSgHn/mAq1XzjWQAm';

/* ---------- helpers ---------- */
const ok = (r) => { if (r.error) throw r.error; return r.data; };
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });
const h = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const ipOf = (req) =>
  (req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
  req.socket.remoteAddress || '';

async function logAct(user, action, detail, ip) {
  try {
    await sb.from('activity').insert({ u: String(user || '-').slice(0, 30), a: action, d: String(detail || '').slice(0, 200), ip: ip || '' });
  } catch (e) { console.error('activity log failed:', e.message); }
}

// DB-backed rate limit (serverless instances share nothing)
async function allow(key, windowMs, max) {
  const since = new Date(Date.now() - windowMs).toISOString();
  const { count, error } = await sb.from('rate_hits').select('*', { count: 'exact', head: true }).eq('key', key).gte('ts', since);
  if (error) throw error;
  if (count >= max) return false;
  await sb.from('rate_hits').insert({ key });
  return true;
}
const limit = (name, windowMs, max, msg) => h(async (req, res, next) => {
  if (!(await allow(`${name}:${ipOf(req)}`, windowMs, max))) return bad(res, msg, 429);
  next();
});

/* ---------- users (env owner + admin_users table) ---------- */
async function findUser(name) {
  if (!name) return null;
  if (name === ADMIN_USER) return { username: ADMIN_USER, hash: ADMIN_PASSWORD_HASH, role: 'owner' };
  const { data } = await sb.from('admin_users').select('*').eq('username', name).maybeSingle();
  return data || null;
}
const fp = (u) => crypto.createHash('sha256').update(u.hash).digest('hex').slice(0, 10);
const checkPw = (p) => typeof p === 'string' && p.length >= 8 && p.length <= 200;

/* ---------- signed cookie session ---------- */
const hmac = (b) => crypto.createHmac('sha256', SESSION_SECRET).update(b).digest('base64url');
const signToken = (payload) => { const b = Buffer.from(JSON.stringify(payload)).toString('base64url'); return b + '.' + hmac(b); };
async function verifyToken(tok) {
  if (typeof tok !== 'string') return null;
  const [b, mac] = tok.split('.');
  if (!b || !mac) return null;
  const a = Buffer.from(mac), c = Buffer.from(hmac(b));
  if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) return null;
  try {
    const p = JSON.parse(Buffer.from(b, 'base64url').toString());
    if (!p.exp || p.exp < Date.now()) return null;
    const u = await findUser(p.u);
    if (!u || p.v !== fp(u)) return null; // deleted user or changed password
    p.r = u.role;
    return p;
  } catch { return null; }
}
function getCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
const session = (req) => verifyToken(getCookie(req, COOKIE));

/* ---------- domain ---------- */
const ZONES = { A: 'តំបន់ A (មាត់ទន្លេ)', B: 'តំបន់ B (ជាប់ផ្លូវមេ 15m)', C: 'តំបន់ C (លំនៅឋាន)' };
const STATUSES = ['available', 'reserved', 'sold'];
const ID_RE = /^[A-Z0-9-]{1,10}$/;
const plotOut = (r) => ({ id: r.id, zone: r.zone, zoneLabel: r.zone_label, size: r.size, price: Number(r.price), monthly: Number(r.monthly), facing: r.facing, status: r.status });
const bookingOut = (r) => ({ id: r.id, name: r.name, phone: r.phone, plotId: r.plot_id, payment: r.payment, type: r.type, date: r.visit_date, notes: r.notes, time: r.created_at });
const galleryOut = (r) => ({ id: r.id, title: r.title, badge: r.badge, desc: r.descr, category: r.category, src: r.src, type: r.type });

function validatePlot(b) {
  const id = str(b.id, 10).toUpperCase();
  if (!ID_RE.test(id)) return { error: 'លេខឡូត៍មិនត្រឹមត្រូវ (A-Z, 0-9, -)' };
  let zone = str(b.zone, 20);
  if (!zone) return { error: 'តំបន់មិនត្រឹមត្រូវ' };
  if (ZONES[zone.toUpperCase()]) zone = zone.toUpperCase();
  const price = Number(b.price), monthly = Number(b.monthly);
  if (!Number.isFinite(price) || price < 100 || price > 100000000) return { error: 'តម្លៃមិនត្រឹមត្រូវ' };
  if (!Number.isFinite(monthly) || monthly < 1 || monthly > 100000000) return { error: 'ប្រាក់រំលស់មិនត្រឹមត្រូវ' };
  const size = str(b.size, 40);
  if (!size) return { error: 'ទំហំដីមិនត្រឹមត្រូវ' };
  return { plot: { id, zone, zone_label: ZONES[zone] || ('តំបន់ ' + zone), size, price: Math.round(price), monthly: Math.round(monthly), facing: str(b.facing, 80) || 'ទិសខាងកើត' } };
}

const TYPES = {
  'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif',
  'video/mp4': 'mp4', 'video/webm': 'webm',
};
function detectMedia(b) {
  if (b.length < 12) return null;
  if (b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return { ext: 'jpg', type: 'image' };
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))) return { ext: 'png', type: 'image' };
  if (b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP') return { ext: 'webp', type: 'image' };
  if (b.subarray(0, 3).toString() === 'GIF') return { ext: 'gif', type: 'image' };
  if (b[0] === 0x1A && b[1] === 0x45 && b[2] === 0xDF && b[3] === 0xA3) return { ext: 'webm', type: 'video' };
  if (b.subarray(4, 8).toString() === 'ftyp') return { ext: 'mp4', type: 'video' };
  return null;
}

/* ---------- app ---------- */
const app = express();
app.set('trust proxy', true);
app.disable('x-powered-by');
app.use((req, res, next) => { res.set('Cache-Control', 'private, no-store'); next(); });
app.use(express.json({ limit: '20kb' }));

/* auth */
app.post('/api/login', limit('login', 15 * 60 * 1000, 10, 'ព្យាយាមច្រើនពេក សូមរង់ចាំ ១៥នាទី'), h(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || password.length > 200) return bad(res, 'Invalid request');
  const name = username.trim();
  const user = (await findUser(name.toLowerCase())) || (await findUser(name));
  const passOk = await bcrypt.compare(password, user ? user.hash : DUMMY_HASH);
  if (!user || !passOk) { await logAct(name.slice(0, 30), 'login_failed', '', ipOf(req)); return bad(res, 'Username ឬ Password មិនត្រឹមត្រូវ', 401); }
  const token = signToken({ u: user.username, v: fp(user), exp: Date.now() + SESSION_HOURS * 3600 * 1000 });
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'strict', secure: IS_PROD, maxAge: SESSION_HOURS * 3600 * 1000, path: '/' });
  await logAct(user.username, 'login', '', ipOf(req));
  const old = new Date(Date.now() - 90 * 86400000).toISOString();
  sb.from('activity').delete().lt('t', old).then(() => {});
  sb.from('rate_hits').delete().lt('ts', new Date(Date.now() - 86400000).toISOString()).then(() => {});
  res.json({ ok: true });
}));
app.post('/api/logout', (_req, res) => {
  res.clearCookie(COOKIE, { httpOnly: true, sameSite: 'strict', secure: IS_PROD, path: '/' });
  res.json({ ok: true });
});
app.get('/api/me', h(async (req, res) => {
  const s = await session(req);
  res.json({ admin: !!s, user: s ? s.u : null, role: s ? s.r : null });
}));

/* public read-only */
app.get('/api/plots', h(async (_req, res) => {
  res.json(ok(await sb.from('plots').select('*').order('seq')).map(plotOut));
}));
app.get('/api/gallery', h(async (_req, res) => {
  res.json(ok(await sb.from('gallery').select('*').order('created_at')).map(galleryOut));
}));
app.get('/api/settings', h(async (_req, res) => {
  const d = ok(await sb.from('settings').select('data').eq('id', 1).maybeSingle());
  res.json((d && d.data) || {});
}));

/* public booking */
app.post('/api/bookings', limit('booking', 10 * 60 * 1000, 5, 'សំណើច្រើនពេក សូមរង់ចាំបន្តិច'), h(async (req, res) => {
  const b = req.body || {};
  const name = str(b.name, 80), phone = str(b.phone, 20);
  const plotId = str(b.plotId, 10).toUpperCase();
  if (name.length < 2) return bad(res, 'សូមបញ្ចូលឈ្មោះ');
  if (!/^[0-9+\-\s()]{6,20}$/.test(phone)) return bad(res, 'លេខទូរស័ព្ទមិនត្រឹមត្រូវ');
  const plot = ok(await sb.from('plots').select('id,status').eq('id', plotId).maybeSingle());
  if (!plot) return bad(res, 'រកមិនឃើញឡូត៍នេះទេ');
  if (plot.status === 'sold') return bad(res, 'ឡូត៍នេះត្រូវបានលក់រួចហើយ', 409);
  const id = 'BK-' + crypto.randomInt(100000, 999999);
  ok(await sb.from('bookings').insert({
    id, name, phone, plot_id: plotId, payment: str(b.payment, 100), type: str(b.type, 100),
    visit_date: str(b.visitDate || b.date, 40), notes: str(b.notes, 300),
  }));
  if (plot.status === 'available') await sb.from('plots').update({ status: 'reserved' }).eq('id', plotId);
  await logAct('customer', 'booking', `${id} ${plotId} ${name}`, ipOf(req));
  res.json({ ok: true, id });
}));

/* admin API (session + CSRF header) */
const admin = express.Router();
admin.use(h(async (req, res, next) => {
  const s = await session(req);
  if (!s) return bad(res, 'Unauthorized', 401);
  if (req.method !== 'GET' && req.headers['x-requested-with'] !== 'skyworld') return bad(res, 'Forbidden', 403);
  req.user = s;
  next();
}));
const act = (req, a, d) => logAct(req.user.u, a, d, ipOf(req));
const ownerOnly = (req, res, next) => (req.user.r === 'owner' ? next() : bad(res, 'សម្រាប់ម្ចាស់តែប៉ុណ្ណោះ', 403));

admin.get('/bookings', h(async (_req, res) => {
  res.json(ok(await sb.from('bookings').select('*').order('created_at', { ascending: false }).limit(5000)).map(bookingOut));
}));
admin.delete('/bookings/:id', h(async (req, res) => {
  const d = ok(await sb.from('bookings').delete().eq('id', req.params.id).select('id'));
  if (!d.length) return bad(res, 'Not found', 404);
  await act(req, 'booking_delete', req.params.id);
  res.json({ ok: true });
}));

admin.post('/plots', h(async (req, res) => {
  const { plot, error } = validatePlot(req.body || {});
  if (error) return bad(res, error);
  const cur = ok(await sb.from('plots').select('id').eq('id', plot.id).maybeSingle());
  const row = ok(await (cur ? sb.from('plots').update(plot).eq('id', plot.id) : sb.from('plots').insert({ ...plot, status: 'available' })).select('*').single());
  await act(req, 'plot_save', `${plot.id} $${plot.price}`);
  res.json(plotOut(row));
}));
admin.post('/plots/reset', ownerOnly, h(async (req, res) => {
  const defs = ok(await sb.from('plot_defaults').select('id,zone,zone_label,size,price,monthly,facing').order('seq'));
  if (!defs.length) return bad(res, 'មិនទាន់មានតម្លៃដើម (import defaults)');
  ok(await sb.from('plots').delete().neq('id', ''));
  ok(await sb.from('plots').insert(defs.map((d) => ({ ...d, status: 'available' }))));
  await act(req, 'plots_reset', '');
  res.json({ ok: true });
}));
const patchPlot = (build) => h(async (req, res) => {
  const p = ok(await sb.from('plots').select('*').eq('id', req.params.id).maybeSingle());
  if (!p) return bad(res, 'Not found', 404);
  const r = build(req.body || {}, p);
  if (r.error) return bad(res, r.error);
  const row = ok(await sb.from('plots').update(r.set).eq('id', p.id).select('*').single());
  await act(req, r.action, r.detail(row));
  res.json(plotOut(row));
});
admin.patch('/plots/:id', patchPlot((b, p) => {
  const size = str(b.size, 40), facing = str(b.facing, 80), monthly = Number(b.monthly);
  if (!size || !Number.isFinite(monthly) || monthly < 1 || monthly > 100000000) return { error: 'ទិន្នន័យមិនត្រឹមត្រូវ' };
  return { set: { size, facing: facing || p.facing, monthly: Math.round(monthly) }, action: 'plot_edit', detail: (r) => `${r.id} ${r.size} ${r.monthly}/mo` };
}));
admin.patch('/plots/:id/status', patchPlot((b) => {
  if (!STATUSES.includes(b.status)) return { error: 'Invalid status' };
  return { set: { status: b.status }, action: 'plot_status', detail: (r) => `${r.id} -> ${r.status}` };
}));
admin.patch('/plots/:id/price', patchPlot((b) => {
  const price = Number(b.price);
  if (!Number.isFinite(price) || price < 100 || price > 100000000) return { error: 'តម្លៃមិនត្រឹមត្រូវ' };
  return { set: { price: Math.round(price), monthly: Math.max(1, Math.round(price / 60)) }, action: 'plot_price', detail: (r) => `${r.id} $${r.price}` };
}));
admin.delete('/plots/:id', h(async (req, res) => {
  const d = ok(await sb.from('plots').delete().eq('id', req.params.id).select('id'));
  if (!d.length) return bad(res, 'Not found', 404);
  await act(req, 'plot_delete', req.params.id);
  res.json({ ok: true });
}));

/* gallery: browser uploads straight to Supabase Storage (no 4.5 MB Vercel body limit) */
admin.post('/gallery/upload-url', h(async (req, res) => {
  const ext = TYPES[str(req.body && req.body.contentType, 50)];
  if (!ext) return bad(res, 'អនុញ្ញាតតែរូបភាព (JPG, PNG, WEBP, GIF) ឬវីដេអូ (MP4, WEBM) ប៉ុណ្ណោះ');
  const p = `${crypto.randomBytes(16).toString('hex')}.${ext}`;
  const d = ok(await sb.storage.from(BUCKET).createSignedUploadUrl(p));
  res.json({ path: d.path, token: d.token, url: SUPABASE_URL, anonKey: SUPABASE_ANON_KEY });
}));
admin.post('/gallery', h(async (req, res) => {
  const b = req.body || {};
  const file = str(b.path, 80);
  const m = /^[a-f0-9]{32}\.(jpg|png|webp|gif|mp4|webm)$/.exec(file);
  if (!m) return bad(res, 'Bad path');
  const drop = () => sb.storage.from(BUCKET).remove([file]);
  const src = sb.storage.from(BUCKET).getPublicUrl(file).data.publicUrl;
  const head = await fetch(src, { headers: { Range: 'bytes=0-15' } });
  if (!head.ok) return bad(res, 'សូមជ្រើសរើសរូបភាព ឬវីដេអូ');
  const kind = detectMedia(Buffer.from(await head.arrayBuffer()));
  if (!kind || kind.ext !== m[1]) { await drop(); return bad(res, 'អនុញ្ញាតតែរូបភាព (JPG, PNG, WEBP, GIF) ឬវីដេអូ (MP4, WEBM) ប៉ុណ្ណោះ'); }
  const total = Number((/\/(\d+)$/.exec(head.headers.get('content-range') || '') || [])[1] || head.headers.get('content-length'));
  if (kind.type === 'image' && total > MAX_IMAGE) { await drop(); return bad(res, 'រូបភាពធំពេក (អតិបរមា 5MB)'); }
  const title = str(b.title, 100);
  if (!title) { await drop(); return bad(res, 'សូមបញ្ចូលចំណងជើង'); }
  const row = ok(await sb.from('gallery').insert({
    id: crypto.randomBytes(8).toString('hex'), title,
    badge: str(b.badge, 40) || (kind.type === 'video' ? 'វីដេអូថ្មី' : 'រូបភាពថ្មី'),
    descr: str(b.desc, 300), type: kind.type, category: kind.type === 'video' ? 'video' : 'site', file, src,
  }).select('*').single());
  await act(req, 'gallery_add', `${kind.type}: ${title}`);
  res.json(galleryOut(row));
}));
admin.delete('/gallery/:id', h(async (req, res) => {
  const item = ok(await sb.from('gallery').select('*').eq('id', req.params.id).maybeSingle());
  if (!item) return bad(res, 'Not found', 404);
  await sb.storage.from(BUCKET).remove([item.file]);
  ok(await sb.from('gallery').delete().eq('id', item.id));
  await act(req, 'gallery_delete', item.title);
  res.json({ ok: true });
}));

/* settings (owner) */
admin.put('/settings', ownerOnly, h(async (req, res) => {
  const allowed = ['brandTitle', 'brandSubtitle', 'heroBadge', 'heroDesc', 'startPrice', 'heroSizes', 'installmentText', 'roadWidth', 'titleDeed', 'phones', 'telegramHandle', 'address', 'hours', 'telegramUrl', 'mapsUrl',
    'heroVideo', 'phoneDisplay', 'phoneTel', 'phoneList', 'companyName', 'contactIntro', 'mapEmbed', 'mapNote'];
  const s = {};
  for (const k of allowed) if (typeof (req.body || {})[k] === 'string') s[k] = str(req.body[k], k === 'mapEmbed' ? 1000 : 500);
  if (typeof (req.body || {}).showFlowers === 'boolean') s.showFlowers = req.body.showFlowers;
  const cur = ok(await sb.from('settings').select('data').eq('id', 1).maybeSingle());
  const data = { ...((cur && cur.data) || {}), ...s };
  ok(await sb.from('settings').upsert({ id: 1, data }));
  await act(req, 'settings_edit', Object.keys(s).join(','));
  res.json(data);
}));

/* staff accounts (owner) */
admin.get('/users', ownerOnly, h(async (_req, res) => {
  const rows = ok(await sb.from('admin_users').select('username,role').order('username'));
  res.json([{ username: ADMIN_USER, role: 'owner' }, ...rows.filter((r) => r.username !== ADMIN_USER)]);
}));
admin.post('/users', ownerOnly, h(async (req, res) => {
  const b = req.body || {};
  const username = str(b.username, 30).toLowerCase();
  if (!/^[a-z0-9_.-]{3,30}$/.test(username)) return bad(res, 'Username ត្រូវមាន 3-30 តួ (a-z, 0-9, _ . -)');
  if (!checkPw(b.password)) return bad(res, 'Password ត្រូវមានយ៉ាងតិច 8 តួ');
  if (username === ADMIN_USER || (await findUser(username))) return bad(res, 'Username នេះមានរួចហើយ');
  const role = b.role === 'owner' ? 'owner' : 'staff';
  ok(await sb.from('admin_users').insert({ username, hash: await bcrypt.hash(b.password, 12), role }));
  await act(req, 'user_add', `${username} (${role})`);
  res.json({ ok: true });
}));
admin.delete('/users/:u', ownerOnly, h(async (req, res) => {
  if (req.params.u === req.user.u) return bad(res, 'មិនអាចលុបខ្លួនឯង');
  if (req.params.u === ADMIN_USER) return bad(res, 'មិនអាចលុបគណនីម្ចាស់ក្នុង .env');
  const d = ok(await sb.from('admin_users').delete().eq('username', req.params.u).select('username'));
  if (!d.length) return bad(res, 'រកមិនឃើញ');
  await act(req, 'user_delete', req.params.u);
  res.json({ ok: true });
}));
admin.patch('/users/:u/password', ownerOnly, h(async (req, res) => {
  if (req.params.u === ADMIN_USER) return bad(res, 'ប្តូរ password ម្ចាស់តាម ADMIN_PASSWORD_HASH');
  if (!checkPw((req.body || {}).password)) return bad(res, 'Password ត្រូវមានយ៉ាងតិច 8 តួ');
  const d = ok(await sb.from('admin_users').update({ hash: await bcrypt.hash(req.body.password, 12) }).eq('username', req.params.u).select('username'));
  if (!d.length) return bad(res, 'រកមិនឃើញ');
  await act(req, 'user_password', req.params.u);
  res.json({ ok: true });
}));
admin.get('/activity', ownerOnly, h(async (_req, res) => {
  res.json(ok(await sb.from('activity').select('t,u,a,d,ip').order('id', { ascending: false }).limit(300)));
}));
app.use('/api/admin', admin);

/* admin page: only served to a logged-in admin */
app.get(['/admin', '/admin.html'], h(async (req, res) => {
  if (!(await session(req))) return res.redirect('/login.html');
  res.set('Cache-Control', 'no-store').type('html').send(fs.readFileSync(path.join(__dirname, '..', 'views', 'admin.html')));
}));

app.use('/api', (_req, res) => bad(res, 'Not found', 404));
app.use((err, _req, res, _next) => {
  if (err && err.type === 'entity.parse.failed') return bad(res, 'Invalid JSON');
  console.error(err);
  bad(res, 'Server error', 500);
});

module.exports = app;