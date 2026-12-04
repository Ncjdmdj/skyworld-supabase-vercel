require('dotenv').config({ path: require('path').join(__dirname, '..', '.env') });
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
const defaults = require('./defaults');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const ADMIN_USER = (process.env.ADMIN_USER || 'admin').trim().toLowerCase();
const ADMIN_HASH = process.env.ADMIN_PASSWORD_HASH;
const SECRET = process.env.SESSION_SECRET;
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SERVICE_KEY = process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY;
const ANON_KEY = process.env.SUPABASE_ANON_KEY;
const SESSION_HOURS = 8;
const COOKIE = 'sw_admin';

const missing = ['ADMIN_PASSWORD_HASH', 'SESSION_SECRET', 'SUPABASE_URL', 'SUPABASE_ANON_KEY'].filter(k => !process.env[k]);
if (!SERVICE_KEY) missing.push('SUPABASE_SERVICE_ROLE_KEY');
if (missing.length) throw new Error('Missing environment variables: ' + missing.join(', '));

const SB_ORIGIN = new URL(SUPABASE_URL).origin;
const sb = createClient(SUPABASE_URL, SERVICE_KEY, { auth: { persistSession: false, autoRefreshToken: false } });
const must = async q => { const { data, error } = await q; if (error) throw new Error(error.message); return data; };

/* ---------- row <-> api mappers ---------- */
const ZONES = { A: 'តំបន់ A (មាត់ទន្លេ)', B: 'តំបន់ B (ជាប់ផ្លូវមេ 15m)', C: 'តំបន់ C (លំនៅឋាន)' };
const plotOut = r => ({ id: r.id, zone: r.zone, zoneLabel: r.zone_label || ZONES[r.zone] || r.zone, size: r.size, price: r.price, monthly: r.monthly, facing: r.facing, status: r.status });
const plotRow = p => ({ id: p.id, zone: p.zone, zone_label: p.zoneLabel || ZONES[p.zone] || p.zone, size: p.size, price: p.price, monthly: p.monthly, facing: p.facing, status: p.status || 'available' });
const bookingOut = r => ({ id: r.id, name: r.name, phone: r.phone, plotId: r.plot_id, payment: r.payment, type: r.type, date: r.date, notes: r.notes, time: r.created_at });
const publicUrl = p => `${SUPABASE_URL}/storage/v1/object/public/gallery/${p}`;
const galleryOut = r => ({ id: r.id, title: r.title, badge: r.badge, desc: r.descr, category: r.category, type: r.type, src: publicUrl(r.path) });

/* ---------- first-run seed (default 36 plots) ---------- */
let seedP = null;
const ensureSeed = () => seedP || (seedP = (async () => {
  const done = await must(sb.from('settings').select('key').eq('key', '_seeded'));
  if (done.length) return;
  await must(sb.from('plots').upsert(defaults.map(plotRow), { onConflict: 'id', ignoreDuplicates: true }));
  await must(sb.from('settings').upsert({ key: '_seeded', value: '1' }));
})().catch(e => { seedP = null; throw e; }));

/* ---------- admin accounts (table users; owner = .env account) ---------- */
let ucache = null, utime = 0, ownerP = null;
const ensureOwner = () => ownerP || (ownerP = must(sb.from('users').upsert({ username: ADMIN_USER, hash: ADMIN_HASH, role: 'owner' }, { onConflict: 'username' })).catch(e => { ownerP = null; throw e; }));
const loadUsers = async force => {
  await ensureOwner();
  if (!force && ucache && Date.now() - utime < 20000) return ucache;
  ucache = await must(sb.from('users').select('username,hash,role')); utime = Date.now();
  return ucache;
};
const checkPw = p => typeof p === 'string' && p.length >= 8 && p.length <= 200;
const users = {
  find: async name => (await loadUsers()).find(u => u.username === name),
  fp: u => crypto.createHash('sha256').update(u.hash).digest('hex').slice(0, 10), // changes when password changes
  list: async () => (await loadUsers(true)).map(({ username, role }) => ({ username, role })),
  async add(username, password, role) {
    if (!/^[a-z0-9_.-]{3,30}$/.test(username)) return { error: 'Username ត្រូវមាន 3-30 តួ (a-z, 0-9, _ . -)' };
    if (!checkPw(password)) return { error: 'Password ត្រូវមានយ៉ាងតិច 8 តួ' };
    if ((await loadUsers(true)).some(u => u.username === username)) return { error: 'Username នេះមានរួចហើយ' };
    await must(sb.from('users').insert({ username, hash: await bcrypt.hash(password, 12), role: role === 'owner' ? 'owner' : 'staff' }));
    ucache = null; return { ok: true };
  },
  async remove(username) {
    if (username === ADMIN_USER) return { error: 'មិនអាចលុបគណនីម្ចាស់ក្នុង .env' };
    const r = await must(sb.from('users').delete().eq('username', username).select('username'));
    ucache = null;
    return r.length ? { ok: true } : { error: 'រកមិនឃើញ' };
  },
  async setPassword(username, password) {
    if (username === ADMIN_USER) return { error: 'ប្តូរ password ម្ចាស់តាម ADMIN_PASSWORD_HASH ក្នុង Environment' };
    if (!checkPw(password)) return { error: 'Password ត្រូវមានយ៉ាងតិច 8 តួ' };
    const r = await must(sb.from('users').update({ hash: await bcrypt.hash(password, 12) }).eq('username', username).select('username'));
    ucache = null;
    return r.length ? { ok: true } : { error: 'រកមិនឃើញ' };
  }
};
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10);

/* ---------- activity log (table activity) ---------- */
async function logAct(user, action, detail, ip) {
  try { await sb.from('activity').insert({ u: String(user || '-').slice(0, 30), a: action, d: String(detail || '').slice(0, 200), ip: ip || '' }); }
  catch (e) { console.error('activity log failed:', e.message); }
}

/* ---------- signed cookie session (stateless) ---------- */
const hmac = b => crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
const signToken = payload => { const b = Buffer.from(JSON.stringify(payload)).toString('base64url'); return b + '.' + hmac(b); };
async function verifyToken(tok) {
  if (typeof tok !== 'string') return null;
  const [b, mac] = tok.split('.');
  if (!b || !mac) return null;
  const a = Buffer.from(mac), c = Buffer.from(hmac(b));
  if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) return null;
  let p;
  try { p = JSON.parse(Buffer.from(b, 'base64url').toString()); } catch { return null; }
  if (!p.exp || p.exp < Date.now()) return null;
  const u = await users.find(p.u);
  if (!u || p.v !== users.fp(u)) return null; // deleted user or changed password
  p.r = u.role; // role always comes from the current record
  return p;
}
function getCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > -1 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}
const session = req => verifyToken(getCookie(req, COOKIE));

/* ---------- app + security headers ---------- */
const app = express();
app.set('trust proxy', process.env.VERCEL ? 1 : (Number(process.env.TRUST_PROXY) || 0));
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", 'https://cdn.tailwindcss.com', 'https://cdn.jsdelivr.net'],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com', 'https://cdnjs.cloudflare.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com', 'https://cdnjs.cloudflare.com'],
      imgSrc: ["'self'", 'data:', 'blob:', 'https://images.unsplash.com', 'https://placehold.co', SB_ORIGIN],
      frameSrc: ['https://www.google.com'],
      connectSrc: ["'self'", SB_ORIGIN],
      mediaSrc: ["'self'", 'blob:', SB_ORIGIN],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"]
    }
  },
  crossOriginEmbedderPolicy: false
}));

const limiter = (windowMin, max, msg) => rateLimit({ windowMs: windowMin * 60 * 1000, max, standardHeaders: true, legacyHeaders: false, message: { error: msg } });
const loginLimiter = limiter(15, 10, 'ព្យាយាមច្រើនពេក សូមរង់ចាំ ១៥នាទី');
const bookingLimiter = limiter(10, 5, 'សំណើច្រើនពេក សូមរង់ចាំបន្តិច');
app.use('/api', limiter(15, 600, 'Too many requests'));
app.use(express.json({ limit: '20kb' }));

/* ---------- helpers ---------- */
const STATUSES = ['available', 'reserved', 'sold'];
const ID_RE = /^[A-Z0-9-]{1,10}$/;
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function validatePlot(b) {
  const id = str(b.id, 10).toUpperCase();
  if (!ID_RE.test(id)) return { error: 'លេខឡូត៍មិនត្រឹមត្រូវ (A-Z, 0-9, -)' };
  let zone = str(b.zone, 20);
  if (!zone) return { error: 'តំបន់មិនត្រឹមត្រូវ' };
  if (zone.length === 1) zone = zone.toUpperCase();
  const price = Number(b.price), monthly = Number(b.monthly);
  if (!Number.isFinite(price) || price < 100 || price > 100000000) return { error: 'តម្លៃមិនត្រឹមត្រូវ' };
  if (!Number.isFinite(monthly) || monthly < 1 || monthly > 100000000) return { error: 'ប្រាក់រំលស់មិនត្រឹមត្រូវ' };
  const size = str(b.size, 40);
  if (!size) return { error: 'ទំហំដីមិនត្រឹមត្រូវ' };
  return { plot: { id, zone, zoneLabel: ZONES[zone] || zone, size, price: Math.round(price), monthly: Math.round(monthly), facing: str(b.facing, 80) || 'ទិសខាងកើត' } };
}

/* ---------- auth routes ---------- */
app.post('/api/login', loginLimiter, wrap(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || password.length > 200) return bad(res, 'Invalid request');
  const uname = username.trim().toLowerCase();
  const user = await users.find(uname);
  const passOk = await bcrypt.compare(password, user ? user.hash : DUMMY_HASH);
  if (!user || !passOk) { await logAct(uname.slice(0, 30), 'login_failed', '', req.ip); return bad(res, 'Username ឬ Password មិនត្រឹមត្រូវ', 401); }
  const token = signToken({ u: user.username, v: users.fp(user), exp: Date.now() + SESSION_HOURS * 3600 * 1000 });
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'strict', secure: IS_PROD, maxAge: SESSION_HOURS * 3600 * 1000, path: '/' });
  await logAct(user.username, 'login', '', req.ip);
  res.json({ ok: true });
}));

app.post('/api/logout', (req, res) => {
  res.clearCookie(COOKIE, { httpOnly: true, sameSite: 'strict', secure: IS_PROD, path: '/' });
  res.json({ ok: true });
});

app.get('/api/me', wrap(async (req, res) => {
  const s = await session(req);
  res.json({ admin: !!s, user: s ? s.u : null, role: s ? s.r : null });
}));

/* ---------- public, read-only ---------- */
app.get('/api/plots', wrap(async (req, res) => {
  await ensureSeed();
  res.json((await must(sb.from('plots').select('*').order('sort'))).map(plotOut));
}));
app.get('/api/gallery', wrap(async (req, res) => {
  res.json((await must(sb.from('gallery').select('*').order('created_at'))).map(galleryOut));
}));
app.get('/api/settings', wrap(async (req, res) => {
  const out = {};
  for (const { key, value } of await must(sb.from('settings').select('key,value'))) {
    if (key.startsWith('_')) continue;
    out[key] = key === 'showFlowers' ? value === 'true' : value;
  }
  res.json(out);
}));

/* ---------- public: customer booking ---------- */
app.post('/api/bookings', bookingLimiter, wrap(async (req, res) => {
  const b = req.body || {};
  const name = str(b.name, 80), phone = str(b.phone, 20);
  const plotId = str(b.plotId, 10).toUpperCase();
  if (name.length < 2) return bad(res, 'សូមបញ្ចូលឈ្មោះ');
  if (!/^[0-9+\-\s()]{6,20}$/.test(phone)) return bad(res, 'លេខទូរស័ព្ទមិនត្រឹមត្រូវ');
  const plot = (await must(sb.from('plots').select('id,status').eq('id', plotId)))[0];
  if (!plot) return bad(res, 'រកមិនឃើញឡូត៍នេះទេ');
  if (plot.status === 'sold') return bad(res, 'ឡូត៍នេះត្រូវបានលក់រួចហើយ', 409);
  const id = 'BK-' + crypto.randomInt(100000, 999999);
  await must(sb.from('bookings').insert({ id, name, phone, plot_id: plotId, payment: str(b.payment, 100), type: str(b.type, 100), date: str(b.visitDate || b.date, 40), notes: str(b.notes, 300) }));
  if (plot.status === 'available') await must(sb.from('plots').update({ status: 'reserved' }).eq('id', plotId));
  await logAct('customer', 'booking', `${id} ${plotId} ${name}`, req.ip);
  res.json({ ok: true, id });
}));

/* ---------- admin API (session + CSRF header required) ---------- */
const admin = express.Router();
admin.use(wrap(async (req, res, next) => {
  const s = await session(req);
  if (!s) return bad(res, 'Unauthorized', 401);
  if (req.method !== 'GET' && req.headers['x-requested-with'] !== 'skyworld') return bad(res, 'Forbidden', 403);
  req.user = s;
  next();
}));
const act = (req, a, d) => logAct(req.user.u, a, d, req.ip);
const ownerOnly = (req, res, next) => (req.user.r === 'owner' ? next() : bad(res, 'សម្រាប់ម្ចាស់តែប៉ុណ្ណោះ', 403));
const updPlot = async (id, patch) => (await must(sb.from('plots').update(patch).eq('id', id).select()))[0];

admin.get('/bookings', wrap(async (req, res) => {
  res.json((await must(sb.from('bookings').select('*').order('created_at', { ascending: false }).limit(1000))).map(bookingOut));
}));
admin.delete('/bookings/:id', wrap(async (req, res) => {
  const r = await must(sb.from('bookings').delete().eq('id', req.params.id).select('id'));
  if (!r.length) return bad(res, 'Not found', 404);
  await act(req, 'booking_delete', req.params.id);
  res.json({ ok: true });
}));

admin.post('/plots', wrap(async (req, res) => {
  const { plot, error } = validatePlot(req.body || {});
  if (error) return bad(res, error);
  const ex = (await must(sb.from('plots').select('status').eq('id', plot.id)))[0];
  await must(sb.from('plots').upsert({ ...plotRow(plot), status: ex ? ex.status : 'available' }, { onConflict: 'id' }));
  await act(req, 'plot_save', `${plot.id} $${plot.price}`);
  res.json({ ...plot, status: ex ? ex.status : 'available' });
}));
admin.post('/plots/reset', ownerOnly, wrap(async (req, res) => {
  await must(sb.from('plots').delete().neq('id', ''));
  await must(sb.from('plots').insert(defaults.map(plotRow)));
  await act(req, 'plots_reset', '');
  res.json({ ok: true });
}));
admin.patch('/plots/:id', wrap(async (req, res) => {
  const b = req.body || {};
  const size = str(b.size, 40), facing = str(b.facing, 80), monthly = Number(b.monthly);
  if (!size || !Number.isFinite(monthly) || monthly < 1 || monthly > 100000000) return bad(res, 'ទិន្នន័យមិនត្រឹមត្រូវ');
  const patch = { size, monthly: Math.round(monthly) };
  if (facing) patch.facing = facing;
  const p = await updPlot(req.params.id, patch);
  if (!p) return bad(res, 'Not found', 404);
  await act(req, 'plot_edit', `${p.id} ${p.size} ${p.monthly}/mo`);
  res.json(plotOut(p));
}));
admin.patch('/plots/:id/status', wrap(async (req, res) => {
  if (!STATUSES.includes(req.body && req.body.status)) return bad(res, 'Invalid status');
  const p = await updPlot(req.params.id, { status: req.body.status });
  if (!p) return bad(res, 'Not found', 404);
  await act(req, 'plot_status', `${p.id} -> ${p.status}`);
  res.json(plotOut(p));
}));
admin.patch('/plots/:id/price', wrap(async (req, res) => {
  const price = Number(req.body && req.body.price);
  if (!Number.isFinite(price) || price < 100 || price > 100000000) return bad(res, 'តម្លៃមិនត្រឹមត្រូវ');
  const p = await updPlot(req.params.id, { price: Math.round(price), monthly: Math.max(1, Math.round(price / 60)) });
  if (!p) return bad(res, 'Not found', 404);
  await act(req, 'plot_price', `${p.id} $${p.price}`);
  res.json(plotOut(p));
}));
admin.delete('/plots/:id', wrap(async (req, res) => {
  const r = await must(sb.from('plots').delete().eq('id', req.params.id).select('id'));
  if (!r.length) return bad(res, 'Not found', 404);
  await act(req, 'plot_delete', req.params.id);
  res.json({ ok: true });
}));

/* ----- media: browser uploads straight to Supabase Storage (signed URL); images <=5MB, videos <=50MB ----- */
const MAX_IMAGE = 5 * 1024 * 1024, MAX_VIDEO = 50 * 1024 * 1024;
const EXT = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif', 'video/mp4': 'mp4', 'video/webm': 'webm' };
const PATH_RE = /^[a-f0-9]{24}\.(jpg|png|webp|gif|mp4|webm)$/;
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
admin.post('/gallery/upload-url', wrap(async (req, res) => {
  const ext = EXT[str((req.body || {}).contentType, 40)];
  if (!ext) return bad(res, 'អនុញ្ញាតតែរូបភាព (JPG, PNG, WEBP, GIF) ឬវីដេអូ (MP4, WEBM) ប៉ុណ្ណោះ');
  const p = crypto.randomBytes(12).toString('hex') + '.' + ext;
  const { data, error } = await sb.storage.from('gallery').createSignedUploadUrl(p);
  if (error) throw new Error(error.message);
  res.json({ url: SUPABASE_URL, anonKey: ANON_KEY, path: p, token: data.token });
}));
admin.post('/gallery', wrap(async (req, res) => {
  const b = req.body || {};
  const p = str(b.path, 60);
  if (!PATH_RE.test(p)) return bad(res, 'Invalid path');
  const drop = () => sb.storage.from('gallery').remove([p]).catch(() => {});
  const title = str(b.title, 100);
  if (!title) { await drop(); return bad(res, 'សូមបញ្ចូលចំណងជើង'); }
  // verify the uploaded file really exists, has a real image/video signature and a legal size
  const r = await fetch(publicUrl(p), { headers: { Range: 'bytes=0-15' } });
  if (r.status !== 200 && r.status !== 206) return bad(res, 'រកមិនឃើញឯកសារដែលបាន upload');
  const cr = r.headers.get('content-range');
  const total = cr ? Number(cr.split('/')[1]) : Number(r.headers.get('content-length'));
  const reader = r.body.getReader();
  const { value } = await reader.read();
  reader.cancel().catch(() => {});
  const kind = detectMedia(Buffer.from(value || []));
  if (!kind || kind.ext !== p.split('.')[1]) { await drop(); return bad(res, 'ឯកសារមិនមែនជារូបភាព/វីដេអូត្រឹមត្រូវ'); }
  if (kind.type === 'image' && total > MAX_IMAGE) { await drop(); return bad(res, 'រូបភាពធំពេក (អតិបរមា 5MB)'); }
  if (kind.type === 'video' && total > MAX_VIDEO) { await drop(); return bad(res, 'វីដេអូធំពេក (អតិបរមា 50MB)'); }
  const row = {
    id: crypto.randomBytes(8).toString('hex'), title,
    badge: str(b.badge, 40) || (kind.type === 'video' ? 'វីដេអូថ្មី' : 'រូបភាពថ្មី'),
    descr: str(b.desc, 300), type: kind.type, category: kind.type === 'video' ? 'video' : 'site', path: p
  };
  await must(sb.from('gallery').insert(row));
  await act(req, 'gallery_add', `${kind.type}: ${title}`);
  res.json(galleryOut(row));
}));
admin.patch('/gallery/:id', wrap(async (req, res) => {
  const b = req.body || {};
  if (b.move === 'up' || b.move === 'down') {
    const rows = await must(sb.from('gallery').select('id,title,created_at').order('created_at'));
    const i = rows.findIndex(r => r.id === req.params.id);
    if (i < 0) return bad(res, 'Not found', 404);
    const j = b.move === 'up' ? i - 1 : i + 1;
    if (j < 0 || j >= rows.length) return res.json({ ok: true });
    await must(sb.from('gallery').update({ created_at: rows[j].created_at }).eq('id', rows[i].id));
    await must(sb.from('gallery').update({ created_at: rows[i].created_at }).eq('id', rows[j].id));
    await act(req, 'gallery_move', `${rows[i].title} ${b.move}`);
    return res.json({ ok: true });
  }
  const patch = {};
  if (typeof b.title === 'string') { patch.title = str(b.title, 100); if (!patch.title) return bad(res, 'សូមបញ្ចូលចំណងជើង'); }
  if (typeof b.badge === 'string') patch.badge = str(b.badge, 40);
  if (typeof b.desc === 'string') patch.descr = str(b.desc, 300);
  if (!Object.keys(patch).length) return bad(res, 'គ្មានអ្វីត្រូវកែ');
  const r = await must(sb.from('gallery').update(patch).eq('id', req.params.id).select());
  if (!r.length) return bad(res, 'Not found', 404);
  await act(req, 'gallery_edit', r[0].title);
  res.json(galleryOut(r[0]));
}));
admin.delete('/gallery/:id', wrap(async (req, res) => {
  const r = await must(sb.from('gallery').delete().eq('id', req.params.id).select());
  if (!r.length) return bad(res, 'Not found', 404);
  await sb.storage.from('gallery').remove([r[0].path]).catch(() => {});
  await act(req, 'gallery_delete', r[0].title);
  res.json({ ok: true });
}));

admin.put('/settings', ownerOnly, wrap(async (req, res) => {
  const allowed = ['brandTitle', 'brandSubtitle', 'heroBadge', 'heroDesc', 'startPrice', 'heroSizes', 'installmentText', 'roadWidth', 'titleDeed', 'phones', 'telegramHandle', 'address', 'hours', 'telegramUrl', 'mapsUrl',
    'heroVideo', 'phoneDisplay', 'phoneTel', 'phoneList', 'companyName', 'contactIntro', 'mapEmbed', 'mapNote'];
  const s = {};
  for (const k of allowed) if (typeof (req.body || {})[k] === 'string') s[k] = str(req.body[k], k === 'mapEmbed' ? 1000 : 500);
  if (typeof (req.body || {}).showFlowers === 'boolean') s.showFlowers = String(req.body.showFlowers);
  const rows = Object.entries(s).map(([key, value]) => ({ key, value }));
  if (rows.length) await must(sb.from('settings').upsert(rows, { onConflict: 'key' }));
  await act(req, 'settings_edit', Object.keys(s).join(','));
  res.json({ ok: true });
}));

admin.get('/users', ownerOnly, wrap(async (req, res) => res.json(await users.list())));
admin.post('/users', ownerOnly, wrap(async (req, res) => {
  const b = req.body || {};
  const r = await users.add(str(b.username, 30).toLowerCase(), typeof b.password === 'string' ? b.password : '', b.role);
  if (r.error) return bad(res, r.error);
  await act(req, 'user_add', `${str(b.username, 30).toLowerCase()} (${b.role === 'owner' ? 'owner' : 'staff'})`);
  res.json({ ok: true });
}));
admin.delete('/users/:u', ownerOnly, wrap(async (req, res) => {
  if (req.params.u === req.user.u) return bad(res, 'មិនអាចលុបខ្លួនឯង');
  const r = await users.remove(req.params.u);
  if (r.error) return bad(res, r.error);
  await act(req, 'user_delete', req.params.u);
  res.json({ ok: true });
}));
admin.patch('/users/:u/password', ownerOnly, wrap(async (req, res) => {
  const r = await users.setPassword(req.params.u, (req.body || {}).password);
  if (r.error) return bad(res, r.error);
  await act(req, 'user_password', req.params.u);
  res.json({ ok: true });
}));
admin.get('/activity', ownerOnly, wrap(async (req, res) => {
  res.json(await must(sb.from('activity').select('t,u,a,d,ip').order('t', { ascending: false }).limit(300)));
}));

app.use('/api/admin', admin);

/* ---------- pages ---------- */
// The admin page itself is only served to a logged-in admin
app.get(['/admin', '/admin.html'], wrap(async (req, res) => {
  if (!(await session(req))) return res.redirect('/login.html');
  res.set('Cache-Control', 'no-store');
  res.sendFile(path.join(ROOT, 'views', 'admin.html'));
}));
app.use(express.static(path.join(ROOT, 'public'), { dotfiles: 'deny' })); // local dev; on Vercel public/ is served by the CDN

app.use('/api', (req, res) => bad(res, 'Not found', 404));
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') return bad(res, 'Invalid JSON');
  console.error(err);
  bad(res, 'Server error', 500);
});

module.exports = app;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Skyworld running on http://localhost:${PORT}  (admin: /admin)`));
}