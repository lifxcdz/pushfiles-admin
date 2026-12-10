// PushFiles admin (web 2). Shares the Upstash Redis of web 1 and controls it.
// No dependencies. Env: see .env.example
const crypto = require('crypto'), tls = require('tls');
const { ADMIN_SECRET: SS = '', ADMIN_PASSWORD: PW = '', ADMIN_EMAILS = '', SITE_URL = '' } = process.env;
const RU = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL, RT = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
const SMTP_USER = (process.env.SMTP_USER || '').trim(), SMTP_PASS = (process.env.SMTP_PASS || '').replace(/\s+/g, '');
const EMAILS = ADMIN_EMAILS.split(',').map(x => x.trim().toLowerCase()).filter(Boolean), MFA = !!(SMTP_USER && SMTP_PASS && EMAILS.length);
const SESSION_H = Math.max(1, +process.env.ADMIN_SESSION_HOURS || 12);

const key = () => crypto.createHash('sha256').update('admin:' + SS).digest();
const enc = o => { const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key(), iv); const d = Buffer.concat([c.update(JSON.stringify(o), 'utf8'), c.final()]); return Buffer.concat([iv, c.getAuthTag(), d]).toString('base64url'); };
const dec = s => { try { const b = Buffer.from(s, 'base64url'), d = crypto.createDecipheriv('aes-256-gcm', key(), b.subarray(0, 12)); d.setAuthTag(b.subarray(12, 28)); return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8')); } catch { return null; } };
const hm = (...a) => crypto.createHmac('sha256', key()).update(a.join('|')).digest('hex');
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(a => a[0]));
const setCookie = (res, n, v, age) => res.setHeader('Set-Cookie', [].concat(res.getHeader('Set-Cookie') || [], `${n}=${v}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`));
const same = (a, b) => { const x = crypto.createHash('sha256').update(String(a)).digest(), y = crypto.createHash('sha256').update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
const mask = e => String(e || '').replace(/^(.).*(@.*)$/, '$1***$2');

// ---- Redis (Upstash REST) ----
const rd = async (...c) => { if (!RU) return null; try { const r = await fetch(RU, { method: 'POST', headers: { Authorization: 'Bearer ' + RT }, body: JSON.stringify(c) }); return (await r.json()).result; } catch { return null; } };
const rp = async cmds => { if (!RU) return cmds.map(() => null); try { const r = await fetch(RU + '/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + RT }, body: JSON.stringify(cmds) }); return (await r.json()).map(x => x.result); } catch { return cmds.map(() => null); } };
const mem = new Map(); // fallback rate limit when Redis is missing (per instance)
const hits = async (k, ttl) => { if (RU) { const n = await rd('INCR', k); if (n === 1) await rd('EXPIRE', k, ttl); return n; } const now = Date.now(), e = mem.get(k); if (!e || e.x < now) { mem.set(k, { n: 1, x: now + ttl * 1000 }); return 1; } return ++e.n; };
const audit = (who, a, d) => rd('LPUSH', 'ghum:alog', JSON.stringify({ t: Date.now(), u: who, a, d: d || '' })).then(() => rd('LTRIM', 'ghum:alog', 0, 499));

// ---- Gmail SMTP (code for admin login) ----
const smtp = (to, subject, text) => new Promise((resolve, reject) => {
  const host = process.env.SMTP_HOST || 'smtp.gmail.com', port = +process.env.SMTP_PORT || 465;
  if (/[\r\n<>]/.test(to)) return reject(new Error('bad recipient'));
  const sock = tls.connect({ host, port, servername: host }), b64 = x => Buffer.from(x).toString('base64'), wrap = x => b64(x).match(/.{1,76}/g).join('\r\n');
  let buf = '', step = 0, done = false;
  const fail = m => { if (done) return; done = true; sock.destroy(); reject(new Error(m)); };
  const msg = [`From: =?UTF-8?B?${b64('PushFiles Admin')}?= <${SMTP_USER}>`, `To: ${to}`, `Subject: =?UTF-8?B?${b64(subject)}?=`, 'MIME-Version: 1.0', 'Date: ' + new Date().toUTCString(), 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '', wrap(text)].join('\r\n');
  const plan = [[220, 'EHLO pushfiles-admin'], [250, 'AUTH LOGIN'], [334, b64(SMTP_USER)], [334, b64(SMTP_PASS)], [235, `MAIL FROM:<${SMTP_USER}>`], [250, `RCPT TO:<${to}>`], [250, 'DATA'], [354, msg + '\r\n.'], [250, 'QUIT']];
  sock.setTimeout(15000, () => fail('timeout'));
  sock.on('error', e => fail(e.message));
  sock.on('data', d => {
    buf += d; let m;
    while ((m = /^(?:\d{3}-[^\n]*\r?\n)*(\d{3}) [^\n]*\r?\n/.exec(buf))) {
      buf = buf.slice(m[0].length); const code = +m[1];
      if (step >= plan.length) return;
      if (code !== plan[step][0]) return fail(m[0].trim().slice(0, 120));
      sock.write(plan[step][1] + '\r\n'); step++;
      if (step === plan.length) { done = true; sock.end(); return resolve(); }
    }
  });
});

const J = v => { try { return JSON.parse(v); } catch { return null; } };
const day = off => new Date(Date.now() - off * 864e5).toISOString().slice(0, 10);

module.exports = async (req, res) => {
  const route = [].concat(req.query.route || new URL(req.url, 'http://x').pathname.replace(/^\/api\//, '')).join('/').replace(/\/+$/, ''), body = req.body || {}, ck = cookies(req);
  const send = (c, o) => { res.statusCode = c; res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Robots-Tag', 'noindex'); res.setHeader('X-Frame-Options', 'DENY'); res.end(JSON.stringify(o)); };
  const ip = String((req.headers['x-forwarded-for'] || '').split(',')[0] || 'x').trim().slice(0, 45);
  try {
    if (!SS || SS.length < 24 || !PW) return send(500, { error: 'Admin is not configured: set ADMIN_SECRET (24+ chars) and ADMIN_PASSWORD.' });
    if (req.method === 'POST') {
      if (req.headers['x-admin'] !== '1') return send(403, { error: 'Bad request' });
      const o = req.headers.origin; if (o && new URL(o).host !== req.headers.host) return send(403, { error: 'Bad origin' });
    }
    const sess = ck.adm && dec(ck.adm), authed = !!(sess && sess.exp > Date.now());

    // ---- auth ----
    if (route === 'auth/status') return send(200, { authed, email: authed ? mask(sess.e) : '', mfa: MFA, redis: !!RU, site: SITE_URL });
    if (route === 'auth/login') {
      if ((await hits('adm:rl:' + ip, 900)) > 8) return send(429, { error: 'Terlalu banyak percobaan. Coba lagi 15 menit lagi.' });
      const email = String(body.email || '').trim().toLowerCase();
      if (!same(body.password || '', PW) || (EMAILS.length && !EMAILS.includes(email))) { await new Promise(r => setTimeout(r, 600)); return send(401, { error: 'Email atau password salah.' }); }
      if (!MFA) { setCookie(res, 'adm', enc({ e: email || 'admin', exp: Date.now() + SESSION_H * 3600e3 }), SESSION_H * 3600); await audit(email || 'admin', 'login', 'password only'); return send(200, { ok: true }); }
      if ((await hits('adm:vs:' + email, 3600)) > 6) return send(429, { error: 'Terlalu banyak kode diminta. Coba lagi nanti.' });
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0'), exp = Date.now() + 600e3;
      try { await smtp(email, `Kode login admin PushFiles: ${code}`, `Kode login admin kamu: ${code}\n\nBerlaku 10 menit. Kalau bukan kamu yang login, abaikan email ini dan segera ganti ADMIN_PASSWORD.\nPermintaan dari IP: ${ip}`); }
      catch (e) { return send(502, { error: 'Gagal mengirim kode: ' + String(e.message).slice(0, 100) }); }
      setCookie(res, 'adp', enc({ e: email, h: hm(code, email, exp), exp }), 600);
      return send(200, { step: 'code', email: mask(email) });
    }
    if (route === 'auth/verify') {
      const p = ck.adp && dec(ck.adp), code = String(body.code || '').replace(/\D/g, '');
      if (!p || p.exp < Date.now()) return send(400, { error: 'Kode kedaluwarsa. Login ulang.' });
      if ((await hits('adm:vt:' + p.e, 600)) > 5) return send(429, { error: 'Terlalu banyak percobaan. Login ulang nanti.' });
      if (!same(hm(code, p.e, p.exp), p.h)) return send(401, { error: 'Kode salah.' });
      setCookie(res, 'adp', '', 0); setCookie(res, 'adm', enc({ e: p.e, exp: Date.now() + SESSION_H * 3600e3 }), SESSION_H * 3600);
      if (RU) await rd('DEL', 'adm:vt:' + p.e);
      await audit(p.e, 'login', 'password + email code'); return send(200, { ok: true });
    }
    if (route === 'auth/logout') { setCookie(res, 'adm', '', 0); setCookie(res, 'adp', '', 0); return send(200, { ok: true }); }
    if (!authed) return send(401, { error: 'Belum login', auth: true });
    const me = sess.e;
    if (!RU) return send(200, { noredis: true, error: 'Redis belum dihubungkan (UPSTASH_REDIS_REST_URL / TOKEN).' });

    // ---- dashboard ----
    if (route === 'stats') {
      const days = Math.min(90, Math.max(7, +req.query.days || 30)), list = Array.from({ length: days }, (_, i) => day(days - 1 - i));
      const r = await rp([['MGET', 'ghum:c:uploads', 'ghum:c:logins', 'ghum:c:usage', 'ghum:c:files'], ['HKEYS', 'ghum:users'], ['SCARD', 'ghum:banned'], ['HVALS', 'ghum:ratings'], ['GET', 'ghum:cfg'], ...list.map(d => ['HGETALL', 'ghum:d:' + d]), ['HKEYS', 'ghum:profiles']]);
      const t = (r[0] || []).map(x => +x || 0), rt = (r[3] || []).map(Number), cfg = J(r[4]) || {};
      const series = list.map((d, i) => { const a = r[5 + i] || [], o = {}; for (let k = 0; k < a.length; k += 2) o[a[k]] = +a[k + 1]; return { d, uploads: o.uploads || 0, files: o.files || 0, logins: o.logins || 0, usage: o.usage || 0 }; });
      return send(200, { totals: { uploads: t[0] || 0, logins: t[1] || 0, usage: t[2] || 0, files: t[3] || 0 }, users: new Set([...(r[1] || []), ...(r[r.length - 1] || [])]).size, banned: +r[2] || 0, rating: { avg: rt.length ? rt.reduce((a, b) => a + b, 0) / rt.length : 0, count: rt.length }, maint: !!cfg.maint, ann: !!(cfg.ann && cfg.ann.on), series });
    }

    // ---- users ----
    if (route === 'users') {
      const [h, b, pr] = await rp([['HGETALL', 'ghum:users'], ['SMEMBERS', 'ghum:banned'], ['HGETALL', 'ghum:profiles']]), ban = new Set(b || []), all = [];
      for (let i = 0; i < (h || []).length; i += 2) { const o = J(h[i + 1]); if (o) all.push({ id: h[i], n: o.n || h[i], a: o.a || '', p: o.p || '', e: mask(o.e), f: o.f || 0, t: o.t || 0, banned: ban.has(h[i]) }); }
      for (let i = 0; i < (pr || []).length; i += 2) { const o = J(pr[i + 1]); if (o && !all.some(u => u.id === pr[i])) all.push({ id: pr[i], n: o.n || pr[i], a: o.a || '', p: o.p || '', e: '', f: o.t || 0, t: o.t || 0, banned: ban.has(pr[i]) }); }
      for (const id of ban) if (!all.some(u => u.id === id)) all.push({ id, n: id, a: '', p: '', e: '', f: 0, t: 0, banned: true });
      const q = String(req.query.q || '').toLowerCase(), f = String(req.query.f || '');
      let l = all.filter(u => (!q || u.n.toLowerCase().includes(q) || u.id.toLowerCase().includes(q)) && (f !== 'banned' || u.banned) && (!f || f === 'banned' || u.p === f));
      l.sort((a, b2) => b2.t - a.t); const page = Math.max(1, +req.query.page || 1), size = 25;
      return send(200, { total: l.length, page, size, items: l.slice((page - 1) * size, page * size) });
    }
    if (route === 'user/ban') {
      const id = String(body.id || ''); if (!/^(gh:[\w-]{1,39}|g:\d{5,30})$/.test(id)) return send(400, { error: 'ID tidak valid' });
      await rd(body.ban ? 'SADD' : 'SREM', 'ghum:banned', id); await audit(me, body.ban ? 'ban' : 'unban', id); return send(200, { ok: true });
    }
    if (route === 'user/hide') {
      const id = String(body.id || ''); if (!/^(gh:[\w-]{1,39}|g:\d{5,30})$/.test(id)) return send(400, { error: 'ID tidak valid' });
      await rd('SADD', 'ghum:hidden', id); await rd('HDEL', 'ghum:profiles', id); await audit(me, 'hide-profile', id); return send(200, { ok: true });
    }

    // ---- site control ----
    if (route === 'config') return send(200, { cfg: J(await rd('GET', 'ghum:cfg')) || {} });
    if (route === 'config/save') {
      const old = J(await rd('GET', 'ghum:cfg')) || {}, a = body.ann || {}, l = body.limits || {};
      const text = String(a.text || '').trim().slice(0, 300), kind = ['info', 'warn', 'ok'].includes(a.kind) ? a.kind : 'info';
      const cfg = { maint: !!body.maint, maintMsg: String(body.maintMsg || '').trim().slice(0, 300), ann: { on: !!a.on && !!text, text, kind, id: old.ann && old.ann.text === text ? old.ann.id : Date.now().toString(36) }, limits: { filesPerHour: Math.min(100000, Math.max(0, Math.floor(+l.filesPerHour || 0))), codesPerHour: Math.min(100, Math.max(0, Math.floor(+l.codesPerHour || 0))) } };
      await rd('SET', 'ghum:cfg', JSON.stringify(cfg));
      const ch = []; if (!!old.maint !== cfg.maint) ch.push('maintenance ' + (cfg.maint ? 'ON' : 'OFF')); if (JSON.stringify(old.ann || {}) !== JSON.stringify(cfg.ann)) ch.push('pengumuman'); if (JSON.stringify(old.limits || {}) !== JSON.stringify(cfg.limits)) ch.push('batas');
      await audit(me, 'config', ch.join(', ') || 'tanpa perubahan'); return send(200, { ok: true, cfg });
    }

    // ---- ratings ----
    if (route === 'ratings') {
      const h = await rd('HGETALL', 'ghum:ratings') || [], items = [], dist = [0, 0, 0, 0, 0];
      for (let i = 0; i < h.length; i += 2) { const n = +h[i + 1]; if (n >= 1 && n <= 5) { items.push({ login: h[i], stars: n }); dist[n - 1]++; } }
      return send(200, { items: items.sort((a, b) => a.stars - b.stars || a.login.localeCompare(b.login)), dist, avg: items.length ? items.reduce((a, b) => a + b.stars, 0) / items.length : 0 });
    }
    if (route === 'rating/delete') { const l = String(body.login || ''); if (!/^[\w-]{1,39}$/.test(l)) return send(400, { error: 'Tidak valid' }); await rd('HDEL', 'ghum:ratings', l); await audit(me, 'rating-delete', l); return send(200, { ok: true }); }

    // ---- logs ----
    if (route === 'log') { const l = await rd('LRANGE', 'ghum:log', 0, 299) || []; return send(200, { items: l.map(J).filter(Boolean) }); }
    if (route === 'audit') { const l = await rd('LRANGE', 'ghum:alog', 0, 199) || []; return send(200, { items: l.map(J).filter(Boolean) }); }
    return send(404, { error: 'Not found' });
  } catch (e) { console.error(e); return send(500, { error: 'Server error' }); }
};
