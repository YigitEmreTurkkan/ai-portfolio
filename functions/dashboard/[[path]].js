// Private owner dashboard: yigitemreturkkan.com/dashboard
// Password-protected (HMAC compare + signed cookie). All secrets live in Cloudflare env vars:
//   DASH_SALT, DASH_PASS_HASH, DASH_SECRET          (login)
//   CF_API_TOKEN, CF_ACCOUNT_ID                     (Web Analytics, read-only)
//   SUPABASE_URL, SUPABASE_SERVICE_KEY              (calls dashboard_stats(), numbers only)
// Nothing here is ever sent to the browser except computed results.

const SITES = [
  { name: 'Produstra', url: 'https://produstra.com', host: 'produstra.com' },
  { name: 'Hızlı Sözleşme', url: 'https://hizlisozlesme.com', host: 'hizlisozlesme.com' },
  { name: 'Poliçem AI', url: 'https://policemai.groupt4.com', host: 'policemai.groupt4.com' },
  { name: 'T4 Group', url: 'https://groupt4.com', host: 'groupt4.com' },
  { name: 'T4 Academy', url: 'https://academy.groupt4.com', host: 'academy.groupt4.com' },
  { name: 'Portfolyo', url: 'https://yigitemreturkkan.com', host: 'yigitemreturkkan.com' },
];

const COOKIE = 'dash';
const MAX_AGE = 60 * 60 * 24 * 90; // log in once; this browser stays signed in for 90 days (HttpOnly, Secure, SameSite=Strict)
const fails = new Map(); // ip -> {n, until}  (per isolate; a soft brake, not the only defence)

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
// Slow password hash (PBKDF2-SHA256, 100k rounds = Workers maximum). Salt is the DASH_SALT string itself.
async function pbkdf2(password, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, k, 256));
}
function same(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
// Same-origin check for POSTs. Referrer-Policy: no-referrer makes browsers send "Origin: null" on same-site forms,
// so Sec-Fetch-Site (set by the browser, not forgeable by page scripts) is the primary signal.
function sameOrigin(request, url) {
  const sf = request.headers.get('Sec-Fetch-Site');
  if (sf) return sf === 'same-origin';
  const o = request.headers.get('Origin');
  return !o || o === url.origin;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function cookieOf(request) {
  const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|; )' + COOKIE + '=([^;]+)'));
  return m ? m[1] : '';
}
async function authed(request, env) {
  if (!env.DASH_SECRET) return false;
  const [exp, sig] = cookieOf(request).split('.');
  if (!exp || !sig || Number(exp) < Date.now() / 1000) return false;
  return same(sig, await hmac(env.DASH_SECRET, exp));
}

const baseHeaders = {
  'Cache-Control': 'no-store',
  'X-Robots-Tag': 'noindex, nofollow',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'Strict-Transport-Security': 'max-age=31536000',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
};
const html = (body, status = 200) =>
  new Response(body, { status, headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' } });
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { ...baseHeaders, 'Content-Type': 'application/json' } });

// ---------- data sources (each fails on its own, never the whole page) ----------

async function health() {
  return Promise.all(
    SITES.map(async (s) => {
      const t0 = Date.now();
      try {
        const r = await fetch(s.url, { method: 'GET', redirect: 'follow', headers: { 'User-Agent': 'owner-dashboard-healthcheck' }, signal: AbortSignal.timeout(8000) });
        return { name: s.name, url: s.url, host: s.host, ok: r.ok, status: r.status, ms: Date.now() - t0 };
      } catch (e) {
        return { name: s.name, url: s.url, host: s.host, ok: false, status: 0, ms: Date.now() - t0, error: String(e.message || e) };
      }
    }),
  );
}

async function traffic(env) {
  if (!env.CF_API_TOKEN || !env.CF_ACCOUNT_ID) return { error: 'CF_API_TOKEN / CF_ACCOUNT_ID tanımlı değil' };
  const end = new Date();
  const start = new Date(end.getTime() - 7 * 86400000);
  const query = `query($acc:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$acc}){
    rumPageloadEventsAdaptiveGroups(limit:100,filter:{datetime_geq:$s,datetime_leq:$e}){count sum{visits} dimensions{requestHost}}}}}`;
  const r = await fetch('https://api.cloudflare.com/client/v4/graphql', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + env.CF_API_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query, variables: { acc: env.CF_ACCOUNT_ID, s: start.toISOString(), e: end.toISOString() } }),
  });
  const d = await r.json();
  if (d.errors && d.errors.length) return { error: d.errors[0].message };
  const rows = d?.data?.viewer?.accounts?.[0]?.rumPageloadEventsAdaptiveGroups || [];
  const byHost = {};
  for (const x of rows) {
    const h = x.dimensions.requestHost;
    byHost[h] = byHost[h] || { views: 0, visits: 0 };
    byHost[h].views += x.count;
    byHost[h].visits += x.sum?.visits || 0;
  }
  return { days: 7, byHost };
}

async function policemai(env) {
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) return { error: 'SUPABASE_URL / SUPABASE_SERVICE_KEY tanımlı değil' };
  const r = await fetch(env.SUPABASE_URL.replace(/\/$/, '') + '/rest/v1/rpc/dashboard_stats', {
    method: 'POST',
    headers: { apikey: env.SUPABASE_SERVICE_KEY, Authorization: 'Bearer ' + env.SUPABASE_SERVICE_KEY, 'Content-Type': 'application/json' },
    body: '{}',
  });
  if (!r.ok) return { error: 'Supabase ' + r.status + ' (0021_dashboard_stats.sql uygulandı mı?)' };
  return r.json();
}

// ---- ChainBud: Google Analytics 4 Data API (read-only service account) ----
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
async function googleToken(env) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64u(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const body = b64u(enc.encode(JSON.stringify({ iss: env.GA4_SA_EMAIL, scope: 'https://www.googleapis.com/auth/analytics.readonly', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 })));
  const pem = env.GA4_SA_PRIVATE_KEY.replaceAll('\\n', '\n').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = b64u(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(head + '.' + body)));
  const { d, r } = await gjson('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + head + '.' + body + '.' + sig,
  });
  if (!d.access_token) throw new Error('Google token: ' + (d.error_description || d.error || r.status));
  gTok = { t: d.access_token, exp: Date.now() + 50 * 60 * 1000 };
  return d.access_token;
}
// Google's edge sometimes answers with an HTML error page: retry a few times before giving up.
let gTok = { t: '', exp: 0 };
async function gjson(url, init) {
  let last = '';
  for (let i = 0; i < 4; i++) {
    const r = await fetch(url, init);
    const txt = await r.text();
    try { return { d: JSON.parse(txt), r }; } catch { last = 'HTTP ' + r.status; }
    await sleep(500 * (i + 1));
  }
  throw new Error('Google yanıtı okunamadı (' + last + ')');
}
async function chainbud(env) {
  if (!env.GA4_PROPERTY_ID || !env.GA4_SA_EMAIL || !env.GA4_SA_PRIVATE_KEY) return { error: 'GA4_* tanımlı değil' };
  const token = gTok.t && gTok.exp > Date.now() ? gTok.t : await googleToken(env);
  const run = async (b) => {
    const { d, r } = await gjson('https://analyticsdata.googleapis.com/v1beta/properties/' + env.GA4_PROPERTY_ID + ':runReport', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify(b),
    });
    if (!r.ok) throw new Error('GA4 ' + r.status + ': ' + (d.error?.message || '').slice(0, 160));
    return d.rows || [];
  };
  const [users, events, countries] = await Promise.all([
    run({ dateRanges: [{ startDate: '7daysAgo', endDate: 'today' }, { startDate: '30daysAgo', endDate: 'today' }], metrics: [{ name: 'activeUsers' }, { name: 'newUsers' }, { name: 'sessions' }] }),
    run({ dateRanges: [{ startDate: '30daysAgo', endDate: 'today' }], dimensions: [{ name: 'eventName' }], metrics: [{ name: 'eventCount' }], orderBys: [{ metric: { metricName: 'eventCount' }, desc: true }], limit: 25 }),
    run({ dateRanges: [{ startDate: '30daysAgo', endDate: 'today' }], dimensions: [{ name: 'country' }], metrics: [{ name: 'activeUsers' }], orderBys: [{ metric: { metricName: 'activeUsers' }, desc: true }], limit: 5 }),
  ]);
  const u7 = users.find((x) => x.dimensionValues?.[0]?.value === 'date_range_0');
  const u30 = users.find((x) => x.dimensionValues?.[0]?.value === 'date_range_1');
  const mv = (x, i) => Number(x?.metricValues?.[i]?.value || 0);
  return {
    active7: mv(u7, 0), new7: mv(u7, 1), sessions7: mv(u7, 2),
    active30: mv(u30, 0), new30: mv(u30, 1), sessions30: mv(u30, 2),
    events: events.map((x) => ({ name: x.dimensionValues[0].value, n: Number(x.metricValues[0].value) })),
    countries: countries.map((x) => ({ name: x.dimensionValues[0].value, n: Number(x.metricValues[0].value) })),
  };
}

async function hq(env) {
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) return { error: 'Supabase tanımlı değil' };
  const r = await fetch(env.SUPABASE_URL.replace(/\/$/, '') + '/rest/v1/hq_snapshot?id=eq.1&select=data', {
    headers: { apikey: env.SUPABASE_SERVICE_KEY, Authorization: 'Bearer ' + env.SUPABASE_SERVICE_KEY },
  });
  if (!r.ok) return { error: 'hq_snapshot ' + r.status };
  const rows = await r.json();
  return rows[0] ? rows[0].data : {};
}

async function safe(fn) {
  try {
    return await fn();
  } catch (e) {
    return { error: String(e.message || e) };
  }
}

// ---------- Produstra accounting: live Shopier orders + a small ledger kept in hq_snapshot row 2 ----------
// Orders are read live from the Shopier API (SHOPIER_PAT secret). Only product/amount fields are passed on,
// never customer name, address or phone. Costs and extra income/expenses are stored in Supabase.

const LEDGER_ID = 2;
const sbHeaders = (env) => ({ apikey: env.SUPABASE_SERVICE_KEY, Authorization: 'Bearer ' + env.SUPABASE_SERVICE_KEY, 'Content-Type': 'application/json' });
const sbUrl = (env, p) => env.SUPABASE_URL.replace(/\/$/, '') + '/rest/v1/' + p;

async function ledgerGet(env) {
  const r = await fetch(sbUrl(env, 'hq_snapshot?id=eq.' + LEDGER_ID + '&select=data'), { headers: sbHeaders(env) });
  if (!r.ok) throw new Error('ledger ' + r.status);
  const rows = await r.json();
  const d = (rows[0] && rows[0].data) || {};
  return { costs: d.costs || {}, entries: d.entries || [], settings: { shopierPct: 5.99, komFixed: 0.49, komKdvPct: 20, stopajPct: 1, kdvPct: 20, kdvPaid: false, shipTable: { 2: 138.58, 4: 164.98 }, openBal: null, realBal: null, ...(d.settings || {}) } };
}
async function ledgerSave(env, data) {
  const r = await fetch(sbUrl(env, 'hq_snapshot?on_conflict=id'), {
    method: 'POST',
    headers: { ...sbHeaders(env), Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: JSON.stringify({ id: LEDGER_ID, data, updated_at: new Date().toISOString() }),
  });
  if (!r.ok) throw new Error('ledger save ' + r.status);
}

async function shopierGet(env, path) {
  if (!env.SHOPIER_PAT) throw new Error('SHOPIER_PAT tanımlı değil');
  const r = await fetch('https://api.shopier.com/v1/' + path, { headers: { Authorization: 'Bearer ' + env.SHOPIER_PAT, Accept: 'application/json' } });
  if (!r.ok) throw new Error('Shopier ' + r.status);
  return r.json();
}

async function shopierOrders(env) {
  if (!env.SHOPIER_PAT) throw new Error('SHOPIER_PAT tanımlı değil');
  const iso = (d) => d.toISOString().replace(/\.\d+Z$/, 'Z');
  const now = new Date();
  const since = new Date(now.getTime() - 365 * 864e5);
  const all = [];
  for (let page = 1; page <= 20; page++) {
    const r = await fetch('https://api.shopier.com/v1/orders?dateStart=' + iso(since) + '&dateEnd=' + iso(now) + '&limit=50&page=' + page, {
      headers: { Authorization: 'Bearer ' + env.SHOPIER_PAT, Accept: 'application/json' },
    });
    if (!r.ok) throw new Error('Shopier ' + r.status);
    all.push(...(await r.json()));
    if (page >= Number(r.headers.get('Shopier-Pagination-Total-Pages') || 1)) break;
  }
  return all.map((o) => ({
    id: String(o.id),
    date: o.dateCreated,
    status: o.status,
    pay: o.paymentStatus,
    method: o.paymentMethod,
    title: (o.lineItems || []).map((l) => (l.quantity > 1 ? l.quantity + '× ' : '') + l.title).join(', ').slice(0, 120),
    qty: (o.lineItems || []).reduce((a, l) => a + Number(l.quantity || 0), 0),
    subtotal: Number((o.totals || {}).subtotal || 0),
    shipping: Number((o.totals || {}).shipping || 0),
    total: Number((o.totals || {}).total || 0),
    customer: [(o.shippingInfo || {}).firstName, (o.shippingInfo || {}).lastName].filter(Boolean).join(' ').slice(0, 60),
    phone: String((o.shippingInfo || {}).phone || '').slice(0, 25),
    tel: String((o.shippingInfo || {}).phone || '').replace(/\D/g, '').slice(0, 15),
    desi: Number(((o.fulfillments || [])[0] || {}).size || 0),
    shipCost: (o.fulfillments || []).reduce((a, f) => a + Number(f.cost || 0), 0),
    refunded: (o.refunds || []).length > 0 || (o.returns || []).length > 0,
  }));
}

const num = (v) => (v === null || v === '' || v === undefined ? null : Number.isFinite(Number(v)) && Math.abs(Number(v)) < 1e8 ? Number(v) : NaN);
async function produstraApi(request, env, url, path) {
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) return json({ error: 'Supabase tanımlı değil' }, 503);
  const sub = path.slice('/dashboard/api/produstra'.length);
  if (request.method === 'GET' && sub === '') {
    const [orders, ledger, bal, pay] = await Promise.all([safe(() => shopierOrders(env)), ledgerGet(env), safe(() => shopierGet(env, 'balance')), safe(() => shopierGet(env, 'payouts'))]);
    return json({
      orders: Array.isArray(orders) ? orders : [], ordersError: Array.isArray(orders) ? null : orders.error, ledger,
      balance: Array.isArray(bal) && bal[0] ? Number(bal[0].amount) : null,
      payouts: Array.isArray(pay) ? pay.map((x) => ({ date: String(x.dateCreated).slice(0, 10), amount: Number(x.amount), status: x.status })).sort((a, b) => (b.date < a.date ? -1 : 1)) : [],
    });
  }
  if (request.method !== 'POST') return json({ error: 'method' }, 405);
  if (!sameOrigin(request, url)) return json({ error: 'origin' }, 403);
  let b;
  try { b = await request.json(); } catch { return json({ error: 'json' }, 400); }
  const L = await ledgerGet(env);
  if (sub === '/cost') {
    const id = String(b.orderId || '');
    const cost = num(b.cost), ship = num(b.ship);
    if (!/^\d{1,20}$/.test(id) || Number.isNaN(cost) || Number.isNaN(ship) || (cost !== null && cost < 0) || (ship !== null && ship < 0)) return json({ error: 'invalid' }, 400);
    const cur = L.costs[id] || {};
    if ('cost' in b) cur.cost = cost;
    if ('ship' in b) cur.ship = ship;
    if ('note' in b) cur.note = String(b.note || '').trim().slice(0, 200);
    if (cur.cost == null && cur.ship == null && !cur.note) delete L.costs[id]; else L.costs[id] = cur;
  } else if (sub === '/entry') {
    const amount = num(b.amount);
    if (!['gelir', 'gider'].includes(b.type) || !(amount > 0) || !/^\d{4}-\d{2}-\d{2}$/.test(String(b.date || '')) || !String(b.title || '').trim() || L.entries.length >= 2000) return json({ error: 'invalid' }, 400);
    L.entries.push({ id: crypto.randomUUID(), type: b.type, title: String(b.title).trim().slice(0, 80), amount, date: b.date, note: String(b.note || '').slice(0, 200) });
  } else if (sub === '/entry/delete') {
    L.entries = L.entries.filter((e) => e.id !== String(b.id));
  } else if (sub === '/settings') {
    const sp = num(b.shopierPct), kk = num(b.komKdvPct), st = num(b.stopajPct), kp = num(b.kdvPct), fx = num(b.komFixed);
    if (![sp, kk, st, kp, fx].every((v) => v >= 0 && v <= 50)) return json({ error: 'invalid' }, 400);
    const shipTable = {};
    if (b.shipTable && typeof b.shipTable === 'object') {
      for (const [k, v] of Object.entries(b.shipTable)) { const n = num(v); if (/^\d{1,3}$/.test(k) && n !== null && n >= 0 && n <= 5000) shipTable[k] = n; }
    }
    const ob = num(b.openBal), rb = num(b.realBal);
    if (Number.isNaN(ob) || Number.isNaN(rb)) return json({ error: 'invalid' }, 400);
    L.settings = { shopierPct: sp, komFixed: fx, komKdvPct: kk, stopajPct: st, kdvPct: kp, kdvPaid: !!b.kdvPaid, shipTable, openBal: ob, realBal: rb };
  } else return json({ error: 'not found' }, 404);
  await ledgerSave(env, L);
  return json({ ledger: L });
}

// ---------- T4 Academy applications (written by functions/api/academy-apply.js) ----------

const STATES = ['yeni', 'arandı', 'görüşüldü', 'kabul', 'ret'];
const PEOPLE = ['Birkan', 'Yiğit'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

async function academyApi(request, env, url, path) {
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) return json({ error: 'Supabase tanımlı değil' }, 503);
  const sub = path.slice('/dashboard/api/academy'.length);
  const one = async (id) => {
    if (!UUID.test(id)) return null;
    const r = await fetch(sbUrl(env, 'academy_applications?id=eq.' + id + '&select=id,cv_path,cv_name'), { headers: sbHeaders(env) });
    return r.ok ? (await r.json())[0] || null : null;
  };
  const file = (p) => env.SUPABASE_URL.replace(/\/$/, '') + '/storage/v1/object/academy-cv/' + encodeURIComponent(p);

  if (request.method === 'GET' && sub === '') {
    const r = await fetch(sbUrl(env, 'academy_applications?select=*&order=created_at.desc&limit=1000'), { headers: sbHeaders(env) });
    if (!r.ok) return json({ error: 'academy_applications ' + r.status }, 502);
    return json({ rows: await r.json(), states: STATES, people: PEOPLE });
  }
  if (request.method === 'GET' && sub === '/cv') {
    const a = await one(url.searchParams.get('id') || '');
    if (!a || !a.cv_path) return json({ error: 'not found' }, 404);
    const r = await fetch(file(a.cv_path), { headers: sbHeaders(env) });
    if (!r.ok) return json({ error: 'cv ' + r.status }, 502);
    // always a download, never rendered on our origin (the file comes from a stranger)
    return new Response(r.body, { headers: { ...baseHeaders, 'Content-Type': 'application/octet-stream', 'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(a.cv_name || a.cv_path) } });
  }
  if (request.method !== 'POST') return json({ error: 'method' }, 405);
  if (!sameOrigin(request, url)) return json({ error: 'origin' }, 403);
  let b;
  try { b = await request.json(); } catch { return json({ error: 'json' }, 400); }
  const a = await one(String(b.id || ''));
  if (!a) return json({ error: 'not found' }, 404);
  let r;
  if (sub === '/update') {
    const patch = {};
    if (STATES.includes(b.durum)) patch.durum = b.durum;
    if (PEOPLE.includes(b.sorumlu)) patch.sorumlu = b.sorumlu;
    if (typeof b.note === 'string') patch.note = b.note.trim().slice(0, 500);
    if (!Object.keys(patch).length) return json({ error: 'invalid' }, 400);
    r = await fetch(sbUrl(env, 'academy_applications?id=eq.' + a.id), { method: 'PATCH', headers: sbHeaders(env), body: JSON.stringify(patch) });
  } else if (sub === '/delete') {
    if (a.cv_path) await fetch(file(a.cv_path), { method: 'DELETE', headers: sbHeaders(env) });
    r = await fetch(sbUrl(env, 'academy_applications?id=eq.' + a.id), { method: 'DELETE', headers: sbHeaders(env) });
  } else return json({ error: 'not found' }, 404);
  return r.ok ? json({ ok: true }) : json({ error: 'db ' + r.status }, 502);
}

// ---------- routes ----------

// Password required (26 Nov 2026). Never set to true again: the panel shows revenue.
const OPEN = false;

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const ip = request.headers.get('CF-Connecting-IP') || 'x';

  if (path === '/dashboard/login' && request.method === 'POST') {
    // CSRF / cross-site posts: the login form is only ever submitted from our own origin.
    if (!sameOrigin(request, url)) return html(loginPage('Geçersiz istek.'), 403);
    const f = fails.get(ip) || { n: 0, until: 0 };
    if (f.until > Date.now()) return html(loginPage('Çok fazla deneme. Biraz bekleyin.'), 429);
    if (!env.DASH_SALT || !env.DASH_PASS_HASH || !env.DASH_SECRET) return html(loginPage('Şifre henüz tanımlanmamış.'), 503);
    const form = await request.formData();
    const given = await pbkdf2(String(form.get('p') || '').slice(0, 200), env.DASH_SALT);
    if (same(given, env.DASH_PASS_HASH)) {
      fails.delete(ip);
      const exp = String(Math.floor(Date.now() / 1000) + MAX_AGE);
      const token = exp + '.' + (await hmac(env.DASH_SECRET, exp));
      return new Response(null, {
        status: 303,
        headers: { ...baseHeaders, Location: '/dashboard', 'Set-Cookie': `${COOKIE}=${token}; Path=/dashboard; Max-Age=${MAX_AGE}; HttpOnly; Secure; SameSite=Strict` },
      });
    }
    f.n += 1;
    if (f.n >= 5) { f.until = Date.now() + 15 * 60 * 1000; f.n = 0; }
    fails.set(ip, f);
    await sleep(1500);
    return html(loginPage('Şifre yanlış.'), 401);
  }

  if (path === '/dashboard/logout') {
    return new Response(null, { status: 303, headers: { ...baseHeaders, Location: '/dashboard', 'Set-Cookie': `${COOKIE}=; Path=/dashboard; Max-Age=0; HttpOnly; Secure; SameSite=Strict` } });
  }

  if (!OPEN && !(await authed(request, env))) {
    return path.startsWith('/dashboard/api/') ? json({ error: 'unauthorized' }, 401) : html(loginPage(''));
  }

  if (path.startsWith('/dashboard/api/produstra')) return safe(() => produstraApi(request, env, url, path)).then((r) => (r instanceof Response ? r : json(r, 500)));

  if (path === '/dashboard/api/academy' || path.startsWith('/dashboard/api/academy/')) return safe(() => academyApi(request, env, url, path)).then((r) => (r instanceof Response ? r : json(r, 500)));

  if (path === '/dashboard/api/data') {
    const [sites, tr, pol, cb, hqd] = await Promise.all([safe(health), safe(() => traffic(env)), safe(() => policemai(env)), safe(() => chainbud(env)), safe(() => hq(env))]);
    return json({ at: new Date().toISOString(), sites, traffic: tr, policemai: pol, chainbud: cb, hq: hqd });
  }

  if (path === '/dashboard') return html(dashboardPage());
  return html('<h1>404</h1>', 404);
}

function loginPage(msg) {
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Giriş</title>
<style>body{font-family:system-ui,sans-serif;background:#0f1115;color:#e8e8ea;display:grid;place-items:center;min-height:100vh;margin:0}
form{background:#181b22;padding:28px;border-radius:16px;width:min(320px,90vw);display:grid;gap:12px}
input,button{padding:12px;border-radius:10px;border:1px solid #333;background:#0f1115;color:#fff;font-size:16px}
button{background:#6366f1;border:0;font-weight:700;cursor:pointer}.m{color:#f87171;font-size:14px;min-height:18px}</style></head>
<body><form method="post" action="/dashboard/login"><div style="font-weight:800;font-size:18px">Kontrol paneli</div>
<input type="password" name="p" placeholder="Şifre" autocomplete="current-password" autofocus required>
<div class="m">${msg}</div><button>Giriş</button></form></body></html>`;
}

function dashboardPage() {
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><meta name="theme-color" content="#07080c"><title>T4 HQ · Kontrol paneli</title>
<link rel="icon" href="/t4-logo.png">
<style>
:root{--bg:#07080c;--card:rgba(255,255,255,.045);--line:rgba(255,255,255,.09);--tx:#eef0f6;--mu:#8e93a6;--ok:#34d399;--bad:#f87171;--warn:#fbbf24;--ac:#818cf8;--ac2:#c084fc}
*{box-sizing:border-box}
body{font-family:Inter,system-ui,-apple-system,Segoe UI,sans-serif;color:var(--tx);margin:0;padding:22px 18px 60px;min-height:100vh;
background:radial-gradient(900px 500px at 8% -10%,rgba(129,140,248,.22),transparent 60%),radial-gradient(800px 480px at 100% 0%,rgba(192,132,252,.16),transparent 55%),var(--bg)}
.wrap{max-width:1180px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:22px}
.brand{display:flex;align-items:center;gap:14px}
.brand img{height:54px;width:54px;object-fit:contain;filter:invert(1);mix-blend-mode:screen}.brand{position:relative}.brand:before{content:"";position:absolute;left:-14px;top:-14px;width:82px;height:82px;background:radial-gradient(circle,rgba(129,140,248,.45),transparent 68%);z-index:-1}
.brand b{font-size:22px;letter-spacing:.04em;display:block}
.brand span{color:var(--mu);font-size:13px}
.tools{display:flex;gap:8px;align-items:center;color:var(--mu);font-size:12px;flex-wrap:wrap}
button,.btn{background:var(--card);color:var(--tx);border:1px solid var(--line);padding:8px 14px;border-radius:10px;cursor:pointer;font-size:13px;backdrop-filter:blur(8px)}
button:hover{border-color:var(--ac)}
h2{font-size:12px;color:var(--mu);text-transform:uppercase;letter-spacing:.14em;margin:30px 0 12px;display:flex;align-items:center;gap:10px}
h2:after{content:"";height:1px;flex:1;background:linear-gradient(90deg,var(--line),transparent)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:12px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px;backdrop-filter:blur(10px)}
.kpi{position:relative;overflow:hidden}
.kpi:before{content:"";position:absolute;inset:0 0 auto 0;height:2px;background:linear-gradient(90deg,var(--ac),var(--ac2))}
.k{color:var(--mu);font-size:12px}.v{font-size:30px;font-weight:800;margin-top:4px;background:linear-gradient(120deg,#fff,#c7c9ff);-webkit-background-clip:text;background-clip:text;color:transparent}
.mu{color:var(--mu);font-size:12px;margin-top:4px}.err{color:var(--bad);font-size:13px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:8px;background:var(--bad);box-shadow:0 0 10px var(--bad)}.dot.ok{background:var(--ok);box-shadow:0 0 10px var(--ok)}
a{color:var(--ac);text-decoration:none}
.bar{height:7px;background:rgba(255,255,255,.08);border-radius:99px;overflow:hidden;margin-top:10px}
.bar i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--ac),var(--ac2))}
.bar.g i{background:linear-gradient(90deg,#10b981,#34d399)}
.row{display:flex;justify-content:space-between;gap:10px;font-size:13px;margin-top:8px}
.pill{display:inline-block;font-size:11px;padding:2px 8px;border-radius:99px;border:1px solid var(--line);color:var(--mu);margin-left:6px}
.pill.w{color:var(--warn);border-color:rgba(251,191,36,.4)}.pill.b{color:var(--ac);border-color:rgba(129,140,248,.4)}
details summary{cursor:pointer;color:var(--mu);font-size:12px;margin-top:10px}
details li{font-size:12.5px;margin:6px 0;color:#cfd2e0;list-style:none}
details ul{padding:0;margin:8px 0 0}
.tag{font-size:10px;padding:1px 6px;border-radius:6px;margin-right:6px}.tag.w{background:rgba(251,191,36,.15);color:var(--warn)}.tag.t{background:rgba(129,140,248,.15);color:var(--ac)}
.ev{display:flex;flex-wrap:wrap;gap:8px}
.ev span{font-size:12.5px;background:rgba(255,255,255,.06);border:1px solid var(--line);border-radius:99px;padding:5px 11px}.ev b{margin-left:5px;color:#fff}
.tabs{display:flex;gap:6px}.tabs button.on{border-color:var(--ac);color:#fff;background:rgba(129,140,248,.2)}
.seg{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 14px}.seg button.on{border-color:var(--ac);color:#fff;background:rgba(129,140,248,.2)}
table.t{width:100%;border-collapse:collapse;font-size:12.5px;min-width:760px}
table.t th{color:var(--mu);font-weight:600;text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;white-space:nowrap}
table.t td{padding:8px 6px;border-bottom:1px solid rgba(255,255,255,.05);vertical-align:middle}
.r{text-align:right}.pos{color:var(--ok)}.neg{color:var(--bad)}
input,select{background:rgba(255,255,255,.06);color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:7px 9px;font-size:13px;font-family:inherit;max-width:100%}
input[type=number]{width:96px}input[type=text]{min-width:160px}
.form{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.chart{width:100%;height:auto;display:block}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px}
.cc{padding:14px}.chart{max-height:190px}
.panels{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px 18px;backdrop-filter:blur(10px);position:relative;overflow:hidden}
.panel:before{content:"";position:absolute;inset:0 0 auto 0;height:2px;background:linear-gradient(90deg,var(--ac),var(--ac2))}
.panel .ph{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.panel .pt{color:var(--tx);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.1em}
.panel .big{font-size:30px;font-weight:800;margin:8px 0 10px}
.panel .li{display:flex;justify-content:space-between;gap:10px;font-size:13px;padding:5px 0;border-top:1px solid rgba(255,255,255,.06)}
.panel .li span{color:var(--mu)}.panel .li b{font-weight:600}.panel .li b.pos{color:var(--ok)}.panel .li b.neg{color:var(--bad)}
.scroll{overflow-x:auto}
.big{font-size:34px;font-weight:800}
.note{font-size:12px;color:var(--mu);line-height:1.6}
.pill.g{color:var(--ok);border-color:rgba(52,211,153,.45)}
.pen{padding:0 6px;border:none;background:none;color:var(--mu);cursor:pointer;font-size:14px}.pen:hover{color:var(--ac)}
footer{margin-top:40px;color:var(--mu);font-size:11px;text-align:center}
</style></head><body><div class="wrap">
<header><div class="brand"><img src="/t4-logo.png" alt="T4"><div><b>T4 HQ</b><span>Komuta merkezi · yigitemreturkkan.com</span></div></div>
<div class="tools"><span class="tabs"><button id="t-gen" class="on" onclick="tab('gen')">Genel</button><button id="t-pro" onclick="tab('pro')">Produstra</button><button id="t-aca" onclick="tab('aca')">Academy</button></span><span id="at"></span><button onclick="load()">Yenile</button></div></header>
<div id="v-gen">
<div class="kpis" id="kpis"></div>
<h2>Siteler</h2><div class="grid" id="sites"></div>
<h2>Ziyaret · son 7 gün</h2><div class="grid" id="traffic"></div>
<h2>ChainBud uygulaması</h2><div class="grid" id="cb"></div><div class="card" id="cbev" style="margin-top:12px"></div>
<h2>Poliçem AI</h2><div class="grid" id="pol"></div>
<h2>Shopier siparişleri</h2><div class="grid" id="shop"></div>
<h2>Satış hattı · Poliçem AI acenteleri</h2><div class="grid" id="sales"></div>
<h2>Görevler</h2><div class="grid" id="tasks"></div>
<h2>Projeler · git durumu</h2><div class="grid" id="projects"></div>
</div>
<div id="v-pro" hidden><div id="pro"><div class="mu">Yükleniyor…</div></div></div>
<div id="v-aca" hidden><div id="aca"><div class="mu">Yükleniyor…</div></div></div>
<footer>T4 Group · veriler Cloudflare, Supabase ve Google Analytics'ten canlı çekilir</footer>
<script>
const $=(i)=>document.getElementById(i);
const esc=(s)=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const card=(k,v,extra)=>'<div class="card"><div class="k">'+esc(k)+'</div><div class="v">'+v+'</div>'+(extra||'')+'</div>';
const kpi=(k,v,extra)=>'<div class="card kpi"><div class="k">'+esc(k)+'</div><div class="v">'+v+'</div>'+(extra?'<div class="mu">'+extra+'</div>':'')+'</div>';
const pct=(a,b)=>b?Math.round(a*100/b):0;
const ago=(iso)=>{const m=Math.round((Date.now()-new Date(iso))/60000);return m<60?m+' dk önce':m<1440?Math.round(m/60)+' sa önce':Math.round(m/1440)+' gün önce'};
async function load(){
  $('at').textContent='yükleniyor…';
  const r=await fetch('/dashboard/api/data',{cache:'no-store'});
  if(r.status===401){location.reload();return}
  const d=await r.json();
  $('at').textContent='Güncellendi: '+new Date(d.at).toLocaleTimeString('tr-TR');
  const sites=Array.isArray(d.sites)?d.sites:[],up=sites.filter(s=>s.ok).length;
  const t=d.traffic,c=d.chainbud,p=d.policemai,h=d.hq||{};
  const visits=t&&t.byHost?Object.values(t.byHost).reduce((a,x)=>a+x.visits,0):0;
  const open=(h.tasks||[]).reduce((a,s)=>a+s.wait+s.todo,0),done=(h.tasks||[]).reduce((a,s)=>a+s.done,0);
  const sent=h.sales?(h.sales.counts['mesaj atıldı']||0):0;
  $('kpis').innerHTML=
    kpi('Siteler ayakta',up+' / '+sites.length,up===sites.length?'hepsi sağlıklı':'kontrol et')+
    kpi('Site ziyareti (7 gün)',visits)+
    kpi('ChainBud aktif (7 gün)',c&&!c.error?c.active7:'-',c&&!c.error?c.new7+' yeni kullanıcı':'')+
    kpi('Poliçem AI acente',p&&!p.error?p.agencies_total:'-',p&&!p.error?p.policies_total+' poliçe':'')+
    kpi('Gönderilen mesaj',sent,h.sales?h.sales.total+' acente listede':'')+
    kpi('Açık iş',open,done+' tamamlandı');
  $('sites').innerHTML=sites.map(s=>'<div class="card"><div class="k"><span class="dot '+(s.ok?'ok':'')+'"></span><a href="'+esc(s.url)+'" target="_blank" rel="noopener">'+esc(s.name)+'</a></div><div class="v">'+(s.ok?s.ms+' ms':'KAPALI')+'</div><div class="mu">HTTP '+s.status+'</div></div>').join('');
  if(t.error){$('traffic').innerHTML='<div class="err">'+esc(t.error)+'</div>'}else{
    const ent=Object.entries(t.byHost).sort((a,b)=>b[1].views-a[1].views),mx=ent.length?ent[0][1].views:1;
    $('traffic').innerHTML=ent.map(([k,x])=>'<div class="card"><div class="k">'+esc(k)+'</div><div class="v">'+x.views+'</div><div class="bar"><i style="width:'+pct(x.views,mx)+'%"></i></div><div class="mu">'+x.visits+' ziyaret</div></div>').join('')||'<div class="mu">Veri yok</div>';
  }
  if(c.error){$('cb').innerHTML='<div class="err">'+esc(c.error)+'</div>';$('cbev').style.display='none'}else{
    $('cb').innerHTML=card('Aktif kullanıcı (7 gün)',c.active7,'<div class="mu">30 gün: '+c.active30+'</div>')+card('Yeni kullanıcı (7 gün)',c.new7,'<div class="mu">30 gün: '+c.new30+'</div>')+card('Oturum (7 gün)',c.sessions7,'<div class="mu">30 gün: '+c.sessions30+'</div>')+
      card('Ülkeler (30 gün)','<span style="font-size:15px;font-weight:600;line-height:1.7">'+(c.countries.filter(x=>x.name).map(x=>esc(x.name)+' <b>'+x.n+'</b>').join('<br>')||'-')+'</span>');
    $('cbev').style.display='';
    $('cbev').innerHTML='<div class="k" style="margin-bottom:10px">Olaylar · son 30 gün</div><div class="ev">'+c.events.map(x=>'<span>'+esc(x.name)+'<b>'+x.n+'</b></span>').join('')+'</div>';
  }
  $('pol').innerHTML=p.error?'<div class="err">'+esc(p.error)+'</div>':
    card('Acente',p.agencies_total,'<div class="mu">'+p.agencies_approved+' onaylı · '+p.agencies_pending+' bekleyen</div>')+
    card('Son 7 gün kayıt',p.signups_7d,'<div class="mu">Son kayıt: '+(p.last_signup?new Date(p.last_signup).toLocaleDateString('tr-TR'):'-')+'</div>')+
    card('Poliçe',p.policies_total,'<div class="mu">Son 7 gün: '+p.policies_7d+'</div>')+card('Müşteri kaydı',p.customers_total);
  const sh=h.shopier,tl=(n)=>Number(n).toLocaleString('tr-TR')+' ₺';
  $('shop').innerHTML=!sh?'<div class="mu">Shopier verisi yok (hq.ps1 panel çalıştır)</div>':
    [['Bugün (24 sa)',sh.d1],['7 gün',sh.d7],['30 gün',sh.d30],['90 gün',sh.d90]].map(([k,x])=>card(k,x.n+' sipariş','<div class="mu">'+tl(x.total)+'</div>')).join('')+
    card('Bekleyen sipariş',sh.open,'<div class="mu">'+(sh.last?'son sipariş '+ago(sh.last):'')+'</div>');
  if(!h.sales){$('sales').innerHTML='<div class="mu">Anlık görüntü yok (hq-snapshot çalıştır)</div>'}else{
    const tot=h.sales.total||1;
    $('sales').innerHTML=Object.entries(h.sales.counts).sort((a,b)=>b[1]-a[1]).map(([k,n])=>'<div class="card"><div class="k">'+esc(k)+'</div><div class="v">'+n+'</div><div class="bar"><i style="width:'+pct(n,tot)+'%"></i></div><div class="mu">%'+pct(n,tot)+'</div></div>').join('');
  }
  $('tasks').innerHTML=(h.tasks||[]).map(s=>{
    const tot=s.done+s.wait+s.todo,list=s.open.map(o=>'<li><span class="tag '+(o.s==='wait'?'w':'t')+'">'+(o.s==='wait'?'bekliyor':'sırada')+'</span>'+esc(o.t)+'</li>').join('');
    return '<div class="card"><div class="k">'+esc(s.name)+'</div><div class="row"><span><b>'+s.done+'</b> / '+tot+' tamam</span><span>'+(s.wait?'<span class="pill w">'+s.wait+' bekliyor</span>':'')+(s.todo?'<span class="pill b">'+s.todo+' sırada</span>':'')+'</span></div><div class="bar g"><i style="width:'+pct(s.done,tot)+'%"></i></div>'+(list?'<details><summary>Açık işler ('+(s.wait+s.todo)+')</summary><ul>'+list+'</ul></details>':'')+'</div>';
  }).join('')||'<div class="mu">Anlık görüntü yok</div>';
  $('projects').innerHTML=(h.projects||[]).map(x=>'<div class="card"><div class="k">'+esc(x.name)+'<span class="pill">'+esc(x.branch||'?')+'</span></div><div class="row"><span>'+(x.dirty?'<span class="pill w">'+x.dirty+' değişiklik</span>':'<span class="pill">temiz</span>')+(x.ahead?'<span class="pill b">'+x.ahead+' push bekliyor</span>':'')+'</span></div><div class="mu">'+esc(x.lastMsg)+'</div><div class="mu">'+ago(x.lastAt)+'</div></div>').join('')||'<div class="mu">Anlık görüntü yok</div>';
}
const money=(n)=>(Math.round(n*100)/100).toLocaleString('tr-TR',{minimumFractionDigits:0,maximumFractionDigits:2})+' ₺';
const ymd=(d)=>d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');
const MON=['Oca','Şub','Mar','Nis','May','Haz','Tem','Ağu','Eyl','Eki','Kas','Ara'];
const mlab=(k)=>MON[Number(k.slice(5,7))-1]+' '+k.slice(2,4);
let PRO=null,PER='month';
function tab(n){
  $('v-gen').hidden=n!=='gen';$('v-pro').hidden=n!=='pro';$('v-aca').hidden=n!=='aca';
  $('t-gen').className=n==='gen'?'on':'';$('t-pro').className=n==='pro'?'on':'';$('t-aca').className=n==='aca'?'on':'';
  if(n==='pro'&&!PRO)loadPro();
  if(n==='aca')loadAca();
}
let ACA=null,ACAWHO='';
function acaWho(i){ACAWHO=i<0?'':ACA.people[i];renderAca()}
async function loadAca(){
  const r=await fetch('/dashboard/api/academy',{cache:'no-store'});
  if(r.status===401){location.reload();return}
  const d=await r.json();
  if(d.error){$('aca').innerHTML='<div class="err">'+esc(d.error)+'</div>';return}
  ACA=d;renderAca();
}
const link=(v)=>{if(!v)return '';const u=/^https?:/i.test(v)?v:'https://'+v;return '<a href="'+esc(u)+'" target="_blank" rel="noopener noreferrer">'+esc(v)+'</a>'};
function renderAca(){
  const rows=ACA.rows,week=Date.now()-7*864e5;
  const waiting=a=>a.durum==='yeni'||a.durum==='arandı';
  const sent={};rows.forEach(a=>{const e=String(a.email).toLowerCase();sent[e]=(sent[e]||0)+1});
  const dup=a=>{const n=sent[String(a.email).toLowerCase()];return n>1?'<span class="pill" style="background:#b45309;color:#fff">mükerrer ×'+n+'</span>':''};
  let h='<div class="kpis">'+kpi('Toplam başvuru',rows.length)+kpi('Son 7 gün',rows.filter(a=>new Date(a.created_at)>week).length)+ACA.people.map(p=>kpi(p+': görüşülecek',rows.filter(a=>a.sorumlu===p&&waiting(a)).length)).join('')+kpi('Kabul',rows.filter(a=>a.durum==='kabul').length)+'</div><h2>Başvurular</h2>';
  h+='<div class="row" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">'+['Tümü',...ACA.people].map((p,k)=>{const on=(k?p:'')===ACAWHO;return '<button onclick="acaWho('+(k-1)+')" style="'+(on?'font-weight:800;border-width:2px':'opacity:.6')+'">'+esc(p)+'</button>'}).join('')+'</div>';
  const mark=(a,i,v,t)=>'<button onclick="acaSet('+i+',&quot;durum&quot;,&quot;'+v+'&quot;)" style="'+(a.durum===v?'font-weight:800;border-width:2px':'opacity:.7')+'">'+(a.durum===v?'✓ ':'')+t+'</button>';
  h+=rows.map((a,i)=>ACAWHO&&a.sorumlu!==ACAWHO?'':'<div class="card" style="margin-bottom:12px"><div class="row" style="margin:0;flex-wrap:wrap"><span><b>'+esc(a.ad+' '+a.soyad)+'</b><span class="pill b">'+esc(a.program)+'</span>'+dup(a)+'</span><span class="mu">'+new Date(a.created_at).toLocaleDateString('tr-TR')+'</span></div>'+
    '<div class="mu">'+esc([a.universite,a.bolum,a.sinif].filter(Boolean).join(' · '))+(a.sigorta?' · sigorta: '+esc(a.sigorta):'')+'</div>'+
    '<div class="row" style="justify-content:flex-start;flex-wrap:wrap"><a href="mailto:'+esc(a.email)+'">'+esc(a.email)+'</a><a href="tel:'+esc(a.telefon)+'">'+esc(a.telefon)+'</a>'+link(a.linkedin)+link(a.portfolyo)+(a.cv_path?'<a href="/dashboard/api/academy/cv?id='+esc(a.id)+'">CV indir</a>':'<span class="mu">CV yok</span>')+'</div>'+
    (a.tanitim?'<details><summary>Tanıtım yazısı</summary><div class="note">'+esc(a.tanitim)+'</div></details>':'')+
    '<div class="row" style="justify-content:flex-start;flex-wrap:wrap;gap:8px">'+mark(a,i,'görüşüldü','Görüşüldü')+mark(a,i,'kabul','Kabul')+mark(a,i,'ret','Ret')+'</div>'+
    '<div class="form" style="margin-top:10px"><select onchange="acaSet('+i+',&quot;sorumlu&quot;,this.value)">'+ACA.people.map(x=>'<option'+(x===a.sorumlu?' selected':'')+'>'+esc(x)+'</option>').join('')+'</select><select onchange="acaSet('+i+',&quot;durum&quot;,this.value)">'+ACA.states.map(x=>'<option'+(x===a.durum?' selected':'')+'>'+esc(x)+'</option>').join('')+'</select><input type="text" placeholder="Not" value="'+esc(a.note||'')+'" onchange="acaSet('+i+',&quot;note&quot;,this.value)"><button onclick="acaDel('+i+',this)">Sil</button></div></div>').join('')||'<div class="mu">Henüz başvuru yok</div>';
  $('aca').innerHTML=h;
}
async function acaPost(p,b){
  const r=await fetch('/dashboard/api/academy/'+p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
  if(r.status===401){location.reload();return false}
  if(!r.ok)alert('Kaydedilemedi');
  return r.ok;
}
async function acaSet(i,k,v){const a=ACA.rows[i],b={id:a.id};b[k]=v;if(await acaPost('update',b)){a[k]=v;renderAca()}}
async function acaDel(i,b){if(b.dataset.s!=='1'){b.dataset.s='1';b.textContent='Emin misin?';return}if(await acaPost('delete',{id:ACA.rows[i].id})){ACA.rows.splice(i,1);renderAca()}}
async function loadPro(){
  const r=await fetch('/dashboard/api/produstra',{cache:'no-store'});
  if(r.status===401){location.reload();return}
  PRO=await r.json();
  if(PRO.error){$('pro').innerHTML='<div class="err">'+esc(PRO.error)+'</div>';return}
  renderPro();
}
async function proPost(p,b){
  const r=await fetch('/dashboard/api/produstra/'+p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
  if(r.status===401){location.reload();return}
  const d=await r.json();
  if(!r.ok){$('pmsg').textContent='Kaydedilemedi: '+(d.error||r.status);return}
  PRO.ledger=d.ledger;renderPro();
}
function editShip(b){
  const id=b.dataset.id,td=b.parentNode;td.innerHTML='';
  const i=document.createElement('input');i.type='number';i.step='any';i.min='0';i.value=b.dataset.v;
  i.onchange=()=>setCost(id,'ship',i.value);i.onblur=()=>setTimeout(renderPro,200);
  td.appendChild(i);i.focus();i.select();
}
function setNote(id,v){proPost('cost',{orderId:id,note:v})}
function setCost(id,k,v){const b={orderId:id};b[k]=v===''?null:Number(String(v).replace(',','.'));proPost('cost',b)}
function addEntry(){
  const g=(i)=>$(i).value;
  proPost('entry',{type:g('e-type'),title:g('e-title'),amount:Number(String(g('e-amt')).replace(',','.')),date:g('e-date'),note:g('e-note')});
}
function delEntry(id,b){if(b.dataset.s!=='1'){b.dataset.s='1';b.textContent='Emin misin?';return}proPost('entry/delete',{id:id})}
function saveSet(){
  const nv=(id)=>{const v=String($(id).value).trim().replace(',','.');return v===''?null:Number(v)};
  const tb={};String($('s-sh').value).split(',').forEach(x=>{const a=x.split(':');if(a.length===2){const k=a[0].trim(),v=Number(a[1].trim().replace(',','.'));if(k&&!isNaN(v))tb[k]=v}});
  proPost('settings',{shopierPct:Number(String($('s-fee').value).replace(',','.')),komKdvPct:Number(String($('s-kk').value).replace(',','.')),stopajPct:Number(String($('s-st').value).replace(',','.')),komFixed:Number(String($('s-fx').value).replace(',','.')),kdvPct:Number(String($('s-kdv').value).replace(',','.')),shipTable:tb,openBal:nv('s-ob'),realBal:nv('s-rb'),kdvPaid:$('s-paid').checked});
}
function setPer(p){PER=p;renderPro()}
function calc(o,L){
  const s=L.settings,c=L.costs[o.id]||{};
  const valid=o.pay==='paid'&&!o.refunded&&o.status!=='cancelled';
  const tot=o.subtotal+o.shipping;
  const kom=tot*s.shopierPct/100+(s.komFixed||0);
  const komKdv=kom*(s.komKdvPct||0)/100;
  const stopaj=tot/(1+s.kdvPct/100)*(s.stopajPct||0)/100;
  const fee=kom+komKdv+stopaj;
  const kdv=o.subtotal*s.kdvPct/(100+s.kdvPct);
  const tb=s.shipTable||{};
  const tbl=o.desi&&tb[o.desi]!=null?Number(tb[o.desi]):null;
  const ship=c.ship!=null?Number(c.ship):(tbl!=null?tbl:(o.shipCost||0));
  const shipEst=c.ship==null&&tbl==null&&ship>0;
  const cost=c.cost==null?null:Number(c.cost);
  const net=o.subtotal+o.shipping-ship-(cost||0)-fee-(s.kdvPaid?kdv:0);
  const tah=o.subtotal+o.shipping-ship-fee;
  return {valid,kom,komKdv,stopaj,fee,kdv,ship,shipEst,cost,net,tah,miss:cost==null};
}
function barsSvg(d){
  const W=380,H=170,pl=40,pb=24,pt=12,pr=6;
  const mx=Math.max(1,...d.map(x=>Math.max(x.a,x.b))),mn=Math.min(0,...d.map(x=>x.b));
  const y=(v)=>pt+(H-pt-pb)*(1-(v-mn)/(mx-mn));
  let s='<svg class="chart" viewBox="0 0 '+W+' '+H+'">';
  for(let i=0;i<=4;i++){const v=mn+(mx-mn)*i/4,yy=y(v);s+='<line x1="'+pl+'" x2="'+(W-pr)+'" y1="'+yy+'" y2="'+yy+'" stroke="rgba(255,255,255,.07)"/><text x="'+(pl-6)+'" y="'+(yy+4)+'" text-anchor="end" font-size="12" fill="#8a8fa8">'+Math.round(v)+'</text>'}
  const step=(W-pl-pr)/Math.max(1,d.length),bw=Math.min(22,step/2.6);
  d.forEach((x,i)=>{
    const cx=pl+step*i+step/2,z=y(0);
    s+='<rect x="'+(cx-bw-1)+'" y="'+Math.min(y(x.a),z)+'" width="'+bw+'" height="'+Math.abs(z-y(x.a))+'" rx="4" fill="#818cf8"/>';
    s+='<rect x="'+(cx+1)+'" y="'+Math.min(y(x.b),z)+'" width="'+bw+'" height="'+Math.abs(z-y(x.b))+'" rx="4" fill="'+(x.b>=0?'#34d399':'#f87171')+'"/>';
    s+='<text x="'+cx+'" y="'+(H-8)+'" text-anchor="middle" font-size="12" fill="#8a8fa8">'+esc(x.l)+'</text>';
  });
  return s+'</svg>';
}
function lineSvg(d){
  const W=380,H=150,pl=40,pb=22,pt=12,pr=6;
  const mx=Math.max(1,...d.map(x=>x.v));
  const x=(i)=>pl+(W-pl-pr)*i/Math.max(1,d.length-1),y=(v)=>pt+(H-pt-pb)*(1-v/mx);
  let s='<svg class="chart" viewBox="0 0 '+W+' '+H+'"><defs><linearGradient id="lg" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#818cf8" stop-opacity=".55"/><stop offset="1" stop-color="#818cf8" stop-opacity="0"/></linearGradient></defs>';
  for(let i=0;i<=3;i++){const v=mx*i/3,yy=y(v);s+='<line x1="'+pl+'" x2="'+(W-pr)+'" y1="'+yy+'" y2="'+yy+'" stroke="rgba(255,255,255,.07)"/><text x="'+(pl-6)+'" y="'+(yy+4)+'" text-anchor="end" font-size="12" fill="#8a8fa8">'+Math.round(v)+'</text>'}
  const pts=d.map((p,i)=>x(i)+','+y(p.v)).join(' ');
  s+='<polygon points="'+pl+','+y(0)+' '+pts+' '+x(d.length-1)+','+y(0)+'" fill="url(#lg)"/><polyline points="'+pts+'" fill="none" stroke="#c084fc" stroke-width="2.2" stroke-linejoin="round"/>';
  d.forEach((p,i)=>{if(p.v>0)s+='<circle cx="'+x(i)+'" cy="'+y(p.v)+'" r="3.2" fill="#fff"/>'});
  [0,Math.floor((d.length-1)/2),d.length-1].forEach(i=>{s+='<text x="'+x(i)+'" y="'+(H-6)+'" text-anchor="middle" font-size="12" fill="#8a8fa8">'+esc(d[i].l)+'</text>'});
  return s+'</svg>';
}
function rowsBar(items,fmt){
  const mx=Math.max(1,...items.map(i=>i.v));
  return items.map(i=>'<div class="row"><span>'+esc(i.k)+'</span><span>'+fmt(i)+'</span></div><div class="bar"><i style="width:'+Math.round(i.v*100/mx)+'%"></i></div>').join('')||'<div class="mu">Veri yok</div>';
}
function balSvg(d){
  const W=380,H=150,pl=46,pb=22,pt=12,pr=6;
  const vs=d.map(x=>x.v),mx=Math.max(1,...vs),mn=Math.min(0,...vs);
  const x=(i)=>pl+(W-pl-pr)*i/Math.max(1,d.length-1),y=(v)=>pt+(H-pt-pb)*(1-(v-mn)/(mx-mn));
  let s='<svg class="chart" viewBox="0 0 '+W+' '+H+'"><defs><linearGradient id="bg" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#34d399" stop-opacity=".5"/><stop offset="1" stop-color="#34d399" stop-opacity="0"/></linearGradient></defs>';
  for(let i=0;i<=3;i++){const v=mn+(mx-mn)*i/3,yy=y(v);s+='<line x1="'+pl+'" x2="'+(W-pr)+'" y1="'+yy+'" y2="'+yy+'" stroke="rgba(255,255,255,.07)"/><text x="'+(pl-6)+'" y="'+(yy+4)+'" text-anchor="end" font-size="12" fill="#8a8fa8">'+Math.round(v)+'</text>'}
  if(mn<0)s+='<line x1="'+pl+'" x2="'+(W-pr)+'" y1="'+y(0)+'" y2="'+y(0)+'" stroke="rgba(248,113,113,.6)" stroke-dasharray="4 3"/>';
  const pts=d.map((p,i)=>x(i)+','+y(p.v)).join(' ');
  s+='<polygon points="'+pl+','+y(0)+' '+pts+' '+x(d.length-1)+','+y(0)+'" fill="url(#bg)"/><polyline points="'+pts+'" fill="none" stroke="#34d399" stroke-width="2.2" stroke-linejoin="round"/>';
  const li=d.length-1;s+='<circle cx="'+x(li)+'" cy="'+y(d[li].v)+'" r="3.8" fill="#fff"/>';
  [0,Math.floor(li/2),li].forEach(i=>{s+='<text x="'+x(i)+'" y="'+(H-6)+'" text-anchor="middle" font-size="12" fill="#8a8fa8">'+esc(d[i].l)+'</text>'});
  return s+'</svg>';
}
function matchPayouts(all,pays){
  const res={},used={};
  const cand=all.filter(x=>x.c.valid).map(x=>({id:x.o.id,d:x.d,v:Math.round(x.c.tah*100)}));
  pays.slice().sort((a,b)=>a.date<b.date?-1:1).forEach(pm=>{
    const target=Math.round(pm.amount*100);
    const pool=cand.filter(c=>!used[c.id]&&c.d<=pm.date).sort((a,b)=>a.d<b.d?-1:1).slice(-22),n=pool.length;
    let best=null;
    const dfs=(i,sum,pick)=>{
      if(best)return;
      if(pick.length&&Math.abs(sum-target)<=10){best=pick.slice();return}
      if(i>=n||sum>target+10)return;
      pick.push(i);dfs(i+1,sum+pool[i].v,pick);pick.pop();dfs(i+1,sum,pick);
    };
    dfs(0,0,[]);
    if(best)best.forEach(i=>{used[pool[i].id]=1;res[pool[i].id]={st:pm.status==='paid'?'paid':'way',date:pm.date}});
  });
  return res;
}
function renderPro(){
  const P=PRO,L=P.ledger,s=L.settings,now=new Date();
  const cm=ymd(now).slice(0,7),pm=ymd(new Date(now.getFullYear(),now.getMonth()-1,1)).slice(0,7);
  const inP=(d)=>PER==='all'||(PER==='month'&&d.slice(0,7)===cm)||(PER==='prev'&&d.slice(0,7)===pm);
  const all=P.orders.map(o=>({o:o,c:calc(o,L),d:ymd(new Date(o.date))})).sort((a,b)=>b.o.date<a.o.date?-1:1);
  const ords=all.filter(x=>inP(x.d)),ok=ords.filter(x=>x.c.valid);
  const PM=matchPayouts(all,P.payouts||[]);
  const waiting=all.filter(x=>x.c.valid&&!PM[x.o.id]),waitSum=waiting.reduce((a,x)=>a+x.c.tah,0);
  const paidOrders=all.filter(x=>x.c.valid&&PM[x.o.id]);
  const bankCell=(id,valid,tah)=>{if(!valid)return '-';const m=PM[id],amt=' <b>'+money(tah)+'</b>';return m?'<span class="pill g" title="Banka gönderimi">'+(m.st==='paid'?'yatırıldı ':'yolda ')+m.date.split('-').reverse().slice(0,2).join('.')+'</span>'+amt:'<span class="pill w">bakiyede</span>'+amt};
  const sum=(f)=>ok.reduce((a,x)=>a+f(x),0);
  const sales=sum(x=>x.o.subtotal),fee=sum(x=>x.c.fee),ship=sum(x=>x.c.ship),shipIn=sum(x=>x.o.shipping),kom=sum(x=>x.c.kom),komKdv=sum(x=>x.c.komKdv),stopaj=sum(x=>x.c.stopaj),kdv=sum(x=>x.c.kdv),cost=sum(x=>x.c.cost||0),orderNet=sum(x=>x.c.net);
  const miss=ok.filter(x=>x.c.miss).length;
  const ents=L.entries.filter(e=>inP(e.date)).sort((a,b)=>b.date<a.date?-1:1);
  const oin=ents.filter(e=>e.type==='gelir').reduce((a,e)=>a+e.amount,0),oout=ents.filter(e=>e.type==='gider').reduce((a,e)=>a+e.amount,0);
  const net=orderNet+oin-oout,margin=sales+oin>0?Math.round(net*100/(sales+oin)):0;
  const bal=P.balance,pays=P.payouts||[];
  const paidTotal=pays.filter(x=>x.status==='paid').reduce((a,x)=>a+x.amount,0);
  const allCost=all.filter(x=>x.c.valid).reduce((a,x)=>a+(x.c.cost||0),0),missAll=all.filter(x=>x.c.valid&&x.c.cost==null).length;
  const allIn=L.entries.filter(e=>e.type==='gelir').reduce((a,e)=>a+e.amount,0),allOut=L.entries.filter(e=>e.type==='gider').reduce((a,e)=>a+e.amount,0);
  const ob=s.openBal==null?0:Number(s.openBal),expected=ob+paidTotal+allIn-allOut-allCost;
  const rb=s.realBal==null?null:Number(s.realBal),dif=rb==null?0:rb-expected;
  const plabel=PER==='month'?'Bu ay':PER==='prev'?'Geçen ay':'Tümü';
  const li=(k,v,c)=>'<div class="li"><span>'+k+'</span><b'+(c?' class="'+c+'"':'')+'>'+v+'</b></div>';
  const panel=(t,sub,big,col,body)=>'<div class="panel"><div class="ph"><span class="pt">'+t+'</span><span class="mu">'+sub+'</span></div><div class="big"'+(col?' style="color:'+col+'"':'')+'>'+big+'</div>'+body+'</div>';

  // --- top bar
  let h='<div class="seg">'+[['month','Bu ay'],['prev','Geçen ay'],['all','Tümü']].map(p=>'<button class="'+(PER===p[0]?'on':'')+'" onclick="setPer(\\''+p[0]+'\\')">'+p[1]+'</button>').join('')+'<button onclick="loadPro()">Shopier den yenile</button><span class="mu" id="pmsg" style="align-self:center"></span></div>';
  if(P.ordersError)h+='<div class="err" style="margin-bottom:10px">Shopier: '+esc(P.ordersError)+'</div>';

  // --- three summary panels
  const profit=panel('Kâr durumu',plabel+' · '+ok.length+' sipariş',money(net),net>=0?'#34d399':'#f87171',
    li('Satış (ürün)',money(sales))+li('Müşteriden alınan kargo','+'+money(shipIn))+li('Kargo kesintisi','−'+money(ship))+
    li('Hizmet bedeli','−'+money(kom))+li('Hizmet bedeli KDV','−'+money(komKdv))+li('Stopaj','−'+money(stopaj))+
    li('Ürün maliyeti','−'+money(cost))+(oin?li('Diğer gelir','+'+money(oin)):'')+li('Diğer gider','−'+money(oout))+
    (s.kdvPaid?li('Satış KDV','−'+money(kdv)):'')+li('Kâr marjı','%'+margin)+
    (s.kdvPaid?'':'<div class="mu" style="margin-top:8px">Satış KDV '+money(kdv)+' şimdilik ödenmiyor, kâra dahil değil (ödense net kâr '+money(net-kdv)+').</div>')+
    (miss?'<div class="mu" style="margin-top:4px;color:var(--warn)">'+miss+' siparişte maliyet girilmedi</div>':''));
  const bank=panel('Shopier → banka','tüm zamanlar',money(paidTotal),'',
    li('Yatan gönderim',pays.length+' gönderim · '+paidOrders.length+' sipariş')+
    li('Son gönderim',pays[0]?money(pays[0].amount)+' · '+pays[0].date.split('-').reverse().join('.'):'-')+
    li('Bakiyede bekleyen',money(waitSum)+' · '+waiting.length+' sipariş','')+
    li('Shopier bakiyesi',bal==null?'-':money(bal))+
    '<div class="mu" style="margin-top:8px">'+(bal!=null&&Math.abs(bal-waitSum)>0.5?'Bekleyen tutar Shopier bakiyesiyle uyuşmuyor, kontrol et.':'Bekleyen tutar Shopier bakiyesiyle uyuşuyor.')+'</div>');
  const acct=panel('Şirket hesabı','olması gereken',money(expected),'',
    li('Başlangıç bakiyesi',money(ob))+li('Shopier den yatan','+'+money(paidTotal))+li('Diğer gelir','+'+money(allIn))+
    li('Ürün maliyeti','−'+money(allCost))+li('Diğer gider','−'+money(allOut))+
    (rb==null?'<div class="mu" style="margin-top:8px">Gerçek bakiyeyi Ayarlardan girersen farkı gösteririm.</div>':
      li('Hesaptaki gerçek bakiye',money(rb))+li('Fark (gerçek − olması gereken)',(dif>0?'+':'')+money(dif),Math.abs(dif)<1?'pos':'neg')+
      '<div class="mu" style="margin-top:8px">'+(Math.abs(dif)<1?'Kayıtlar hesapla tutuyor.':dif>0?'Hesapta fazla var: kayıt dışı gelir ya da eksik maliyet olabilir.':'Hesapta eksik var: kayıt dışı gider olabilir.')+'</div>')+
    (missAll?'<div class="mu" style="margin-top:4px;color:var(--warn)">'+missAll+' siparişin maliyeti girilmedi, tutar fazla çıkar.</div>':''));
  h+='<div class="panels">'+profit+bank+acct+'</div>';

  // --- small charts
  const ev={};const addEv=(dt,v)=>{ev[dt]=(ev[dt]||0)+v};
  pays.filter(x=>x.status==='paid').forEach(x=>addEv(x.date,x.amount));
  L.entries.forEach(e=>addEv(e.date,e.type==='gelir'?e.amount:-e.amount));
  all.filter(x=>x.c.valid&&x.c.cost).forEach(x=>addEv(x.d,-x.c.cost));
  const evk=Object.keys(ev).sort(),bseries=[];
  if(evk.length){
    let run=ob;const st=new Date(evk[0]+'T00:00:00');
    for(let dd=new Date(st),n=0;dd<=now&&n<500;dd.setDate(dd.getDate()+1),n++){const k=ymd(dd);run+=ev[k]||0;bseries.push({l:dd.getDate()+' '+MON[dd.getMonth()],v:Math.round(run*100)/100})}
  }
  const months={};
  all.filter(x=>x.c.valid).forEach(x=>{const k=x.d.slice(0,7);(months[k]=months[k]||{a:0,b:0}).a+=x.o.subtotal;months[k].b+=x.c.net});
  L.entries.forEach(e=>{const k=e.date.slice(0,7);(months[k]=months[k]||{a:0,b:0}).b+=e.type==='gelir'?e.amount:-e.amount;if(e.type==='gelir')months[k].a+=e.amount});
  const mk=Object.keys(months).sort().slice(-12).map(k=>({l:mlab(k),a:months[k].a,b:months[k].b}));
  const days=[];for(let i=29;i>=0;i--){const d=new Date(now.getFullYear(),now.getMonth(),now.getDate()-i);days.push({k:ymd(d),l:d.getDate()+' '+MON[d.getMonth()],v:0})}
  all.filter(x=>x.c.valid).forEach(x=>{const t=days.find(d=>d.k===x.d);if(t)t.v+=x.o.total});
  const prod={},pay={};
  ok.forEach(x=>{const t=x.o.title.toLowerCase().replace(/^[0-9]+× /,'');(prod[t]=prod[t]||{k:x.o.title,n:0,v:0}).n+=x.o.qty||1;prod[t].v+=x.o.subtotal;const m=x.o.method==='creditCard'?'Kredi kartı':x.o.method==='debitCard'?'Banka kartı':(x.o.method||'?');(pay[m]=pay[m]||{k:m,v:0}).v+=1});
  const cc=(t,body)=>'<div class="card cc"><div class="k">'+t+'</div>'+body+'</div>';
  h+='<h2>Grafikler</h2><div class="cols">'+
    cc('Aylık satış <span style="color:#818cf8">■</span> ve net kâr <span style="color:#34d399">■</span>',mk.length?barsSvg(mk):'<div class="mu">Veri yok</div>')+
    cc('Günlük ciro · son 30 gün',lineSvg(days))+
    cc('Hesap bakiyesi seyri (olması gereken)',bseries.length>1?balSvg(bseries):'<div class="mu">Veri yok</div>')+
    cc('Ürünler ve ödeme yöntemi',rowsBar(Object.values(prod).sort((a,b)=>b.v-a.v).slice(0,4).map(p=>({k:p.k,v:p.v,n:p.n})),i=>i.n+' adet · '+money(i.v))+'<div class="k" style="margin-top:12px">Ödeme yöntemi</div>'+rowsBar(Object.values(pay),i=>i.v+' sipariş'))+
    '</div>';

  // --- orders
  h+='<h2>Siparişler · maliyet gir, kârı gör</h2><div class="card scroll"><table class="t"><tr><th>Tarih</th><th>Sipariş</th><th class="r">Ürün ₺</th><th class="r">Müşteri kargo</th><th class="r">Kargo kesintisi</th><th class="r">Hizmet</th><th class="r">KDV</th><th class="r">Stopaj</th><th>Maliyet ₺</th><th class="r">Net kâr</th><th>Banka</th><th>Not</th></tr>'+
    ords.map(x=>{const o=x.o,c=x.c,cs=L.costs[o.id]||{};
      return '<tr style="'+(c.valid?'':'opacity:.5')+'"><td>'+esc(x.d.slice(5).split('-').reverse().join('.'))+'</td>'+
      '<td><div>'+esc(o.title)+(c.valid?'':'<span class="pill w">'+(o.refunded?'iade':esc(o.status))+'</span>')+'</div>'+(o.customer?'<div class="mu">'+esc(o.customer)+(o.tel?' · <a href="tel:+'+esc(o.tel)+'">'+esc(o.phone)+'</a>':'')+'</div>':'')+'</td>'+
      '<td class="r">'+money(o.subtotal)+'</td><td class="r">'+money(o.shipping)+'</td>'+
      '<td class="r">'+money(c.ship)+(cs.ship!=null?'<span class="pill w" title="elle düzeltildi">düzeltildi</span>':c.shipEst?'<span class="pill w" title="tarifede yok, API tutarı">tahmini</span>':'')+' <button class="pen" title="Düzenle (boş bırakırsan tarifeye döner)" data-id="'+o.id+'" data-v="'+c.ship+'" onclick="editShip(this)">✎</button></td>'+
      '<td class="r">'+money(c.kom)+'</td><td class="r">'+money(c.komKdv)+'</td><td class="r">'+money(c.stopaj)+'</td>'+
      '<td><input type="number" step="any" min="0" placeholder="maliyet" value="'+(cs.cost==null?'':cs.cost)+'" onchange="setCost(\\''+o.id+'\\',\\'cost\\',this.value)"></td>'+
      '<td class="r '+(c.valid?(c.net>=0?'pos':'neg'):'')+'">'+(c.valid?money(c.net)+(c.miss?'<span class="pill w">tahmini</span>':''):'-')+'</td>'+
      '<td>'+bankCell(o.id,c.valid,c.tah)+'</td>'+
      '<td><input type="text" maxlength="200" placeholder="not" value="'+esc(cs.note||'')+'" onchange="setNote(\\''+o.id+'\\',this.value)"></td></tr>'}).join('')+
    (ords.length?'':'<tr><td colspan="12" class="mu">Bu dönemde sipariş yok</td></tr>')+'</table></div>'+
    '<div class="note" style="margin-top:8px">Net kâr = ürün tutarı + müşteriden alınan kargo − kargo kesintisi − hizmet bedeli − KDV − stopaj − maliyet'+(s.kdvPaid?' − satış KDV':'')+'. Kargo kesintisi desi tarifesinden gelir (Ayarlar); tarifede olmayan desi için Shopier API tutarı tahmin olarak kullanılır, kalem simgesiyle düzeltebilirsin.</div>';

  // --- other income / expenses
  h+='<h2>Diğer gelir / gider</h2><div class="card"><div class="form"><select id="e-type"><option value="gider">Gider</option><option value="gelir">Gelir</option></select><input type="text" id="e-title" placeholder="Başlık (filament, kutu, reklam…)"><input type="number" id="e-amt" step="any" min="0" placeholder="Tutar ₺"><input type="date" id="e-date" value="'+ymd(now)+'"><input type="text" id="e-note" placeholder="Not (isteğe bağlı)"><button onclick="addEntry()">Ekle</button></div>'+
    '<div class="scroll" style="margin-top:12px"><table class="t" style="min-width:520px"><tr><th>Tarih</th><th>Tür</th><th>Başlık</th><th class="r">Tutar</th><th></th></tr>'+
    ents.map(e=>'<tr><td>'+esc(e.date.slice(5).split('-').reverse().join('.'))+'</td><td><span class="pill '+(e.type==='gider'?'w':'b')+'">'+e.type+'</span></td><td>'+esc(e.title)+(e.note?'<div class="mu">'+esc(e.note)+'</div>':'')+'</td><td class="r '+(e.type==='gider'?'neg':'pos')+'">'+(e.type==='gider'?'-':'+')+money(e.amount)+'</td><td class="r"><button onclick="delEntry(\\''+e.id+'\\',this)">Sil</button></td></tr>').join('')+
    (ents.length?'':'<tr><td colspan="5" class="mu">Bu dönemde kayıt yok</td></tr>')+'</table></div></div>';

  // --- settings (collapsed)
  h+='<h2>Ayarlar</h2><details class="card"><summary style="margin-top:0;font-size:13px">Oranlar, kargo tarifesi ve bakiye (aç)</summary><div class="form" style="margin-top:12px"><label class="mu">Hizmet bedeli %<br><input type="number" id="s-fee" step="any" value="'+s.shopierPct+'"></label><label class="mu">+ sabit ₺ (sipariş başı)<br><input type="number" id="s-fx" step="any" value="'+(s.komFixed||0)+'"></label><label class="mu">Hizmet bedeli KDV %<br><input type="number" id="s-kk" step="any" value="'+(s.komKdvPct||0)+'"></label><label class="mu">Stopaj %<br><input type="number" id="s-st" step="any" value="'+(s.stopajPct||0)+'"></label><label class="mu">Kargo tarifesi (desi:₺)<br><input type="text" id="s-sh" style="min-width:210px" value="'+Object.entries(s.shipTable||{}).map(e=>e[0]+':'+e[1]).join(', ')+'"></label><label class="mu">Başlangıç bakiyesi ₺<br><input type="number" id="s-ob" step="any" value="'+(s.openBal==null?'':s.openBal)+'"></label><label class="mu">Hesaptaki gerçek bakiye ₺<br><input type="number" id="s-rb" step="any" value="'+(s.realBal==null?'':s.realBal)+'"></label><label class="mu">Satış KDV %<br><input type="number" id="s-kdv" step="any" value="'+s.kdvPct+'"></label><label class="mu" style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="s-paid"'+(s.kdvPaid?' checked':'')+'> KDV ödüyoruz (kârdan düş)</label><button onclick="saveSet()">Kaydet</button></div>'+
    '<div class="note" style="margin-top:10px">Şirket olmadığı için satış KDV şimdilik ödenmiyor: bilgi olarak gösterilir, kâra dahil edilmez. Şirket kurulunca kutuyu işaretle. Shopier API hizmet bedeli, KDV ve stopaj kalemlerini vermiyor; oranlar Tahsilatlar sayfasındaki 8 gerçek siparişle doğrulandı: hizmet bedeli = sipariş tutarı (kargo dahil) x %5,99 + 0,49 TL; KDV hizmet bedelinin %20 si; stopaj KDV hariç sipariş tutarının %1 i. Bir kuruş fark olabilir.</div></details>';
  $('pro').innerHTML=h;
}
load();setInterval(load,120000);
</script></div></body></html>`;
}
