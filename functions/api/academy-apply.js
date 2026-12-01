// Public endpoint for the T4 Academy application form (academy.groupt4.com).
// Writes to Supabase (table academy_applications + private bucket academy-cv); read back only in /dashboard.

const ORIGINS = ['https://academy.groupt4.com'];
const MAX_CV = 5 * 1024 * 1024;
const DAILY_CAP = 200; // all senders together; a brake against form spam
const FIELDS = { Ad: 80, Soyad: 80, Email: 160, Telefon: 40, Universite: 160, Bolum: 160, Sinif: 30, Sigorta: 60, Program: 80, LinkedIn: 200, Portfolyo: 200, Tanitim: 500 };
const REQUIRED = ['Ad', 'Soyad', 'Email', 'Telefon', 'Universite', 'Bolum', 'Sinif', 'Sigorta', 'Program'];
const CV_TYPES = { pdf: 'application/pdf', doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' };

const cors = (origin) => ({ 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Methods': 'POST, OPTIONS', Vary: 'Origin' });
const reply = (origin, status, body) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors(origin), 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });

export async function onRequestOptions({ request }) {
  const origin = request.headers.get('Origin');
  return ORIGINS.includes(origin) ? new Response(null, { status: 204, headers: cors(origin) }) : new Response(null, { status: 403 });
}

export async function onRequestPost({ request, env }) {
  const origin = request.headers.get('Origin');
  if (!ORIGINS.includes(origin)) return new Response('forbidden', { status: 403 });
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_KEY) return reply(origin, 503, { error: 'config' });
  if (Number(request.headers.get('Content-Length') || 0) > MAX_CV + 64 * 1024) return reply(origin, 413, { error: 'size' });

  let form;
  try { form = await request.formData(); } catch { return reply(origin, 400, { error: 'form' }); }
  if (form.get('website')) return reply(origin, 200, { ok: true }); // honeypot: bots fill it, people never see it

  const row = {};
  for (const [name, max] of Object.entries(FIELDS)) row[name.toLowerCase()] = String(form.get(name) || '').trim().slice(0, max);
  if (REQUIRED.some((n) => !row[n.toLowerCase()]) || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(row.email)) return reply(origin, 400, { error: 'fields' });

  const base = env.SUPABASE_URL.replace(/\/$/, '');
  const auth = { apikey: env.SUPABASE_SERVICE_KEY, Authorization: 'Bearer ' + env.SUPABASE_SERVICE_KEY };

  const dayAgo = new Date(Date.now() - 864e5).toISOString();
  const recent = await fetch(base + '/rest/v1/academy_applications?select=email&created_at=gte.' + dayAgo + '&limit=' + DAILY_CAP, { headers: auth });
  if (!recent.ok) return reply(origin, 502, { error: 'db' });
  const today = await recent.json();
  if (today.length >= DAILY_CAP || today.filter((r) => r.email === row.email).length >= 3) return reply(origin, 429, { error: 'limit' });

  const cv = form.get('CV');
  if (cv && typeof cv !== 'string' && cv.size) {
    const ext = String(cv.name).split('.').pop().toLowerCase();
    if (!CV_TYPES[ext] || cv.size > MAX_CV) return reply(origin, 400, { error: 'cv' });
    row.cv_path = crypto.randomUUID() + '.' + ext;
    row.cv_name = String(cv.name).replace(/[^\p{L}\p{N}._ -]/gu, '_').slice(-120);
    const up = await fetch(base + '/storage/v1/object/academy-cv/' + row.cv_path, { method: 'POST', headers: { ...auth, 'Content-Type': CV_TYPES[ext] }, body: await cv.arrayBuffer() });
    if (!up.ok) return reply(origin, 502, { error: 'upload' });
  }

  // Applications are shared out in turn between the two interviewers.
  const last = await fetch(base + '/rest/v1/academy_applications?select=sorumlu&order=created_at.desc&limit=1', { headers: auth });
  if (!last.ok) return reply(origin, 502, { error: 'db' });
  row.sorumlu = (await last.json())[0]?.sorumlu === 'Birkan' ? 'Yiğit' : 'Birkan';

  const ins = await fetch(base + '/rest/v1/academy_applications', { method: 'POST', headers: { ...auth, 'Content-Type': 'application/json', Prefer: 'return=minimal' }, body: JSON.stringify(row) });
  if (!ins.ok) {
    if (row.cv_path) await fetch(base + '/storage/v1/object/academy-cv/' + row.cv_path, { method: 'DELETE', headers: auth });
    return reply(origin, 502, { error: 'db' });
  }
  return reply(origin, 200, { ok: true });
}
