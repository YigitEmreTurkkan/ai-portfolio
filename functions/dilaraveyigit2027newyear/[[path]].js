// Serves a private page that is kept out of this repository: proxied from its own Pages project.
const ORIGIN = 'https://dy-d57183e618.pages.dev';
const BASE = '/dilaraveyigit2027newyear';

export async function onRequestGet({ request }) {
  const url = new URL(request.url);
  // relative links (foto/1.jpg) only resolve with the trailing slash
  if (url.pathname === BASE) return Response.redirect(url.origin + BASE + '/', 301);
  const res = await fetch(ORIGIN + url.pathname.slice(BASE.length));
  const headers = new Headers(res.headers);
  headers.set('X-Robots-Tag', 'noindex, nofollow');
  headers.set('Cache-Control', 'no-cache');
  return new Response(res.body, { status: res.status, headers });
}
