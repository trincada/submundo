/* Submundo · 1º ano — cache para abrir rápido e ler offline as páginas já vistas.
   Escopo: só esta pasta. Não toca no app TRINCADA (raiz do domínio). */
const V = '202612192324';
const SHELL = 'sub-shell-' + V, PAGES = 'sub-pages-v1';
const CORE = ['./', './index.html', './app.css?v=' + V, './app.js?v=' + V, './manifest.webmanifest', './icon.svg'];
const SCOPE = self.registration.scope;
self.addEventListener('install', e => { e.waitUntil(caches.open(SHELL).then(c => c.addAll(CORE)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) {
      if (k.startsWith('sub-shell-') && k !== SHELL) await caches.delete(k);
      // o service worker do TRINCADA guarda tudo que passa por ele; tira de lá o que é deste site
      if (k.startsWith('diariofit-')) { const c = await caches.open(k); for (const r of await c.keys()) if (r.url.startsWith(SCOPE)) await c.delete(r); }
    }
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (u.origin === location.origin && u.href.startsWith(SCOPE)) {
    if (u.pathname.includes('/p/')) { // páginas: cache primeiro (não mudam)
      e.respondWith(caches.open(PAGES).then(async c => { const m = await c.match(r); if (m) return m; const res = await fetch(r); if (res.ok) c.put(r, res.clone()); return res; }));
    } else { // resto: rede primeiro, cache se estiver offline
      e.respondWith(fetch(r).then(res => { if (res.ok) { const cp = res.clone(); caches.open(SHELL).then(c => c.put(r, cp)); } return res; }).catch(() => caches.match(r).then(m => m || caches.match('./index.html'))));
    }
  } else if (/(^|\.)fonts\.(googleapis|gstatic)\.com$/.test(u.hostname)) {
    e.respondWith(caches.match(r).then(m => m || fetch(r).then(res => { const cp = res.clone(); caches.open(SHELL).then(c => c.put(r, cp)); return res; })));
  }
});
