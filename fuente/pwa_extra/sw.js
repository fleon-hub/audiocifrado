// Service worker de AudioCifrado: guarda la app para que abra sin conexión
// y recibe los archivos que Android comparte con la app instalada (share_target).
const CACHE = 'audiocifrado-v5';
const ARCHIVOS = ['./', './index.html', './manifest.webmanifest', './icon-192.png', './icon-512.png', './icon-maskable-512.png', './apple-touch-icon.png', './manual.html', './atacante.html'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(ARCHIVOS)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE && k !== 'audiocifrado-compartido').map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method === 'POST' && url.searchParams.has('compartido')) {
    e.respondWith((async () => {
      const fd = await e.request.formData();
      const f = fd.get('archivo'), txt = [fd.get('title'), fd.get('text')].filter(Boolean).join('\n');
      const c = await caches.open('audiocifrado-compartido');
      if (f && f.size) await c.put('./__compartido', new Response(f));
      else if (txt) await c.put('./__compartido_txt', new Response(txt));
      return Response.redirect('./?recibido=1', 303);
    })());
    return;
  }
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  // Red primero (para recibir actualizaciones); si no hay conexión, la copia guardada.
  e.respondWith(fetch(e.request).then(r => { const c = r.clone(); caches.open(CACHE).then(x => x.put(e.request, c)); return r; })
    .catch(() => caches.match(e.request, {ignoreSearch: true}).then(r => r || caches.match('./index.html'))));
});
