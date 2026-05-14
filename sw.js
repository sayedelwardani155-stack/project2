/* ═══════════════════════════════════════════
   ELWARDANI Service Worker v5.2
   Caches static assets for offline / instant load
═══════════════════════════════════════════ */
const CACHE = 'el-v8';
const STATIC = [
    '/', '/styles.css', '/app.js', '/manifest.json',
];

self.addEventListener('install', e =>
    e.waitUntil(caches.open(CACHE).then(c => c.addAll(STATIC)).then(() => self.skipWaiting()))
);
self.addEventListener('activate', e =>
    e.waitUntil(caches.keys().then(keys =>
        Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))
    ).then(() => self.clients.claim()))
);
self.addEventListener('fetch', e => {
    const url = new URL(e.request.url);

    // Only handle same-origin requests — skip external CDNs, fonts, etc.
    // This prevents CSP violations caused by SW trying to fetch cross-origin resources.
    if (url.origin !== self.location.origin) return;

    // Network-first for API calls
    if (url.pathname.startsWith('/api/') || url.pathname === '/health') {
        e.respondWith(fetch(e.request).catch(() => new Response('{"error":"offline"}', {headers:{'Content-Type':'application/json'}})));
        return;
    }
    // Cache-first for same-origin static assets
    e.respondWith(
        caches.match(e.request).then(hit => hit || fetch(e.request).then(resp => {
            if (resp.ok) {
                const clone = resp.clone();
                caches.open(CACHE).then(c => c.put(e.request, clone));
            }
            return resp;
        }).catch(() => new Response('', {status: 503})))
    );
});
