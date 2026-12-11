// Offline cache for acuens/entropy. Same-origin GET requests only; nothing else
// is touched. Cached files are served first and refreshed in the background.
'use strict';

const CACHE = 'acuens-entropy-v1';
const LOCAL = ['./', 'index.html', 'style.css', 'fonts.css', 'app.js', 'entropy.wasm',
  'manifest.webmanifest', 'icon.svg', 'icon-192.png'];
// Shared by every page of acuens.github.io; absent when web/ is served on its own.
const SHARED = ['../fonts/wenkai-screen.woff2', '../fonts/wenkai-mono.woff2', '../favicon.svg'];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await cache.addAll(LOCAL);
    await Promise.all(SHARED.map(url => cache.add(url).catch(() => undefined)));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith('acuens-entropy-') && key !== CACHE) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = await cache.match(req, { ignoreSearch: true });
    const fresh = fetch(req).then(res => {
      if (res.ok && res.type === 'basic') cache.put(req, res.clone());
      return res;
    }).catch(() => null);
    if (hit) {
      event.waitUntil(fresh);
      return hit;
    }
    const res = await fresh;
    if (res) return res;
    if (req.mode === 'navigate') {
      const page = await cache.match('index.html');
      if (page) return page;
    }
    return Response.error();
  })());
});
