const PREFIX='hesabati-v2-shell-',CACHE=PREFIX+'20261228-3';
const SHELL=['./','./index.html','./v2.js','./qr.js','./manifest.webmanifest','./icon.svg','./icon-192.png','./icon-512.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL.map(f=>new Request(new URL(f,self.registration.scope),{cache:"reload"}))))));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith(PREFIX)&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{if(e.request.method!=='GET'||!e.request.url.startsWith(self.registration.scope))return;if(e.request.mode==='navigate'){e.respondWith(caches.open(CACHE).then(c=>c.match('./index.html')).then(r=>r||fetch(e.request)));return}const path=new URL(e.request.url).pathname;if(!SHELL.some(f=>new URL(f,self.registration.scope).pathname===path))return;e.respondWith(caches.match(e.request).then(r=>r||fetch(e.request)))});
