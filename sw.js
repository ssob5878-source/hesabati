const PREFIX='hesabati-v2-shell-',VERSION='20261228-5',CACHE=PREFIX+VERSION;
const SHELL=['./','./index.html','./v2.js?v='+VERSION,'./qr.js','./manifest.webmanifest','./icon.svg','./icon-192.png','./icon-512.png',...['kuraimi','alomqy','jaib','onecash','floosak','cash','bindowal','bindowal-group','rajhi','snb','alinma','riyad'].map(name=>'./logos/'+name+'.webp')];
const scope=self.registration.scope;
const absolute=f=>new URL(f,scope).href;

// Activate immediately once the entire offline package is ready: old open tabs
// no longer prevent installation. Databases and localStorage are never touched.
self.addEventListener('install',e=>e.waitUntil((async()=>{
 const cache=await caches.open(CACHE);
 await cache.addAll(SHELL.map(f=>new Request(absolute(f),{cache:'reload'})));
 await self.skipWaiting();
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{
 const keys=await caches.keys();
 await Promise.all(keys.filter(k=>k.startsWith(PREFIX)&&k!==CACHE).map(k=>caches.delete(k)));
 await self.clients.claim();
})()));
self.addEventListener('message',e=>{if(e.data?.type==='HESABATI_ACTIVATE')e.waitUntil(self.skipWaiting())});

// Online navigations always check the published page instead of indefinitely
// displaying the old cached HTML. The complete versioned shell is the offline fallback.
async function navigate(request){
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),4500);
 try{const fresh=await fetch(request,{cache:'no-store',signal:controller.signal});if(fresh.ok)return fresh;throw Error('network')}catch{
  const cache=await caches.open(CACHE);
  return await cache.match(absolute('./index.html'))||Response.error();
 }finally{clearTimeout(timer)}
}
self.addEventListener('fetch',e=>{
 if(e.request.method!=='GET'||!e.request.url.startsWith(scope))return;
 if(e.request.mode==='navigate'){e.respondWith(navigate(e.request));return}
 if(!SHELL.some(f=>new URL(f,scope).pathname===new URL(e.request.url).pathname))return;
 e.respondWith((async()=>{const cache=await caches.open(CACHE);return await cache.match(e.request)||fetch(e.request)})());
});
