'use strict';
const root=location.origin+'/hesabati/', workerURL=root+'sw.js?repair=20261228-1';
const status=document.getElementById('status'),retry=document.getElementById('retry'),fallback=document.getElementById('fallback');
fallback.href=location.origin+'//hesabati/index.html?repair=20261228-1';
let running=false;
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function repair(){
 if(running)return;running=true;retry.hidden=true;fallback.hidden=true;
 status.textContent='جارٍ تثبيت النسخة الجديدة دون تغيير حساباتك…';
 try{
  if(!window.isSecureContext||!('serviceWorker' in navigator))throw Error('unsupported');
  // The alternate path is outside the old worker's scope. Same HTTPS origin,
  // however, means no change to the account database or browser storage.
  // A different script URL forces this registration to update now.
  const reg=await navigator.serviceWorker.register(workerURL,{scope:root,updateViaCache:'none'});
  const deadline=Date.now()+25000;
  while(Date.now()<deadline){
   if(reg.active?.state==='activated'&&reg.active.scriptURL===workerURL){
    status.textContent='تم التحديث، جارٍ فتح حساباتي…';
    location.replace(root+'?repaired=20261228-1');return;
   }
   if(reg.waiting?.scriptURL===workerURL)reg.waiting.postMessage({type:'HESABATI_ACTIVATE'});
   await pause(200);
  }
  throw Error('timeout');
 }catch{
  status.textContent='لم يكتمل تحديث الرابط الأساسي. يمكنك فتح النسخة الجديدة مباشرة، بنفس الحسابات إذا كنت تستخدم المتصفح نفسه.';
  retry.hidden=false;fallback.hidden=false;
 }finally{running=false}
}
retry.onclick=repair;
repair();
