'use strict';
const defaults=['الأهل','الإنترنت','الإيجار','المحلات','العمل','الأصدقاء','أخرى'];
const V2DB='hesabati-v2-store', oldKeys=['hesabati.v2.recent','hesabati.v2.categories','hesabati.v2.hide','hesabati.v2.category'];
const te=new TextEncoder(),td=new TextDecoder();
const uid=()=>crypto.randomUUID?crypto.randomUUID():Array.from(crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,'0')).join('');
const today=()=>{const d=new Date();return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,10)};
const enc=a=>{let u=new Uint8Array(a),s='';for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));return btoa(s).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')};
const dec=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
async function derive(pass,salt,iterations=600000){const m=await crypto.subtle.importKey('raw',te.encode(pass),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations,hash:'SHA-256'},m,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(value,k,salt){const iv=crypto.getRandomValues(new Uint8Array(12));return {format:'hesabati-encrypted-v2',salt:enc(salt),iv:enc(iv),cipher:enc(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,te.encode(JSON.stringify(value))))}}
async function openSeal(obj,pass){if(!['hesabati-encrypted-v1','hesabati-encrypted-v2'].includes(obj.format))throw Error('صيغة غير معروفة');const salt=dec(obj.salt),iv=dec(obj.iv);if(salt.length!==16||iv.length!==12)throw Error('ملف غير صالح');const k=await derive(pass,salt,obj.format==='hesabati-encrypted-v1'?250000:600000);return {value:JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv},k,dec(obj.cipher)))),k,salt}}
let db,record,state=null,sessionKey=null,sessionSalt=null,busy=false,autoMinutes=5,lockTimer,page='home',category='الكل',selectedGroup=null;
const channel=typeof BroadcastChannel==='function'?new BroadcastChannel('hesabati-v2'):null;
const req=r=>new Promise((resolve,reject)=>{r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)});
async function database(){const r=indexedDB.open(V2DB,1);r.onupgradeneeded=()=>r.result.createObjectStore('vault');return req(r)}
async function getRecord(){return req(db.transaction('vault').objectStore('vault').get('state'))}
function writeRecord(next,expected){return new Promise((resolve,reject)=>{const tx=db.transaction('vault','readwrite'),store=tx.objectStore('vault'),r=store.get('state');let conflict=false;r.onsuccess=()=>{if((r.result?.rev??null)!==expected){conflict=true;tx.abort();return}store.put(next,'state')};tx.oncomplete=()=>resolve();tx.onabort=tx.onerror=()=>reject(Error(conflict?'تغيرت البيانات في نافذة أخرى. أعد فتح التطبيق.':'تعذر الحفظ. تحقق من مساحة التخزين.'))})}
const safeText=(v,max=180)=>typeof v==='string'?v.trim().slice(0,max):'';
const codeId=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,100}$/.test(x)?x:uid();
function normalizeAccount(c){const a=clean(c);return {...a,uid:codeId(c.uid),group:codeId(c.group),category:safeText(c.category,45)||'أخرى',favorite:!!c.favorite,personal:!!c.personal,lastUsed:Number.isFinite(c.lastUsed)?c.lastUsed:0}}
function normalizeState(input){
 const source=Array.isArray(input)?{accounts:input}:input;if(!source||!Array.isArray(source.accounts))throw Error('النسخة غير صالحة.');
 const accounts=source.accounts.map(normalizeAccount),seen=new Set();for(const c of accounts){if(seen.has(c.uid))c.uid=uid();seen.add(c.uid)}
 const groups=new Set(accounts.map(c=>c.group)),logs=[],reminders=[],logIds=new Set(),remIds=new Set();
 for(const l of source.logs||[]){if(!l||!groups.has(l.group)||!Number.isFinite(l.amount)||l.amount<=0||!/^\d{4}-\d{2}-\d{2}$/.test(l.date)||typeof l.currency!=='string')continue;let lid=codeId(l.uid);if(logIds.has(lid))lid=uid();logIds.add(lid);let receipt=null;if(l.receipt&&/^image\/(png|jpeg|webp)$/.test(l.receipt.type)&&typeof l.receipt.data==='string'&&l.receipt.data.length<=4200000&&/^[A-Za-z0-9_-]+$/.test(l.receipt.data))receipt={type:l.receipt.type,data:l.receipt.data};logs.push({uid:lid,group:l.group,date:l.date,amount:l.amount,currency:safeText(l.currency,12),note:safeText(l.note,500),receipt})}
 for(const r of source.reminders||[]){if(!r||!groups.has(r.group)||!Number.isFinite(r.amount)||r.amount<=0||!/^\d{4}-\d{2}-\d{2}$/.test(r.date)||typeof r.currency!=='string')continue;let rid=codeId(r.uid);if(remIds.has(rid))rid=uid();remIds.add(rid);reminders.push({uid:rid,group:r.group,date:r.date,amount:r.amount,currency:safeText(r.currency,12),repeat:['none','weekly','monthly','yearly'].includes(r.repeat)?r.repeat:'none',paid:!!r.paid,note:safeText(r.note,180)})}
 return {version:2,accounts,categories:[...new Set([...(source.categories||[]).map(x=>safeText(x,45)),...accounts.map(c=>c.category)].filter(Boolean))],logs,reminders,hide:!!source.hide,auto:[1,5,15,30].includes(source.auto)?source.auto:5};
}
function legacy(){const existing=localStorage.getItem(key);let cats=[];try{cats=JSON.parse(localStorage.getItem(oldKeys[1])||'[]')}catch{}return {existing,value:normalizeState({accounts:JSON.parse(existing||'[]'),categories:Array.isArray(cats)?cats:[],hide:localStorage.getItem(oldKeys[2])==='1'})}}
function clearLegacy(expected){try{if(localStorage.getItem(key)===expected){localStorage.removeItem(key);oldKeys.forEach(x=>localStorage.removeItem(x))}}catch{}}
function showApp(){data=state.accounts;autoMinutes=state.auto;$('appHeader').hidden=false;$('workspace').hidden=false;$('bottom').hidden=false;$('locked').hidden=true;render();resetTimer()}
function hideApp(msg='أدخل كلمة مرور التطبيق لفتح بياناتك.'){clearTimeout(lockTimer);state=null;data=[];sessionKey=null;sessionSalt=null;box.close();body.replaceChildren();$('cards').replaceChildren();$('recent').replaceChildren();$('settings').querySelectorAll('article').forEach(x=>x.replaceChildren());$('total').textContent='0';$('q').value='';$('appHeader').hidden=true;$('workspace').hidden=true;$('bottom').hidden=true;$('locked').hidden=false;$('lockMessage').textContent=msg;$('unlockPassword').value='';$('unlockForm').hidden=!record?.encrypted}
async function init(){try{db=await database();record=await getRecord();if(!record){const l=legacy();const next={rev:uid(),encrypted:false,payload:l.value};await writeRecord(next,null);record=next;clearLegacy(l.existing)}if(record.encrypted){hideApp();return}state=normalizeState(record.payload);showApp();if(localStorage.getItem(key)!==null){$('warning').textContent='توجد بيانات قديمة من نافذة سابقة. أغلق النسخة القديمة؛ يمكنك دمجها من الإعدادات.'}check()}catch(e){hideApp('تعذر فتح البيانات المحلية. لم تُحذف الحسابات. أعد المحاولة أو استخدم متصفحًا يدعم IndexedDB.');$('unlockForm').hidden=true}}
async function commit(next,{encrypted=!!sessionKey,k=sessionKey,salt=sessionSalt,close=true,notice='تم الحفظ ✓'}={}){
 if(!state||busy)throw Error('انتظر انتهاء العملية الحالية.');
 busy=true;try{const payload=encrypted?await seal(next,k,salt):next;const rec={rev:uid(),encrypted,payload};await writeRecord(rec,record.rev);record=rec;state=next;sessionKey=encrypted?k:null;sessionSalt=encrypted?salt:null;data=state.accounts;autoMinutes=state.auto;channel?.postMessage(rec.rev);if(close)box.close();render();resetTimer();if(notice)say(notice)}finally{busy=false}
}
async function insert(c,i=-1,group=null){
 if(data.some((a,j)=>j!==i&&id(a)===id(c)))throw Error('هذا الرقم محفوظ بالفعل لدى نفس الجهة.');
 const next=data.slice(),old=data[i],entry={...c,uid:old?.uid||uid(),group:old?.group||group||uid()};
 if(i<0)next.unshift(entry);else next[i]=entry;
 await commit({...state,accounts:next},{notice:i<0?'تم حفظ الحساب بنجاح ✓':'تم تحديث الحساب ✓'});
 if(i<0||old?.personal!==entry.personal)changePage(entry.personal?'personal':'home');
}
function action(fn){return async()=>{try{await fn()}catch(e){say(e.message||'تعذر إتمام العملية')}}}
function resetTimer(){clearTimeout(lockTimer);if(sessionKey)lockTimer=setTimeout(()=>{if(busy){resetTimer();return}hideApp()},autoMinutes*60000)}
for(const e of ['pointerdown','keydown'])document.addEventListener(e,resetTimer,{passive:true});
channel?.addEventListener('message',async()=>{if(busy)return;const r=await getRecord();if(r?.rev===record?.rev)return;record=r;if(r?.encrypted){hideApp('تغيرت البيانات في نافذة أخرى؛ افتح القفل من جديد.')}else{sessionKey=null;sessionSalt=null;box.close();state=normalizeState(r.payload);showApp()}});
$('unlockForm').onsubmit=async e=>{e.preventDefault();if(busy)return;busy=true;try{record=await getRecord();if(!record.encrypted){state=normalizeState(record.payload);showApp();return}const unlocked=await openSeal(record.payload,$('unlockPassword').value);state=normalizeState(unlocked.value);sessionKey=unlocked.k;sessionSalt=unlocked.salt;$('unlockPassword').value='';showApp();check()}catch{$('lockMessage').textContent='كلمة المرور غير صحيحة أو البيانات لا يمكن فتحها.'}finally{busy=false}};
function field(parent,label,tag='input',attrs={}){const l=node(parent,'label',label),x=node(l,tag,'');Object.assign(x,attrs);return x}
function options(x,items,value){items.forEach(v=>x.add(new Option(typeof v==='string'?v:v[1],typeof v==='string'?v:v[0])));if(value!==undefined)x.value=value;return x}
function checkfield(label,checked=false){const l=node(body,'label','','checklabel'),x=node(l,'input','');x.type='checkbox';x.checked=checked;l.append(document.createTextNode(label));return x}
function cats(){return [...new Set([...defaults,...state.categories])]}
// Accessible inline validation for account and card-receipt forms.
function guidedField(parent,label,tag,attrs,hint=''){
 const x=field(parent,label,tag,attrs),l=x.parentElement;
 const caption=document.createElement('span');caption.id=x.id+'-label';caption.textContent=label;l.replaceChild(caption,l.firstChild);
 x.setAttribute('aria-labelledby',caption.id);
 const h=hint?node(l,'small',hint,'field-hint'):null;if(h)h.id=x.id+'-hint';
 const error=node(l,'small','','field-error');error.id=x.id+'-error';error.setAttribute('aria-live','polite');
 x.setAttribute('aria-describedby',[h?.id,error.id].filter(Boolean).join(' '));
 x.addEventListener('input',()=>inlineError(x,''));x.addEventListener('change',()=>inlineError(x,''));
 return x
}
function inlineError(x,message){
 const error=$(x.id+'-error');if(error)error.textContent=message;
 if(message)x.setAttribute('aria-invalid','true');else x.removeAttribute('aria-invalid')
}
const illegalText=/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/;
function edit(i=-1,seed={},group=null){
 const old=data[i],existing=group?data.find(a=>a.group===group):null,c={...(existing?{name:existing.name,phone:existing.phone,category:existing.category,personal:existing.personal}:{}),...seed,...old};
 let cat=c.sa?7:banks.indexOf(c.bank);if(cat<1)cat=c.bank?8:0;
 modal(i>=0?'تعديل الحساب':group?'إضافة حساب للمستفيد':'إضافة حساب جديد','حفظ الحساب',async()=>{
  const invalid=[];
  const verify=(x,message)=>{inlineError(x,message);if(message)invalid.push(x)};
  const name=person.value.trim(),bankName=custom.value.trim(),num=digits(number.value.trim()),manual=['أخرى','بنوك سعودية'].includes(bank.value);
  verify(person,!name?'أدخل اسم المستفيد أو صاحب الحساب.':name.length>70||illegalText.test(name)?'أدخل اسمًا صالحًا لا يتجاوز 70 حرفًا.':'');
  verify(bank,!bank.value?'اختر البنك أو المحفظة.':'');
  verify(custom,manual&&bank.value==='أخرى'&&!bankName?'أدخل اسم البنك أو المحفظة.':manual&&(bankName.length>55||illegalText.test(bankName))?'أدخل اسم جهة صالحًا.':'');
  verify(number,!num?'أدخل رقم الحساب أو المحفظة.':num.length>64||!(/^[+A-Za-z0-9 -]+$/.test(num)&&/[0-9]/.test(num))?'أدخل رقمًا صالحًا؛ يُسمح بالأرقام وحروف الآيبان والمسافات والشرطات.':'');
  let phoneError='';try{mobile(phone.value)}catch(e){phoneError=e.message}verify(phone,phoneError);
  verify(note,note.value.length>180||illegalText.test(note.value.trim())?'أدخل ملاحظة لا تتجاوز 180 حرفًا.':'');
  if(invalid.length){invalid[0].focus();return}
  const value=clean({name,bank:manual?bankName||bank.value:bank.value,num,phone:phone.value,note:note.value,sa:bank.value==='بنوك سعودية'});
  if(data.some((a,j)=>j!==i&&id(a)===id(value))){inlineError(number,'هذا الرقم محفوظ بالفعل لدى نفس الجهة.');number.focus();return}
  await insert({...value,category:classification.value,personal:personal.checked,favorite:!!old?.favorite,lastUsed:old?.lastUsed||0},i,group)
 });
 form.noValidate=true;
 if(seed.review)node(body,'p','راجع البيانات المستخرجة. الحقول الناقصة لم تُخمّن.','form-privacy');
 let person=guidedField(body,'اسم المستفيد أو صاحب الحساب','input',{id:'person',required:true,maxLength:70,dir:'auto',value:c.name||'',placeholder:'الاسم الذي ستبحث عنه'});
 let bank=guidedField(body,'البنك أو المحفظة','select',{id:'bank',required:true});
 options(bank,[['','اختر جهة'],...banks.slice(1)],banks[cat]||'');if(!cat)bank.value='';
 let custom=guidedField(body,'اسم البنك أو المحفظة','input',{id:'custom',maxLength:55,dir:'auto',value:cat>=7?c.bank||'':''});
 bank.onchange=()=>{custom.parentElement.hidden=!['أخرى','بنوك سعودية'].includes(bank.value);custom.required=bank.value==='أخرى';inlineError(custom,'');inlineError(number,'')};
 let number=guidedField(body,'رقم الحساب أو المحفظة','input',{id:'number',required:true,maxLength:64,dir:'ltr',value:c.num||'',spellcheck:false,autocapitalize:'none'},'أدخل الرقم كما أعطاك إياه صاحبه، بما في ذلك الأصفار الأولى.');
 let phone=guidedField(body,'رقم الجوال (اختياري)','input',{id:'phone',type:'tel',dir:'ltr',maxLength:28,value:c.phone||''},'رقم محلي يمني أو سعودي، أو دولي مع رمز الدولة.');
 let note=guidedField(body,'ملاحظة (اختيارية)','input',{id:'note',maxLength:180,dir:'auto',value:c.note||''});
 bank.onchange();
 let classification=options(field(body,'التصنيف','select',{id:'v2category'}),cats(),c.category||'أخرى'),personal=checkfield('هذا حسابي الشخصي — يظهر في بطاقتي',c.personal??page==='personal');
 personal.id='v2personal';if(group){person.readOnly=true;personal.disabled=true}
 const privacy=node(body,'div','','form-privacy');
 node(privacy,'strong','خصوصيتك');
 node(privacy,'div',sessionKey?'يُحفظ الحساب في متصفحك على هذا الجهاز مشفّرًا بقفل التطبيق.':'يُحفظ الحساب في متصفحك على هذا الجهاز. التشفير غير مفعل حتى تفعّل القفل من الإعدادات.');
 node(privacy,'div','لا تحفظ كلمات المرور المصرفية أو رموز التحقق.');
 person.focus()
}
async function copy(s){let success=false;try{await navigator.clipboard.writeText(s);success=true}catch{const t=node(box.open?body:document.body,'textarea',s);t.style.position='fixed';t.style.top='0';t.select();try{success=document.execCommand('copy')}catch{}t.remove()}if(success){say('تم النسخ ✓');return true}modal('انسخ النص يدويًا','');const t=node(body,'textarea',s);t.select();return false}
async function copyAccount(c){if(await copy(c.num))await commit({...state,accounts:data.map(x=>x.uid===c.uid?{...x,lastUsed:Date.now()}:x)},{close:false,notice:''})}
function addCategory(){modal('تصنيف جديد','إضافة',async()=>{const v=safeText(t.value,45);if(!v||v==='الكل'||cats().includes(v))throw Error('استخدم اسمًا جديدًا.');await commit({...state,categories:[...state.categories,v]})});const t=field(body,'اسم التصنيف','input',{required:true,maxLength:45})}
function changePage(p){if(p==='add'){addMenu();return}page=p;category='الكل';filter=0;selectedGroup=null;q.value='';render();window.scrollTo({top:0,behavior:'instant'})}
function groupOf(c){return data.filter(x=>x.group===c.group)}
function nameOf(g){return data.find(c=>c.group===g)?.name||'مستفيد'}
function mask(v){return state.hide?'••••••••':v}
function uiIcon(name){
 const paths={
 eye:'<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>',
 eyeoff:'<path d="m3 3 18 18M10.6 10.7a2 2 0 0 0 2.7 2.7M9.9 5.2A11 11 0 0 1 12 5c6.5 0 10 7 10 7a14 14 0 0 1-3.3 4.1M6.2 6.2A15 15 0 0 0 2 12s3.5 7 10 7a11 11 0 0 0 4.5-1"/>',
 more:'<circle cx="12" cy="5" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="12" cy="19" r="1.4"/>',
 bank:'<path d="m3 8 9-5 9 5H3zM5 10v7m5-7v7m4-7v7m5-7v7M3 19h18M2 22h20"/>',
 share:'<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.5 10.5 7-4m-7 7 7 4"/>',
 phone:'<path d="M8 3 5 4a2 2 0 0 0-1 2c1 7 7 13 14 14a2 2 0 0 0 2-1l1-3-5-2-2 2a13 13 0 0 1-6-6l2-2z"/>',
 chat:'<path d="M20 11a8 8 0 0 1-8 8 9 9 0 0 1-4-.9L3 20l1.8-5A8 8 0 1 1 20 11z"/>',
 check:'<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
 history:'<path d="M3 11a9 9 0 1 1 2.5 7M3 4v7h7m2-5v6l4 2"/>',
 bell:'<path d="M18 8a6 6 0 0 0-12 0c0 8-3 8-3 10h18c0-2-3-2-3-10m-9 13h6"/>',
 plus:'<path d="M12 5v14M5 12h14"/>',
 edit:'<path d="m4 16 12-12 4 4L8 20H4v-4zM13 7l4 4"/>',
 trash:'<path d="M3 6h18M8 6V3h8v3M6 6l1 15h10l1-15M10 10v7m4-7v7"/>',
 copy:'<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h3"/>',
 paste:'<path d="M8 5H5a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-3"/><rect x="8" y="2" width="8" height="6" rx="2"/><path d="M7 13h10m-10 4h7"/>'
 };
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
 for(const [k,v] of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.8','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:'compact-icon'}))svg.setAttribute(k,v);
 svg.innerHTML=paths[name]||'';return svg
}
// Match known provider names only. The saved bank name and account data stay unchanged.
const logoKey=name=>String(name||'').normalize('NFKC').toLowerCase().replace(/[أإآٱ]/g,'ا').replace(/[ى]/g,'ي').replace(/[\u0640\u064b-\u065f\u0670\s.·_-]+/g,'');
const brandNames=new Map();
for(const [brand,names] of Object.entries({
 kuraimi:['الكريمي','بنك الكريمي','بنك الكريمي للتمويل الأصغر الإسلامي','الكريمي إسلامي','Kuraimi','Al Kuraimi','Kuraimi Bank','KIB','كريمي'],
 alomqy:['العمقي','العمقي للصرافة','العمقي وإخوانه للصرافة','شركة العمقي وإخوانه للصرافة','Alomqy','Al Omqy','Alomqy & Bros Money Exchange'],
 jaib:['جيب','محفظة جيب','Jaib','E-Jaib'],
 onecash:['ون كاش','وان كاش','ونكاش','محفظة ون كاش','OneCash','One Cash'],
 floosak:['فلوسك','محفظة فلوسك','Floosak','Flousak'],
 cash:['كاش','محفظة كاش','Cash','Cash Wallet'],
 bindowal:['بنك بن دول','بنك بن دول للتمويل الأصغر الإسلامي','بنك بن دول الإسلامي','Bin Dowal Bank','Bin Dowal Islamic Microfinance Bank'],
 'bindowal-group':['بن دول','بن دول للصرافة','شركة بن دول للصرافة','مجموعة بن دول','Bin Dowal','Bin Dowal Group','Bin Dowal Exchange'],
 rajhi:['الراجحي','مصرف الراجحي','بنك الراجحي','Al Rajhi','Al Rajhi Bank'],
 snb:['الأهلي السعودي','البنك الأهلي السعودي','البنك الأهلي التجاري السعودي','Saudi National Bank','SNB'],
 alinma:['الإنماء','مصرف الإنماء','بنك الإنماء','Alinma','Alinma Bank'],
 riyad:['بنك الرياض','Riyad Bank','الرياض']
}))for(const name of names)brandNames.set(logoKey(name),brand);
function bankLogo(c){
 const key=logoKey(c.bank),brand=brandNames.get(key)||(c.sa&&['الاهلي','البنكالاهلي','الاهليالتجاري','البنكالاهليالتجاري'].includes(key)?'snb':null);
 if(!brand)return uiIcon('bank');
 const img=document.createElement('img');img.className='bank-logo';img.alt='';img.width=36;img.height=36;img.decoding='async';
 img.addEventListener('error',()=>img.replaceWith(uiIcon('bank')),{once:true});
 img.src='./logos/'+brand+'.webp';return img
}
function menuItem(list,label,icon,fn,danger=false){const b=node(list,'button',label,'menu-entry'+(danger?' danger':''));b.type='button';b.prepend(uiIcon(icon));b.onclick=fn;return b}
function menuLink(list,label,icon,href,external=false){const a=node(list,'a',label,'menu-entry');a.prepend(uiIcon(icon));a.href=href;if(external){a.target='_blank';a.rel='noopener noreferrer'}return a}
function addMenu(){modal('إضافة حساب','');const menu=node(body,'div','','menu-list');menuItem(menu,'إضافة حساب جديد','plus',()=>edit()).id='manualAdd';menuItem(menu,'استيراد من رسالة','paste',paste).id='paste'}
function accountMenu(c){
 modal('خيارات الحساب','');node(body,'p',c.name+' · '+c.bank,'menu-bank');
 const menu=node(body,'div','','menu-list');
 if(c.phone){const p=node(menu,'div','','menu-phone');node(p,'span','رقم الجوال');node(p,'bdi',mask(c.phone)).dir='ltr';menuLink(menu,'اتصال','phone','tel:+'+international(c.phone));menuLink(menu,'واتساب','chat','https://wa.me/'+international(c.phone),true);menuItem(menu,'نسخ رقم الجوال','copy',()=>copy(c.phone))}
 if(!c.personal){menuItem(menu,'تم التحويل','check',()=>transfer(c));menuItem(menu,'سجل التحويلات','history',()=>historyModal(c.group));menuItem(menu,'تذكير دفع','bell',()=>reminderEdit(c.group))}
 menuItem(menu,'إضافة حساب بنكي / محفظة','plus',()=>edit(-1,{},c.group));
 menuItem(menu,'تعديل الحساب','edit',()=>edit(data.findIndex(x=>x.uid===c.uid)));
 menuItem(menu,'حذف الحساب','trash',()=>removeAccount(c),true)
}
function moreButton(parent,c){const b=node(parent,'button','','more-btn');b.type='button';b.append(uiIcon('more'));b.title='خيارات الحساب';b.setAttribute('aria-label','خيارات الحساب');b.setAttribute('aria-haspopup','dialog');b.onclick=()=>accountMenu(c);return b}
const arabicNumber=n=>String(n).replace(/[0-9]/g,d=>'٠١٢٣٤٥٦٧٨٩'[Number(d)]);
function scopeAccounts(){return data.filter(c=>page==='personal'?c.personal:page==='fav'?c.favorite:!c.personal)}
function render(){
 if(!state)return;
 const setting=page==='settings',personal=page==='personal',scope=scopeAccounts(),hasAccounts=scope.length>0;
 const vault=document.querySelector('.vault');vault.hidden=setting||page==='fav';
 $('settings').hidden=!setting;
 $('search').hidden=setting||!hasAccounts;$('quick').hidden=setting||!hasAccounts;
 $('filterPair').hidden=!hasAccounts;
 $('cards').hidden=setting;$('accountsHeading').hidden=setting||!hasAccounts;$('welcomeGuide').hidden=page!=='home'||data.length>0;
 $('bottom').querySelectorAll('button').forEach(b=>{if(b.dataset.page===page)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
 vault.classList.toggle('is-empty',!hasAccounts);vault.classList.toggle('personal',personal);
 const intro=!hasAccounts||personal;
 $('vaultTitle').hidden=!intro;$('vaultIntro').hidden=!intro;
 $('vaultTitle').textContent=personal?'بطاقتي':data.length?'أضف حسابات المستفيدين':'حساباتك في مكان واحد';
 $('vaultIntro').textContent=personal?'احفظ حساباتك الشخصية وشارك الحساب الذي تختاره كرابط أو رمز QR أو صورة بطاقة.':'احفظ أرقام الحسابات والمحافظ لتجدها وتنسخها بسهولة عند الحاجة.';
 $('totalLabel').hidden=!hasAccounts;$('totalLabel').textContent=personal?'حساباتي الشخصية':'حسابات المستفيدين';
 $('total').textContent=hasAccounts?arabicNumber(scope.length):personal?'لا توجد حسابات شخصية بعد':'لا توجد حسابات بعد';
 $('addLabel').textContent=hasAccounts?'إضافة حساب جديد':personal?'إضافة حسابي الأول':'إضافة الحساب الأول';
 if(setting){renderSettings();return}
 $('sectionTitle').textContent=page==='fav'?'المفضلة':personal?'حساباتي الشخصية':'الحسابات';
 const eye=$('hideNumbers'),eyeLabel=state.hide?'إظهار الأرقام':'إخفاء الأرقام';eye.replaceChildren(uiIcon(state.hide?'eyeoff':'eye'));eye.title=eyeLabel+' (النسخ يبقى متاحًا)';eye.setAttribute('aria-label',eyeLabel);eye.setAttribute('aria-pressed',String(state.hide));
 const recent=$('recent');recent.replaceChildren();const used=page==='home'?data.filter(c=>c.lastUsed).sort((a,b)=>b.lastUsed-a.lastUsed).slice(0,5):[];
 recent.hidden=!used.length;$('quick').hidden=!hasAccounts&&!used.length;
 if(used.length){const r=node(recent,'select','','filter-select');r.setAttribute('aria-label','آخر استخدام');options(r,[['','آخر استخدام'],...used.map(c=>[c.uid,c.name+' · '+c.bank])],used.find(c=>selectedGroup===c.group)?.uid||'');r.onchange=()=>{const c=used.find(x=>x.uid===r.value);if(c){page=c.personal?'personal':'home';selectedGroup=c.group;filter=0;category='الكل';q.value=''}else selectedGroup=null;render()}}
 const cf=$('categoryFilters');cf.replaceChildren();const cs=node(cf,'select','','filter-select');cs.setAttribute('aria-label','التصنيف');options(cs,[['الكل','كل التصنيفات'],...cats(),['','＋ تصنيف جديد']],category);cs.onchange=()=>{if(cs.value===''){cs.value=category;addCategory();return}category=cs.value;selectedGroup=null;render()};
 const bf=$('filters');bf.replaceChildren();const bs=node(bf,'select','','filter-select');bs.setAttribute('aria-label','البنك أو المحفظة');const customBanks=[...new Set(data.map(c=>c.bank).filter(b=>!banks.includes(b)))].sort((a,b)=>a.localeCompare(b,'ar'));options(bs,[['0','كل البنوك والمحافظ'],...banks.slice(1).map((b,i)=>[String(i+1),b]),...customBanks.map(b=>['bank:'+b,b])],String(filter));if(bs.selectedIndex<0){filter=0;bs.value='0'}bs.onchange=()=>{filter=bs.value.startsWith('bank:')?bs.value:Number(bs.value);selectedGroup=null;render()};
 const matches=scope.filter(c=>{let j=c.sa?7:banks.indexOf(c.bank);if(j<1)j=8;return (!selectedGroup||c.group===selectedGroup)&&(!filter||(typeof filter==='string'?filter==='bank:'+c.bank:filter===j))&&(category==='الكل'||c.category===category)&&[c.name,c.bank,c.num,c.phone,c.category,banks[j],international(c.phone)].some(s=>norm(s).includes(norm(q.value)))});
 let groups=new Map();for(const c of matches){if(!groups.has(c.group))groups.set(c.group,[]);groups.get(c.group).push(c)}
 let cards=$('cards');cards.replaceChildren();$('count').textContent=arabicNumber(matches.length);
 for(const arr of [...groups.values()].sort((a,b)=>Number(b.some(x=>x.favorite))-Number(a.some(x=>x.favorite)))){
 const c=arr[0],a=node(cards,'article',''),head=node(a,'div','','card-head'),identity=node(head,'div','','beneficiary');node(identity,'h3',c.name);if(c.category&&c.category!=='أخرى')node(identity,'small',c.category);
 const star=btn(head,c.favorite?'★':'☆',action(()=>commit({...state,accounts:data.map(x=>x.group===c.group?{...x,favorite:!c.favorite}:x)})),'star');star.title='المفضلة';star.setAttribute('aria-label','المفضلة');star.setAttribute('aria-pressed',String(c.favorite));if(arr.length===1)moreButton(head,c);
 for(const x of arr){
 const section=node(a,'section','','account'),row=node(section,'div','','bank-line'),bank=node(row,'div','','bank-brand');bank.append(bankLogo(x));node(bank,'span',x.bank);if(arr.length>1)moreButton(row,x);
 node(section,'div',mask(x.num),'num').dir='ltr';
 if(x.note)node(section,'p',x.note,'account-note');
 const actions=node(section,'div','','actions');btn(actions,'📋 نسخ الرقم',action(()=>copyAccount(x)),'dark');const shareButton=btn(actions,'مشاركة',action(()=>share(x)),'soft');shareButton.prepend(uiIcon('share'));
 }
 }
 if(!matches.length&&hasAccounts){const d=node(cards,'div','','empty');node(d,'h3','لا توجد نتائج مطابقة');node(d,'p','جرّب كلمة بحث أخرى أو أزل التصفية.');btn(d,'إعادة ضبط التصفية',()=>changePage(page),'soft')}
 else if(!hasAccounts&&page==='fav'){const d=node(cards,'div','','empty');node(d,'h3','لا توجد حسابات مفضلة بعد');node(d,'p','اضغط على النجمة بجانب أي حساب لسهولة الوصول إليه هنا.');btn(d,'عرض الحسابات',()=>changePage('home'),'soft')}

}
function removeAccount(c){const last=groupOf(c).length===1;modal('حذف الحساب؟','تأكيد الحذف',()=>commit({...state,accounts:data.filter(x=>x.uid!==c.uid),logs:last?state.logs.filter(l=>l.group!==c.group):state.logs,reminders:last?state.reminders.filter(r=>r.group!==c.group):state.reminders}));node(body,'p',c.name+' — '+c.bank);if(last)node(body,'p','سيُحذف أيضًا سجل التحويلات وتذكيرات هذا المستفيد وإيصالاته.');node(body,'div',mask(c.num),'num')}
function paste(){modal('استيراد من رسالة','مراجعة البيانات',()=>{const lines=t.value.split(/[\n،;]+/).map(x=>x.trim().replace(/^[-*•]+\s*/,''));const extracted={review:true};const labels={name:/^(?:اسم المستفيد|اسم صاحب الحساب|الاسم|المستفيد|اسم)\s*[:：–-]\s*(.+)$/i,bank:/^(?:اسم البنك|اسم المحفظة|البنك|المحفظة)\s*[:：–-]\s*(.+)$/i,num:/^(?:رقم الحساب|رقم المحفظة|آيبان|IBAN|الحساب)\s*[:：–-]\s*(.+)$/i,phone:/^(?:رقم الجوال|رقم الهاتف|الجوال|الهاتف|واتساب)\s*[:：–-]\s*(.+)$/i};for(const [k,re]of Object.entries(labels)){const found=[...new Set(lines.map(x=>x.match(re)?.[1]?.trim()).filter(Boolean))];if(found.length===1)extracted[k]=found[0]}edit(-1,extracted)});node(body,'p','الصق رسالة تحتوي على بيانات واضحة مثل الاسم: …، البنك: …، رقم الحساب: …، الجوال: …');const t=field(body,'نص الرسالة','textarea',{rows:6,required:true,maxLength:10000})}
async function smartLink(c){const k=crypto.getRandomValues(new Uint8Array(32)),iv=crypto.getRandomValues(new Uint8Array(12)),sk=await crypto.subtle.importKey('raw',k,'AES-GCM',false,['encrypt']);const payload={name:c.name,bank:c.bank,num:c.num,sa:c.sa,phone:c.phone};const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},sk,te.encode(JSON.stringify(payload)));return (location.protocol==='https:'?location.origin+location.pathname:'')+'#add='+[k,iv,cipher].map(enc).join('.')}
const textCard=c=>['حساباتي | '+c.name,c.bank,'رقم الحساب: '+c.num,c.phone?'الجوال: '+c.phone:''].filter(Boolean).join('\n');
function whatsapp(parent,text,phone=''){const a=node(parent,'a','فتح واتساب','sharelink');a.href='https://wa.me/'+(phone?international(phone):'')+'?text='+encodeURIComponent(text);a.target='_blank';a.rel='noopener noreferrer';return a}
function download(blob,name){const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000)}
function drawQR(content){const qr=qrcode(0,'M');qr.addData(content,'Byte');qr.make();const n=qr.getModuleCount(),scale=Math.max(4,Math.floor(480/(n+8))),canvas=document.createElement('canvas');canvas.width=canvas.height=(n+8)*scale;const ctx=canvas.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#0b1724';for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(qr.isDark(y,x))ctx.fillRect((x+4)*scale,(y+4)*scale,scale,scale);return canvas}
function pngCard(c){const canvas=document.createElement('canvas');canvas.width=1200;canvas.height=700;const x=canvas.getContext('2d'),g=x.createLinearGradient(0,0,1200,700);g.addColorStop(0,'#12615e');g.addColorStop(.55,'#0d263a');g.addColorStop(1,'#17283c');x.fillStyle=g;x.fillRect(0,0,1200,700);x.strokeStyle='#e6c27b';x.lineWidth=5;x.strokeRect(24,24,1152,652);x.strokeStyle='#d9b87355';x.lineWidth=2;for(let i=0;i<12;i++){x.beginPath();x.moveTo(0,420+i*18);x.bezierCurveTo(450,80+i*18,650,800+i*10,1200,250+i*15);x.stroke()}x.fillStyle='#e6bd72';x.fillRect(90,75,125,90);x.strokeStyle='#72532c';x.strokeRect(100,85,105,70);for(let i=1;i<3;i++){x.beginPath();x.moveTo(90,75+i*30);x.lineTo(215,75+i*30);x.stroke()}x.fillStyle='#fff';x.textAlign='right';x.direction='rtl';x.font='bold 56px sans-serif';x.fillText(c.name,1100,170,820);x.font='36px sans-serif';x.fillText(c.bank,1100,250,1000);x.fillStyle='#f6d694';x.font='31px sans-serif';x.fillText('رقم الحساب / المحفظة',1100,355);x.fillStyle='#fff';x.direction='ltr';x.textAlign='center';x.font='bold 56px monospace';x.fillText(c.num,600,445,1040);x.font='32px sans-serif';if(c.phone)x.fillText(c.phone,600,520);x.fillStyle='#f6d694';x.direction='rtl';x.font='bold 32px sans-serif';x.fillText('حساباتي',600,625);return canvas}
function downloadCanvas(c,name){c.toBlob(b=>{if(b)download(b,name)},'image/png')}
async function share(c){modal('مشاركة الحساب','');node(body,'p','الرابط والرمز والصورة تحتوي بيانات الحساب المحدد. أي شخص يحصل عليها يمكنه قراءتها.');let link=await smartLink(c);let row=node(body,'div','','row');btn(row,'نسخ الرابط',()=>copy(link));btn(row,'نسخ رسالة نصية',()=>copy(textCard(c)));whatsapp(row,textCard(c)+'\n'+link);btn(row,'رمز QR',()=>{const qr=drawQR(link);const area=$('sharePreview');area.replaceChildren(qr);btn(area,'حفظ QR',()=>downloadCanvas(qr,'hesabati-qr.png'))});btn(row,'بطاقة PNG',()=>{const pic=pngCard(c);const area=$('sharePreview');area.replaceChildren(pic);btn(area,'حفظ الصورة',()=>downloadCanvas(pic,'hesabati-card.png'))});node(body,'div','').id='sharePreview'}
function receiveModal(initial='',message=''){
 modal('استلام بطاقة من شخص آخر','عرض البطاقة',async()=>{
  if(!t.value.trim()){inlineError(t,'الصق رابط البطاقة أو نص رمز QR أولًا.');t.focus();return}
  try{await receive(t.value)}catch(e){inlineError(t,e.message);t.focus()}
 });
 form.noValidate=true;
 node(body,'p','الصق رابط مشاركة «حساباتي» الذي أرسله لك شخص آخر، أو النص الناتج عن مسح رمز QR (وليس صورة الرمز).');
 const t=guidedField(body,'رابط البطاقة أو نص الرمز','textarea',{id:'receiveLink',dir:'ltr',rows:4,maxLength:5000,required:true,spellcheck:false,value:initial});
 node(body,'p','بعد الضغط على «عرض البطاقة» ستراجع الاسم والبنك ورقم الحساب. لن تُحفظ البطاقة إلا بعد موافقتك.','form-privacy');
 if(message)inlineError(t,message);
 t.focus()
}
$('receive').onclick=()=>receiveModal();
async function check(){if(!state||!location.hash.startsWith('#add='))return;const h=location.hash;history.replaceState(null,'',location.href.split('#')[0]);try{await receive(h)}catch(e){receiveModal(h,e.message)}}
window.onhashchange=check;
function moneyFields(parent,pref={}){const amount=field(parent,'المبلغ','input',{type:'number',min:'0.01',step:'any',required:true,value:pref.amount??''});const currency=options(field(parent,'العملة','select'),['YER','SAR','USD','AED','EUR','OMR','KWD','QAR','BHD','EGP','JOD','أخرى'],pref.currency||'YER');const other=field(parent,'رمز العملة','input',{maxLength:12,value:pref.currency||''});currency.onchange=()=>{other.parentElement.hidden=currency.value!=='أخرى';other.required=currency.value==='أخرى'};if(pref.currency&&!Array.from(currency.options).some(x=>x.value===pref.currency))currency.value='أخرى';currency.onchange();return ()=>{const v=Number(amount.value),cur=currency.value==='أخرى'?safeText(other.value,12).toUpperCase():currency.value;if(!Number.isFinite(v)||v<=0||!cur)throw Error('تحقق من المبلغ والعملة.');return {amount:v,currency:cur}}}
function transfer(c){modal('تم التحويل','تأكيد وإنشاء الرسالة',async()=>{if(!done.checked)throw Error('أكد إتمام التحويل بنفسك أولًا.');const m=readMoney(),d=today(),n=safeText(note.value,500);if(log.checked)await commit({...state,logs:[...state.logs,{uid:uid(),group:c.group,date:d,...m,note:n,receipt:null}]},{close:false});modal('إشعار التحويل','');node(body,'p','راجع الرسالة ثم أرسلها بنفسك عبر واتساب.');const msg='السلام عليكم، تم تحويل مبلغ '+m.amount+' '+m.currency+' إلى حسابكم لدى '+c.bank+' بتاريخ '+d+(n?'\n'+n:'');node(body,'p',msg);whatsapp(body,msg,c.phone);btn(body,'نسخ الرسالة',()=>copy(msg))});const readMoney=moneyFields(body),note=field(body,'ملاحظة اختيارية','input',{maxLength:500});const done=checkfield('أؤكد أنني نفذت التحويل بنفسي');const log=checkfield('إضافة إلى سجل التحويلات');node(body,'p','حساباتي لا ينفّذ التحويلات ولا يتحقق من وصولها.')}
function historyModal(group){modal('سجل التحويلات — '+nameOf(group),'');let top=node(body,'div','','row');btn(top,'＋ تسجيل تحويل',()=>logEdit(group));const month=field(body,'الشهر','input',{type:'month',value:today().slice(0,7)}),area=node(body,'div','');const draw=()=>{area.replaceChildren();const items=state.logs.filter(l=>l.group===group&&(!month.value||l.date.startsWith(month.value))).sort((a,b)=>b.date.localeCompare(a.date));const total={};for(const l of items)total[l.currency]=(total[l.currency]||0)+l.amount;for(const [cur,sum]of Object.entries(total))node(area,'p','الإجمالي: '+sum.toLocaleString('en',{maximumFractionDigits:8})+' '+cur);if(!items.length)node(area,'p','لا توجد تحويلات في الفترة المختارة.');for(const l of items){const card=node(area,'div','','logitem');node(card,'strong',l.amount+' '+l.currency+' · '+l.date);if(l.note)node(card,'p',l.note);const row=node(card,'div','','row');btn(row,'تعديل',()=>logEdit(group,l));if(l.receipt)btn(row,'عرض الإيصال',()=>receiptView(l));btn(row,'حذف',()=>{modal('حذف التحويل والإيصال؟','حذف',async()=>{await commit({...state,logs:state.logs.filter(x=>x.uid!==l.uid)});historyModal(group)});node(body,'p','سيحذف هذا السجل فقط.')},'danger')}};month.onchange=draw;draw()}
function receiptView(l){modal('إيصال التحويل','');const blob=new Blob([dec(l.receipt.data)],{type:l.receipt.type}),url=URL.createObjectURL(blob),img=node(body,'img','');img.src=url;img.alt='إيصال التحويل';img.onload=()=>URL.revokeObjectURL(url);img.onerror=()=>URL.revokeObjectURL(url);btn(body,'حفظ الإيصال',()=>download(blob,'receipt.'+({'image/jpeg':'jpg','image/png':'png','image/webp':'webp'}[l.receipt.type])));btn(body,'العودة للسجل',()=>historyModal(l.group))}
async function readReceipt(file){if(!file)return null;if(!['image/png','image/jpeg','image/webp'].includes(file.type)||file.size>3000000)throw Error('اختر صورة PNG أو JPG أو WebP حتى 3 ميجابايت.');return {type:file.type,data:enc(await file.arrayBuffer())}}
function logEdit(group,old=null){modal(old?'تعديل التحويل':'تسجيل تحويل','حفظ',async()=>{const m=readMoney(),d=date.value;if(!d)throw Error('أدخل التاريخ');let receipt=upload.files[0]?await readReceipt(upload.files[0]):remove?.checked?null:old?.receipt||null;let item={uid:old?.uid||uid(),group,date:d,...m,note:safeText(note.value,500),receipt};await commit({...state,logs:[...state.logs.filter(x=>x.uid!==item.uid),item]});historyModal(group)});const readMoney=moneyFields(body,old||{}),date=field(body,'التاريخ','input',{type:'date',required:true,value:old?.date||today()}),note=field(body,'الملاحظة','textarea',{rows:2,maxLength:500,value:old?.note||''}),upload=field(body,'صورة الإيصال (اختياري، حتى 3 MB)','input',{type:'file',accept:'image/png,image/jpeg,image/webp'}),remove=old?.receipt?checkfield('إزالة الإيصال القديم'):null}
function reminderEdit(group,old=null){modal(old?'تعديل تذكير':'تذكير دفع','حفظ',async()=>{const m=readMoney();if(!date.value)throw Error('أدخل تاريخ الاستحقاق');const r={uid:old?.uid||uid(),group,...m,date:date.value,repeat:repeat.value,paid:paid.checked,note:safeText(note.value,180)};await commit({...state,reminders:[...state.reminders.filter(x=>x.uid!==r.uid),r]})});const readMoney=moneyFields(body,old||{}),date=field(body,'تاريخ الاستحقاق','input',{type:'date',required:true,value:old?.date||today()}),repeat=options(field(body,'التكرار','select'),[['none','مرة واحدة'],['weekly','أسبوعي'],['monthly','شهري'],['yearly','سنوي']],old?.repeat||'none'),note=field(body,'الملاحظة','input',{maxLength:180,value:old?.note||''}),paid=checkfield('مدفوع',old?.paid)}
function nextDue(r){const [y,m,d]=r.date.split('-').map(Number),dt=new Date(Date.UTC(y,m-1,d));if(r.repeat==='weekly')dt.setUTCDate(dt.getUTCDate()+7);else if(r.repeat==='monthly'||r.repeat==='yearly'){const shift=r.repeat==='monthly'?1:12;dt.setUTCDate(1);dt.setUTCMonth(dt.getUTCMonth()+shift);const end=new Date(Date.UTC(dt.getUTCFullYear(),dt.getUTCMonth()+1,0)).getUTCDate();dt.setUTCDate(Math.min(d,end))}return dt.toISOString().slice(0,10)}
const icsEscape=s=>String(s).replace(/\\/g,'\\\\').replace(/\r?\n/g,'\\n').replace(/,/g,'\\,').replace(/;/g,'\\;');
function calendar(r){const freq={weekly:'WEEKLY',monthly:'MONTHLY',yearly:'YEARLY'}[r.repeat],lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//HESABATI//V2//AR','BEGIN:VEVENT','UID:'+r.uid+'@hesabati','DTSTAMP:'+new Date().toISOString().replace(/[-:]|\.\d{3}/g,''),'DTSTART;VALUE=DATE:'+r.date.replaceAll('-',''),'SUMMARY:'+icsEscape('دفع '+nameOf(r.group)+' — '+r.amount+' '+r.currency),'DESCRIPTION:'+icsEscape(r.note||'تذكير دفع')];if(freq)lines.push('RRULE:FREQ='+freq);lines.push('END:VEVENT','END:VCALENDAR','');download(new Blob([lines.join('\r\n')],{type:'text/calendar;charset=utf-8'}),'hesabati-reminder.ics')}
function renderSettings(){const sec=$('security');sec.replaceChildren();node(sec,'h3','الخصوصية والقفل');node(sec,'p',sessionKey?'القفل مفعل — الحسابات والسجلات والإيصالات مشفرة على جهازك بكلمة مرور التطبيق.':'القفل غير مفعل — البيانات المخزنة غير مشفرة. يمكنك تفعيل القفل لتشفيرها بكلمة مرور.');
 node(sec,'p','إخفاء الأرقام: يخفي أرقام الحسابات والجوال على الشاشة فقط، مع بقاء النسخ متاحًا. لا يشفّر البيانات.');
 node(sec,'p','تُحفظ البيانات في متصفحك على هذا الجهاز دون رفعها تلقائيًا لأي خدمة. قد تفقدها عند مسح بيانات المتصفح؛ احفظ نسخة احتياطية. لا تحفظ كلمات المرور المصرفية أو رموز التحقق.');const row=node(sec,'div','','row');if(sessionKey){btn(row,'قفل الآن',()=>hideApp());btn(row,'تغيير كلمة المرور',()=>passwordSettings('change'));btn(row,'تعطيل القفل',()=>passwordSettings('disable'));const auto=options(field(sec,'القفل التلقائي بعد عدم النشاط','select'),[['1','دقيقة'],['5','5 دقائق'],['15','15 دقيقة'],['30','30 دقيقة']],String(state.auto));auto.onchange=action(()=>commit({...state,auto:Number(auto.value)},{close:false}))}else btn(row,'تفعيل القفل',()=>passwordSettings('enable'));node(sec,'p','نسيان كلمة المرور قد يمنع استعادة البيانات. احفظ نسخة احتياطية آمنة. القفل لا يضمن إزالة آثار قديمة من وسائط التخزين.');
 if(localStorage.getItem(key)!==null)btn(sec,'دمج بيانات النسخة القديمة',action(()=>{const l=legacy();mergeBackup(l.value,()=>clearLegacy(l.existing))}));
 const rs=$('reminders');rs.replaceChildren();node(rs,'h3','تذكيرات المدفوعات');if(data.some(c=>!c.personal))btn(rs,'＋ تذكير جديد',()=>{modal('اختيار المستفيد','متابعة',()=>reminderEdit(s.value));const groups=[...new Set(data.filter(c=>!c.personal).map(c=>c.group))];const s=options(field(body,'المستفيد','select'),groups.map(g=>[g,nameOf(g)]))});if(!state.reminders.length)node(rs,'p','لا توجد تذكيرات. يمكنك إضافة موعد إلى تقويم الهاتف.');
 for(const r of [...state.reminders].sort((a,b)=>a.date.localeCompare(b.date))){const a=node(rs,'div','','logitem');node(a,'strong',nameOf(r.group)+' · '+r.amount+' '+r.currency);node(a,'p',r.date+' · '+(r.paid?'مدفوع':r.date<today()?'متأخر':'غير مدفوع')+(r.repeat!=='none'?' · متكرر':''));if(r.note)node(a,'p',r.note);const controls=node(a,'div','','row');btn(controls,r.paid?'إلغاء السداد':'تم السداد',()=>{if(!r.paid&&r.repeat!=='none'){modal('تأكيد السداد','حفظ',()=>{let next=state.reminders.map(x=>x.uid===r.uid?{...x,paid:true}:x);if(schedule.checked)next.push({...r,uid:uid(),paid:false,date:nextDue(r)});return commit({...state,reminders:next})});const schedule=checkfield('إنشاء الاستحقاق التالي تلقائيًا',true)}else action(()=>commit({...state,reminders:state.reminders.map(x=>x.uid===r.uid?{...x,paid:!x.paid}:x)}))()});btn(controls,'التقويم',()=>calendar(r));btn(controls,'تعديل',()=>reminderEdit(r.group,r));btn(controls,'حذف',()=>{modal('حذف التذكير؟','حذف',()=>commit({...state,reminders:state.reminders.filter(x=>x.uid!==r.uid)}));node(body,'p',nameOf(r.group))},'danger')}
 btn(sec,'تحديث التطبيق',action(refreshApp));
 if(installPrompt)btn(sec,'تثبيت التطبيق',action(async()=>{await installPrompt.prompt();installPrompt=null;renderSettings()}));else node(sec,'p','للتثبيت استخدم «إضافة إلى الشاشة الرئيسية» أو «تثبيت التطبيق» من قائمة المتصفح.');
}
function passwordSettings(mode){const labels={enable:'تفعيل قفل التطبيق',change:'تغيير كلمة المرور',disable:'تعطيل القفل'};modal(labels[mode],mode==='disable'?'تعطيل القفل':'حفظ كلمة المرور',async()=>{if(mode!=='enable'){try{await openSeal(record.payload,old.value)}catch{throw Error('كلمة المرور الحالية غير صحيحة.')}}if(mode==='disable'){await commit({...state},{encrypted:false,k:null,salt:null});return}if(pass.value.length<10||pass.value!==confirmPass.value)throw Error('كلمة مرور من 10 أحرف على الأقل وتأكيد مطابق.');if(localStorage.getItem(key)!==null)throw Error('ادمج بيانات النسخة القديمة أولًا من الإعدادات.');const salt=crypto.getRandomValues(new Uint8Array(16)),k=await derive(pass.value,salt);await commit({...state},{encrypted:true,k,salt})});node(body,'p','نسيان كلمة المرور قد يمنع فتح البيانات. لا توجد خدمة لاستعادة كلمة المرور.');const old=mode==='enable'?null:field(body,'كلمة المرور الحالية','input',{type:'password',autocomplete:'current-password',required:true});const pass=mode==='disable'?null:field(body,'كلمة المرور الجديدة','input',{type:'password',autocomplete:'new-password',required:true,minLength:10,maxLength:256});const confirmPass=mode==='disable'?null:field(body,'تأكيد كلمة المرور','input',{type:'password',autocomplete:'new-password',required:true,minLength:10,maxLength:256})}
function mergeBackup(input,after){const incoming=normalizeState(input),existing=new Map(data.map(c=>[id(c),c])),groupMap=new Map(),fresh=[];for(const c of incoming.accounts){const match=existing.get(id(c));if(match){const old=groupMap.get(c.group);if(old&&old!==match.group)throw Error('تتعارض مجموعات في النسخة مع حسابات موجودة. لم تتغير البيانات.');groupMap.set(c.group,match.group)}}for(const c of incoming.accounts){if(!groupMap.has(c.group))groupMap.set(c.group,uid());if(existing.has(id(c)))continue;const x={...c,uid:uid(),group:groupMap.get(c.group)};existing.set(id(c),x);fresh.push(x)}const logs=state.logs.slice(),reminders=state.reminders.slice();for(const l of incoming.logs){const group=groupMap.get(l.group);if(group&&!logs.some(x=>x.uid===l.uid))logs.push({...l,group})}for(const r of incoming.reminders){const group=groupMap.get(r.group);if(group&&!reminders.some(x=>x.uid===r.uid))reminders.push({...r,group})}const next={...state,accounts:[...fresh,...data],logs,reminders,categories:[...new Set([...state.categories,...incoming.categories])]};modal('مراجعة استيراد النسخة','دمج البيانات',async()=>{await commit(next);after?.();render()});node(body,'p',fresh.length+' حسابات جديدة · '+(incoming.accounts.length-fresh.length)+' مكررة لن تُستبدل');node(body,'p',(logs.length-state.logs.length)+' تحويلات جديدة · '+(reminders.length-state.reminders.length)+' تذكيرات جديدة.')}
$('exp').onclick=()=>{modal('تصدير نسخة عادية','تنزيل',()=>{download(new Blob([JSON.stringify(state)],{type:'application/json'}),'hesabati-v2-'+today()+'.json');box.close()});node(body,'p','النسخة غير مشفرة وقد تحتوي حساباتك وإيصالاتك. احفظها في مكان خاص.')};
$('encExp').onclick=()=>{modal('نسخة احتياطية مشفرة','تشفير وتنزيل',async()=>{if(p.value.length<10||p.value!==p2.value)throw Error('استخدم كلمة مرور قوية من 10 أحرف على الأقل وأكدها.');const salt=crypto.getRandomValues(new Uint8Array(16)),k=await derive(p.value,salt);const sealed=await seal(state,k,salt);download(new Blob([JSON.stringify(sealed)],{type:'application/json'}),'hesabati-encrypted-'+today()+'.json');box.close()});node(body,'p','احفظ كلمة مرور النسخة؛ لا يمكن استعادتها إذا نسيتها.');const p=field(body,'كلمة مرور النسخة','input',{type:'password',required:true,minLength:10}),p2=field(body,'تأكيد كلمة المرور','input',{type:'password',required:true,minLength:10})};
$('imp').onclick=()=>$('file').click();$('file').onchange=async e=>{const f=e.target.files[0];e.target.value='';if(!f)return;try{if(f.size>100000000)throw Error('النسخة أكبر من 100 MB.');const obj=JSON.parse(await f.text());if(obj?.format?.startsWith('hesabati-encrypted-')){modal('فتح النسخة المشفرة','مراجعة النسخة',async()=>{let result;try{result=await openSeal(obj,p.value)}catch{throw Error('تعذر فتح النسخة. تحقق من كلمة المرور والملف.')}mergeBackup(result.value)});const p=field(body,'كلمة مرور النسخة','input',{type:'password',required:true})}else mergeBackup(obj)}catch(e){say(e.message||'ملف غير صالح. لم تتغير بياناتك.')}};
$('add').onclick=()=>scopeAccounts().length?addMenu():edit();$('hideNumbers').onclick=action(()=>commit({...state,hide:!state.hide},{close:false,notice:''}));q.oninput=()=>{selectedGroup=null;render()};$('bottom').querySelectorAll('button').forEach(b=>b.onclick=()=>changePage(b.dataset.page));
let installPrompt=null;window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();installPrompt=e;if(state&&page==='settings')renderSettings()});window.addEventListener('appinstalled',()=>{installPrompt=null;if(state&&page==='settings')renderSettings()});
let updateRegistration=null,lastUpdateCheck=0;
function showUpdate(){ $('appUpdate').hidden=false; }
async function refreshApp(){
 if(busy||box.open)throw Error('أنهِ العملية الحالية أولًا ثم حدّث التطبيق.');
 if(!navigator.onLine){say('اتصل بالإنترنت للتحقق من التحديث.');return}
 if(updateRegistration){try{await updateRegistration.update()}catch{}}
 location.reload();
}
$('appUpdate').onclick=action(refreshApp);
if('serviceWorker'in navigator&&window.isSecureContext){
 let hadController=!!navigator.serviceWorker.controller;
 navigator.serviceWorker.addEventListener('controllerchange',()=>{if(hadController)showUpdate();hadController=true});
 async function checkUpdate(){if(!updateRegistration||!navigator.onLine||Date.now()-lastUpdateCheck<60000)return;lastUpdateCheck=Date.now();try{await updateRegistration.update()}catch{}}
 window.addEventListener('load',async()=>{
  try{updateRegistration=await navigator.serviceWorker.register('./sw.js',{updateViaCache:'none'});
   if(updateRegistration.waiting)updateRegistration.waiting.postMessage({type:'HESABATI_ACTIVATE'});
   updateRegistration.addEventListener('updatefound',()=>{const worker=updateRegistration.installing;worker?.addEventListener('statechange',()=>{if(worker.state==='installed'&&navigator.serviceWorker.controller)worker.postMessage({type:'HESABATI_ACTIVATE'})})});
   checkUpdate();
  }catch{if(state)$('warning').textContent='لم يكتمل إعداد العمل دون إنترنت.'}
 });
 document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')checkUpdate()});
 window.addEventListener('online',checkUpdate);
}
box.addEventListener('close',()=>{if(!box.open)body.querySelectorAll('input[type=password]').forEach(x=>x.value='')});
init();
