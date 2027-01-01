
(function(){
'use strict';
const KEY='lww_state_v1';
const coreDefaults={v:3,playerName:'同学',flags:{},materials:[],materialNames:{},clues:[],sides:[],sideNames:{},evidence:[],visited:[],lastPage:null,bookmarks:[],notes:'',readThreads:[],snapshots:[],records:[],recordNames:{},recordFacts:{},reviews:[],reviewOrder:[],boxKeys:{},boxEnc:{},calibrated:false,recordMode:'merge',draft:{x:'',y:'',door:'',mode:'merge'},doorTarget:null};
let state=load();
function load(){try{const raw=localStorage.getItem(KEY);if(!raw)return structuredClone(coreDefaults);const s=Object.assign(structuredClone(coreDefaults),JSON.parse(raw));if(!Array.isArray(s.records))s.records=Array.isArray(s.endings)?s.endings:[];if(typeof s.recordMode!=='string')s.recordMode=s.endingMode||s.recordMode||'merge';delete s.endings;delete s.endingMode;for(const k of ['flags','materialNames','sideNames','recordNames','recordFacts','boxKeys','boxEnc','draft'])if(!s[k]||typeof s[k]!=='object'||Array.isArray(s[k]))s[k]=structuredClone(coreDefaults[k]);for(const k of ['materials','clues','sides','evidence','visited','bookmarks','readThreads','snapshots','records','reviews','reviewOrder'])if(!Array.isArray(s[k]))s[k]=structuredClone(coreDefaults[k]);return s;}catch(e){return structuredClone(coreDefaults);}}
function save(){try{localStorage.setItem(KEY,JSON.stringify(state));}catch(e){}}
function addUnique(arr,v){if(arr&&!arr.includes(v))arr.push(v);}
function toast(msg){const t=document.getElementById('toast');if(!t)return;t.textContent=msg;t.classList.remove('hidden');clearTimeout(window.__toastTimer);window.__toastTimer=setTimeout(()=>t.classList.add('hidden'),2600);}
function esc(s){const d=document.createElement('div');d.textContent=s==null?'':String(s);return d.innerHTML;}
function cleanKey(s){return String(s||'').replace(/[\s\-]+/g,'').toUpperCase();}
function currentRouteKey(){return document.body.dataset.route||'';}
function fromDirOfPath(p){return p.slice(0,p.lastIndexOf('/')+1);}
function makeRelative(from,to){const f=from.split('/').filter(Boolean),t=to.split('/').filter(Boolean);let i=0;while(i<f.length&&i<t.length&&f[i]===t[i])i++;let out='';for(let j=i;j<f.length;j++)out+='../';out+=t.slice(i).join('/');return out?(out.endsWith('/')?out:out+'/'):'./';}
function relToRoute(route){
  const here=location.pathname.endsWith('/')?location.pathname:location.pathname.replace(/[^/]*$/,'');
  const segs=['wall/','bbs/','hq/','model/','course/','intranet/','desk/','search/','photo/','mapping/','news/','archive/','info/','www/','xxgk/','chxy/','jjc/','bwc/','sbc/','alumni/','ghj/','qxt/'];
  let idx=0;for(const s of segs){const i=here.indexOf('/'+s);if(i>=0){idx=i+1;break;}}
  const root=here.slice(0,idx);
  return makeRelative(fromDirOfPath(here),root+route);
}
function relFromRoot(route){return relToRoute(route);}
function routeRootPrefix(){const n=(document.body.dataset.route||'').split('/').filter(Boolean).length;return n?Array(n+1).join('../'):'./';}
function cleanText(s){return String(s||'').replace(/[\s\-]+/g,'').toUpperCase();}

// Track visit and local page state (never auto-grant materials on page open)
(function initMeta(){
  document.querySelectorAll('a[href]').forEach(a=>{
    a.addEventListener('click',()=>{
      const h=a.getAttribute('href')||'';
      const m=h.match(/(?:bbs\/)thread\/([^/]+)\//)||h.match(/bbs\/2016\/thread\/([^/]+)\//);
      if(m){addUnique(state.readThreads,m[1]);save();}
    });
  });
  const r=currentRouteKey();
  const b=document.body;
  if(b.dataset.setFlag)state.flags[b.dataset.setFlag]=true;
  const prev=state.visited&&state.visited[0];
  if(prev && prev.route!==r){state.lastPage={route:prev.route,title:prev.title,href:prev.href};}
  const hrefNow=location.pathname+(location.search||'');
  state.visited=state.visited.filter(x=>x.route!==r);
  state.visited.unshift({route:r,title:document.title,href:hrefNow,time:new Date().toISOString()});
  if(state.visited.length>60)state.visited.length=60;
  save();
})();

// AES-GCM decryption
async function decryptPayload(b64,keyText){
  if(!window.crypto||!crypto.subtle)throw new Error('无法完成校验');
  const base=cleanKey(keyText);const cand=[base];
  if(/^\d+(?:\.\d+)?$/.test(base)){const n=Number(base);cand.push(n.toFixed(2));cand.push(String(n));}
  const bin=atob(b64);const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
  const nonce=bytes.slice(0,12),ct=bytes.slice(12);
  let lastErr=null;
  for(const candKey of [...new Set(cand)]){try{
    const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(candKey));
    const ck=await crypto.subtle.importKey('raw',digest,{name:'AES-GCM'},false,['decrypt']);
    const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:nonce},ck,ct);
    return new TextDecoder().decode(plain);
  }catch(err){lastErr=err;}}
  throw lastErr||new Error('无法完成校验');
}

function applyGrantMeta(el,id){
  if(el.dataset.grantName)state.materialNames[id]=el.dataset.grantName;
  if(el.dataset.sideName)state.sideNames[id]=el.dataset.sideName;
  if(el.dataset.grantFact||el.dataset.grantSource){state.recordFacts[id]={fact:el.dataset.grantFact||'',source:el.dataset.grantSource||''};}
}
async function storeGateSuccess(box,keyText,b64){
  const bid=box.dataset.protectedBox;
  state.boxKeys[bid]=keyText;state.boxEnc=state.boxEnc||{};state.boxEnc[bid]=b64;
  const u=box.dataset.unlockOnOpen;if(u)state.flags[u]=true;
  const g=box.dataset.grantOnOpen;if(g){addUnique(state.materials,g);applyGrantMeta(box,g);}
  const c=box.dataset.clueOnOpen;if(c)addUnique(state.clues,c);
  save();
  const target=box.dataset.resultRoute;
  if(target){location.href=target;return true;}
  toast('核验通过');refreshDynamicUI();return true;
}
async function restoreResultBoxes(){
  const boxes=[...document.querySelectorAll('[data-result-box]')];
  for(const el of boxes){
    const bid=el.dataset.resultBox;const locked=el.querySelector('[data-result-locked]');const loading=el.querySelector('[data-result-loading]');const content=el.querySelector('[data-result-content]');
    let ok=false;
    if(state.boxKeys[bid]){try{const plain=(await decryptPayload(el.dataset.encrypted,'BOX:'+bid)).replace(/@ROOT@/g,routeRootPrefix());content.innerHTML=plain;content.classList.remove('hidden');if(locked)locked.classList.add('hidden');ok=true;bindDynamic(content);}catch(e){}}
    if(loading)loading.classList.add('hidden');
    if(!ok){if(locked)locked.classList.remove('hidden');if(content)content.innerHTML='';}
  }
}
function initGateResume(){
  document.querySelectorAll('[data-protected-box]').forEach(box=>{
    const bid=box.dataset.protectedBox;const target=box.dataset.resultRoute;const host=box.querySelector('[data-gate-known]');
    if(host&&target&&state.boxKeys[bid]){host.innerHTML='<div class="notice ok"><b>本机已通过该资料包核验。</b> <a href="'+esc(target)+'">前往已解锁资料页 →</a></div>';}
  });
}
const RECEIPT_ROUTES={'zhijian':'model/records/20261017-0108/','waichang':'model/records/20261017-0139/','weitijiao':'model/records/20261017-0142/'};
function filterReceiptLinks(root){
  const map={'20261017-0108':'zhijian','20261017-0139':'waichang','20261017-0142':'weitijiao'};
  root.querySelectorAll('a[href]').forEach(a=>{const h=a.getAttribute('href')||'';for(const code in map){const key=map[code];if(h.indexOf(code)>=0&&!state.records.includes(key)){a.remove();break;}}});
}
async function initRecordReceipts(){
  const boxes=[...document.querySelectorAll('[data-record-receipt]')];
  for(const el of boxes){
    const key=el.dataset.recordReceipt;const content=el.querySelector('[data-record-content]');const locked=el.querySelector('[data-record-locked]');
    if(!content||!locked)continue;
    let ok=false;
    if(state.records.includes(key)){
      try{const plain=(await decryptPayload(el.dataset.encrypted,'RECORD:'+key)).replace(/@ROOT@/g,routeRootPrefix());content.innerHTML=plain;content.classList.remove('hidden');locked.classList.add('hidden');filterReceiptLinks(content);bindDynamic(content);ok=true;if(!state.recordNames[key]){state.recordNames[key]=document.title.split(' - ')[0];save();}}catch(e){}
    }
    if(!ok){content.innerHTML='';content.classList.add('hidden');locked.classList.remove('hidden');}
  }
  refreshDynamicUI();
}
async function initReviewResult(){
  const el=document.querySelector('[data-review-record]');if(!el)return;
  const locked=el.querySelector('[data-review-locked]');const content=el.querySelector('[data-review-content]');
  let ok=false;
  if(state.reviews.includes('review-20161016')){try{const plain=(await decryptPayload(el.dataset.encrypted,'REVIEW:review-20161016')).replace(/@ROOT@/g,routeRootPrefix());content.innerHTML=plain;content.classList.remove('hidden');locked.classList.add('hidden');bindDynamic(content);ok=true;}catch(e){}}
  if(!ok){content.innerHTML='';content.classList.add('hidden');locked.classList.remove('hidden');}
}

// Generic form handlers
document.addEventListener('submit',async e=>{
  const gf=e.target.closest('[data-gate]');
  if(gf){e.preventDefault();const box=gf.closest('[data-protected-box]');const res=gf.querySelector('.puzzle-result');let key='';
    if(gf.dataset.gateType==='triple'){const vals=[0,1,2].map(i=>(gf.querySelector('[name="t'+i+'"]')||{}).value||'');key=vals.map(v=>v.replace(/[\s%]+/g,'')).join('|');}
    else key=gf.querySelector('[name="answer"]').value;
    const b64=gf.dataset.encrypted;
    try{await decryptPayload(b64,key);await storeGateSuccess(box,key,b64);}catch(err){if(res){res.textContent='校验未通过，请重试。';res.className='puzzle-result err';}toast('校验未通过');}
    return;
  }
  const of=e.target.closest('[data-order-form]');
  if(of){e.preventDefault();const vals=[...of.querySelectorAll('select')].map(s=>s.value).join(',');const ok=vals===of.dataset.answer;const res=of.querySelector('.puzzle-result');
    if(ok){if(of.dataset.unlock)state.flags[of.dataset.unlock]=true;if(of.dataset.grant){addUnique(state.materials,of.dataset.grant);applyGrantMeta(of,of.dataset.grant);}save();refreshDynamicUI();const target=of.dataset.resultRoute;if(target){if(res){res.textContent='核对通过，正在前往核对结果页……';res.className='puzzle-result ok';}location.href=target;}else{if(res){res.textContent='已记录。';res.className='puzzle-result ok';}toast('已记录');}}
    else{if(res){res.textContent='校验未通过，请重试。';res.className='puzzle-result err';}}
  }
});
// Hash-verified puzzle forms (no plaintext answers in DOM)
function fnvHashClean(s){const raw=new TextEncoder().encode(String(s||'').replace(/[\s\-]+/g,'').toUpperCase());let x=2166136261;for(const b of raw){x^=b;x=Math.imul(x,16777619)>>>0;}return ('00000000'+x.toString(16)).slice(-8);}
document.addEventListener('submit',e=>{
  const pf=e.target.closest('[data-puzzle]');if(!pf)return;e.preventDefault();
  const inp=pf.querySelector('[name="answer"]');const res=pf.querySelector('.puzzle-result');
  const ok=fnvHashClean(inp.value)===pf.dataset.hash;
  if(ok){
    if(pf.dataset.unlock)state.flags[pf.dataset.unlock]=true;
    if(pf.dataset.grant){addUnique(state.materials,pf.dataset.grant);applyGrantMeta(pf,pf.dataset.grant);}
    if(pf.dataset.clue)addUnique(state.clues,pf.dataset.clue);
    save();refreshDynamicUI();
    const target=pf.dataset.resultRoute;
    if(target){if(res){res.textContent='核对通过，正在前往核对结果页……';res.className='puzzle-result ok';}location.href=target;}
    else{if(res){res.textContent=res.dataset.success||'已记录。';res.className='puzzle-result ok';}}
  }else{if(res){res.textContent='校验未通过，请重试。';res.className='puzzle-result err';}}
});

document.addEventListener('click',async e=>{
  const fixed=e.target.closest('[data-fixed-gate]');
  if(fixed){const req=fixed.dataset.requireFlag;const res=fixed.parentElement.querySelector('.puzzle-result');if(req&&!state.flags[req]){if(res){res.textContent='当前无法执行此操作。';res.className='puzzle-result err';}return;}const box=fixed.closest('[data-protected-box]');const fk='SESSION:'+req;try{await decryptPayload(fixed.dataset.encrypted,fk);await storeGateSuccess(box,fk,fixed.dataset.encrypted);}catch(err){if(res){res.textContent='操作未完成，请重试。';res.className='puzzle-result err';}}return;}
  const reviewForm=e.target.closest('[data-review-submit]');
  if(reviewForm){const form=reviewForm.closest('[data-review-form]');const vals=[...form.querySelectorAll('select')].map(s=>s.value).join(',');const res=form.querySelector('.puzzle-result');if(vals===form.dataset.answer){state.flags.review1016=true;state.reviews=state.reviews||[];addUnique(state.reviews,'review-20161016');state.reviewOrder=vals.split(',');save();if(res){res.textContent='核对通过，正在生成复核纪要……';res.className='puzzle-result ok';}location.href=form.dataset.resultRoute;}else if(res){res.textContent='校验未通过，请重试。';res.className='puzzle-result err';}return;}
  const btn=e.target.closest('button[data-set-flag],button[data-side],button[data-grant],button[data-action],button[data-go-record]');if(!btn||btn===document.body||btn===document.documentElement)return;
  const act=btn.dataset.action;
  if(act==='bookmark'){toggleBookmark();return;}
  if(act==='open-bookmarks'){renderBmPanel();document.getElementById('bm-panel').classList.toggle('bm-hidden');return;}
  if(act==='close-bm'){document.getElementById('bm-panel').classList.add('bm-hidden');return;}
  if(act==='bm-tab'){renderBmTab(btn.dataset.tab);return;}
  if(act==='close-modal'){document.querySelectorAll('.modal-backdrop').forEach(m=>m.classList.add('hidden'));return;}
  if(act==='clear-local'){document.getElementById('generic-modal-body').innerHTML='<h3>清理本机查档缓存</h3><p>将清空这台设备上保存的全部核对记录、核查资料、补充资料、回执、草稿、书签与搜索历史，且无法恢复。</p><p class="muted">确定要清理吗？</p><button class="btn danger" data-action="confirm-clear-local">确认清理本机缓存</button> <button class="btn" data-action="close-modal">取消</button>';document.getElementById('generic-modal').classList.remove('hidden');return;}
  if(act==='confirm-clear-local'){try{localStorage.removeItem(KEY);localStorage.removeItem('lww_recent_q');}catch(err){}state=structuredClone(coreDefaults);save();location.href=relToRoute('desk/');return;}
  if(act==='go-last'){const lp=state.lastPage;if(lp&&lp.route!==currentRouteKey()){location.href=relToRoute(lp.route);}else{toast('本机暂无上次停留页面');}return;}
  if(act==='submit-default'){
    const cb=document.getElementById('confirm-default');
    if(!cb||!cb.checked){toast('请先勾选确认项');return;}
    document.getElementById('generic-modal-body').innerHTML='<h3>再次确认最终提交</h3><p>系统将默认五层模板写入正式实训成果库，覆盖当前未导出的局部缓存。</p><p class="muted">提交前会保留一个本地记录。</p><button class="btn danger" data-action="confirm-default-submit" data-target="'+esc(btn.dataset.target)+'">确认最终提交</button><button class="btn" data-action="close-modal">取消</button>';
    document.getElementById('generic-modal').classList.remove('hidden');return;
  }
  if(act==='confirm-default-submit'){pushSnapshot('默认模板提交前');addUnique(state.records,'zhijian');state.recordNames.zhijian='默认成果提交回执';save();location.href=btn.dataset.target;return;}
  if(act==='preview-door'){handlePreviewDoor();return;}
  if(act==='push-door'){handlePushDoor(btn);return;}
  if(act==='restore-snapshot'){restoreSnapshot();return;}
  if(act==='export-save'){exportSave();return;}
  if(act==='reset-camera'){initModelCanvas(true);return;}
  if(btn.dataset.setFlag||btn.dataset.side||btn.dataset.grant||btn.dataset.goRecord){
    const req=btn.dataset.requireFlag,res=btn.parentElement.querySelector('.action-result');
    if(req&&!state.flags[req]){if(res){res.textContent='当前无法执行此操作。';res.className='puzzle-result err';}toast('当前无法执行此操作');return;}
    if(btn.dataset.setFlag)state.flags[btn.dataset.setFlag]=true;
    if(btn.dataset.side){addUnique(state.sides,btn.dataset.side);applyGrantMeta(btn,btn.dataset.side);}
    if(btn.dataset.grant){addUnique(state.materials,btn.dataset.grant);applyGrantMeta(btn,btn.dataset.grant);}
    if(btn.dataset.clue)addUnique(state.clues,btn.dataset.clue);
    if(btn.dataset.evidence)addUnique(state.evidence,btn.dataset.evidence);
    save();refreshDynamicUI();
    if(btn.dataset.goRecord){location.href=btn.dataset.goRecord;return;}
    if(res){res.textContent='已记录。';res.className='puzzle-result ok';}
    btn.textContent=btn.dataset.doneLabel||btn.textContent;btn.classList.add('green');toast('已记录');
  }
});

document.addEventListener('change',e=>{
  if(e.target.matches('#coord-x,#coord-y,#door-object')){state.draft=state.draft||{};if(document.getElementById('coord-x'))state.draft.x=document.getElementById('coord-x').value;if(document.getElementById('coord-y'))state.draft.y=document.getElementById('coord-y').value;if(document.getElementById('door-object'))state.draft.door=document.getElementById('door-object').value;save();drawMapCanvas();}
  if(e.target.matches('#record-mode')){state.recordMode=e.target.value;state.draft=state.draft||{};state.draft.mode=e.target.value;save();}
});
document.addEventListener('input',e=>{if(e.target.matches('#coord-x,#coord-y')){state.draft=state.draft||{};if(document.getElementById('coord-x'))state.draft.x=document.getElementById('coord-x').value;if(document.getElementById('coord-y'))state.draft.y=document.getElementById('coord-y').value;save();drawMapCanvas();}});
let lbList=[],lbIdx=0,lbLastFocus=null;
document.addEventListener('click',e=>{const im=e.target.closest('img.zoomable');if(im){openLightbox(im);}});
function openLightbox(im){lbLastFocus=document.activeElement;lbList=Array.from(document.querySelectorAll('img.zoomable')).filter(x=>x.offsetParent!==null);lbIdx=Math.max(0,lbList.indexOf(im));showLightbox();document.getElementById('lightbox-modal').classList.remove('hidden');const cb=document.querySelector('#lightbox-modal .modal-close');if(cb)cb.focus();}
function showLightbox(){const im=lbList[lbIdx];if(!im)return;document.getElementById('lightbox-img').src=im.src;document.getElementById('lightbox-img').alt=im.alt||'';const cap=im.closest('figure')?.querySelector('figcaption')?.textContent||im.nextElementSibling?.textContent||im.alt||'';document.getElementById('lightbox-caption').textContent=cap;const multi=lbList.length>1;document.querySelectorAll('.lightbox-nav').forEach(b=>{b.hidden=!multi;});}
function stepLightbox(d){if(!lbList.length)return;lbIdx=(lbIdx+d+lbList.length)%lbList.length;showLightbox();}

function canPersonal(){const mats=['A','B','C','D','E','F'].every(x=>state.materials.includes(x));const sides=['annex1','annex2','annex3'].every(x=>state.sides.includes(x));return mats&&sides;}
function canEnterCore(){return !!(state.flags.structure&&state.flags.wall&&state.flags.q0);}

function handlePreviewDoor(){
  const obj=document.getElementById('door-object')?.value;const x=Number(document.getElementById('coord-x')?.value);const y=Number(document.getElementById('coord-y')?.value);
  const mode=document.getElementById('record-mode')?.value||'merge';state.recordMode=mode;
  const out=document.getElementById('align-result');if(!out)return;
  const ok=canEnterCore()&&state.flags.insideVisited&&obj==='DOOR-W-01'&&x===730&&y===690;
  if(!ok){state.calibrated=false;out.innerHTML='<div class="notice warn">落位校验未通过。</div>';drawMapCanvas(true);refreshDynamicUI();return;}
  state.calibrated=true;state.doorTarget={x:x,y:y,obj:obj};save();refreshDynamicUI();
  location.href='checked/';
}
function handlePushDoor(btn){
  if(!state.calibrated){toast('门位置尚未标定完成');return;}
  document.getElementById('generic-modal-body').innerHTML='<h3>推门确认</h3><p>苗圃标定接口已记录。推开后，白楼门厅将连到苗圃旧西门内通道。</p><p class="muted">确认去推这扇门吗？</p><button class="btn primary" data-action="confirm-push-door" data-target-default="'+esc(btn.dataset.targetDefault)+'" data-target-personal="'+esc(btn.dataset.targetPersonal)+'">推门</button> <button class="btn" data-action="close-modal">再看看</button>';
  document.getElementById('generic-modal').classList.remove('hidden');
}
document.addEventListener('click',e=>{
  const b=e.target.closest('[data-action="confirm-push-door"]');if(!b)return;
  pushSnapshot('推开白门前');const personal=state.recordMode==='personal'&&canPersonal();
  state.calibrated=false;const key=personal?'weitijiao':'waichang';addUnique(state.records,key);state.recordNames[key]=personal?'个人图层归档回执':'外业闭合处理回执';save();
  location.href=personal?b.dataset.targetPersonal:b.dataset.targetDefault;
});
function pushSnapshot(label){const copy=JSON.parse(JSON.stringify(state));delete copy.snapshots;state.snapshots=state.snapshots||[];state.snapshots.unshift({label,time:new Date().toLocaleString(),data:copy});if(state.snapshots.length>3)state.snapshots.length=3;save();}
function restoreSnapshot(){const s=state.snapshots&&state.snapshots[0];if(!s){toast('暂无自动快照');return;}const keepRecords=state.records,keepVisited=state.visited,keepNames=state.recordNames,keepLast=state.lastPage;state=Object.assign(structuredClone(coreDefaults),s.data);state.records=keepRecords;state.visited=keepVisited;state.recordNames=keepNames;state.lastPage=keepLast;save();toast('已回退');setTimeout(()=>location.reload(),500);}
function exportSave(){const blob=new Blob([JSON.stringify(state,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='六楼灯还亮着_查档记录.json';a.click();}

// Bookmark drawer
function toggleBookmark(){const r=currentRouteKey(),title=document.title;const i=state.bookmarks.findIndex(b=>b.route===r);if(i>=0){state.bookmarks.splice(i,1);toast('已取消收藏');}else{state.bookmarks.unshift({route:r,title:title,href:location.pathname});toast('已收藏本页');}save();refreshDynamicUI();}
function renderBookmarkShell(){
  const root=document.getElementById('bookmark-root');if(!root)return;
  root.innerHTML='<button class="bm-fab" data-action="open-bookmarks"><svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M4 7h16M4 12h16M4 17h16"/></svg>记录 <span id="bm-count"></span></button><aside id="bm-panel" class="bm-panel bm-hidden"><div class="bm-head"><b>收藏与查档记录</b><button class="btn small" data-action="close-bm">收起</button></div><div class="bm-tabs"><button data-action="bm-tab" data-tab="recent">最近</button><button data-action="bm-tab" data-tab="bookmarks">收藏</button><button data-action="bm-tab" data-tab="notes">笔记</button></div><div id="bm-tab-body"></div></aside>';
  renderBmTab('recent');
}
function renderBmPanel(){renderBmTab('recent');}
function renderBmTab(tab){
  document.querySelectorAll('.bm-tabs button').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));
  const body=document.getElementById('bm-tab-body');if(!body)return;
  if(tab==='bookmarks'){
    const star='<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="m12 3 2.7 5.6 6.1.8-4.5 4.3 1.1 6-5.4-2.9L6.6 19.7l1.1-6L3.2 9.4l6.1-.8L12 3Z"/></svg>';
    body.innerHTML=state.bookmarks.length?state.bookmarks.slice(0,12).map(x=>'<div class="bm-item">'+star+' <a href="'+esc(relToRoute(x.route))+'">'+esc(x.title)+'</a></div>').join(''):'<p class="small muted">还没有收藏页面。</p>';
  }else if(tab==='recent'){
    body.innerHTML='<h4>最近打开</h4>'+state.visited.slice(0,10).map(x=>'<div class="bm-item"><a href="'+esc(relToRoute(x.route))+'">'+esc(x.title)+'</a></div>').join('');
  }else if(tab==='notes'){
    body.innerHTML='<p class="small muted">只保存在你自己的浏览器里。</p><textarea id="bm-notes">'+esc(state.notes)+'</textarea><button class="btn primary" id="save-notes-btn">保存笔记</button>';
    document.getElementById('save-notes-btn').onclick=()=>{state.notes=document.getElementById('bm-notes').value;save();toast('笔记已保存');};
  }
}

// Realistic small dynamics: late-night maintenance bar & wall hot counter
function initNightBar(){
  const r=currentRouteKey();if(!r.startsWith('hq/'))return;const main=document.querySelector('main');if(!main||document.getElementById('night-maint'))return;
  const h=new Date().getHours();const active=h>=23||h<6;
  const div=document.createElement('div');div.id='night-maint';div.className='notice'+(active?' warn':'');div.style.cssText='font-size:13px;padding:9px 13px;margin-bottom:12px;border-radius:3px';
  div.textContent=active?'【夜间维护时段】当前为 23:00—06:00 夜间维护时段，后勤历史工单与年度复核查询为只读状态；紧急报修请拨维修值班室内线 6009。':'【系统公告】后勤服务平台将于今晚 23:00 进入夜间维护，维护期间历史工单、手簿档案与年度复核记录为只读浏览；紧急报修请拨维修值班室内线 6009。';
  main.insertBefore(div,main.firstChild);
}
function updateWallHot(){
  const el=document.getElementById('wall-hot');if(!el)return;
  const n=27800+(Math.floor(Date.now()/60000)%180)*3+(state.visited.length*11)+(state.materials.length*23);
  el.textContent='今晚热议 · '+(n/10000).toFixed(1)+' 万人在看';
}

function refreshDynamicUI(){
  document.querySelectorAll('[data-visible-if-flag]').forEach(el=>{el.classList.toggle('hidden',!state.flags[el.dataset.visibleIfFlag]);});
  document.querySelectorAll('[data-visible-if-material]').forEach(el=>{el.classList.toggle('hidden',!state.materials.includes(el.dataset.visibleIfMaterial));});
  document.querySelectorAll('[data-core-status]').forEach(el=>{el.textContent=canEnterCore()?'已确认':'待确认';});
  document.querySelectorAll('[data-flag-status]').forEach(el=>{const k=el.dataset.flagStatus;const on=!!state.flags[k];el.textContent=on?'已确认':'待查';el.classList.toggle('green',on);});
  document.querySelectorAll('[data-side-status]').forEach(el=>{const k=el.dataset.sideStatus;const on=state.sides.includes(k);el.textContent=on?'已存档':'未存档';el.classList.toggle('green',on);});
  document.querySelectorAll('[data-calib-status]').forEach(el=>{el.textContent=state.calibrated?'已完成标定':'未标定';});
  document.querySelectorAll('[data-door-state]').forEach(el=>{
    const kind=el.dataset.doorState;
    if(kind==='inside'){if(state.flags.insideVisited){el.innerHTML='<b class="green">已确认（已进入一楼走廊）</b>';}else{el.innerHTML='<a href="'+esc(relToRoute('intranet/floor/1/'))+'">去一楼走廊确认（访问后自动记录）</a>';}}
    if(kind==='align'){if(state.calibrated&&state.doorTarget){el.innerHTML='<b class="green">已确认</b>（门对象 '+esc(state.doorTarget.obj)+'，X='+esc(String(state.doorTarget.x))+'，Y='+esc(String(state.doorTarget.y))+'）';}else{el.innerHTML='<a href="'+esc(relToRoute('model/align/nursery/'))+'">前往苗圃标定页校准坐标与门对象</a>';}}
  });
  document.querySelectorAll('[data-material-count]').forEach(el=>el.textContent=state.materials.length+' 项');
  document.querySelectorAll('[data-record-count]').forEach(el=>el.textContent=state.records.length+' 条');
  document.querySelectorAll('[data-desk-material-count]').forEach(el=>el.textContent=state.materials.length+'/6');
  document.querySelectorAll('[data-desk-annex-count]').forEach(el=>el.textContent=state.sides.length+'/3');
  const pm=document.getElementById('mode-personal');if(pm){pm.disabled=!canPersonal();if(pm.disabled){const sel=document.getElementById('record-mode');if(sel&&sel.value==='personal'){sel.value='merge';state.recordMode='merge';save();}}}
  const hm=document.getElementById('personal-mode-note');if(hm){hm.classList.toggle('hidden',!canPersonal());}
  const bc=document.getElementById('bm-count');if(bc)bc.textContent=state.bookmarks.length?'('+state.bookmarks.length+')':'';
  updateWallHot();
  initDesk();
  initAlignResult();
  initRecordPage();
  updateDisabledControls();
}

// Model canvas interactive renderer
let angle=-0.65;
function initModelCanvas(reset=false){
  const cv=document.getElementById('model-canvas');if(!cv)return;
  if(reset)angle=-0.65;
  const wrap=cv.parentElement;cv.width=Math.max(600,wrap.clientWidth*devicePixelRatio);cv.height=470*devicePixelRatio;
  const ctx=cv.getContext('2d');ctx.scale(devicePixelRatio,devicePixelRatio);
  const W=cv.width/devicePixelRatio,H=470;
  function draw(){
    ctx.clearRect(0,0,W,H);ctx.fillStyle='#0b141b';ctx.fillRect(0,0,W,H);
    const cx=W*0.5,cy=H*0.68,s=Math.min(W/900,1);
    function iso(x,y,z){const ca=Math.cos(angle),sa=Math.sin(angle);const rx=(x-y)*ca,ry=(x+y)*sa;return [cx+rx*s,cy+(ry*0.5-z)*s];}
    ctx.strokeStyle='#1b303e';ctx.lineWidth=1;
    for(let g=-160;g<=160;g+=20){let a=iso(g,-160,0),b=iso(g,160,0);ctx.beginPath();ctx.moveTo(a[0],a[1]);ctx.lineTo(b[0],b[1]);ctx.stroke();let c=iso(-160,g,0),d=iso(160,g,0);ctx.beginPath();ctx.moveTo(c[0],c[1]);ctx.lineTo(d[0],d[1]);ctx.stroke();}
    for(let i=0;i<26;i++){const tx=-120+(i%7)*34,ty=-95+Math.floor(i/7)*42;if(Math.abs(ty)<10)continue;const a=iso(tx,ty,0),b=iso(tx,ty,12);ctx.strokeStyle='#2b5c49';ctx.beginPath();ctx.moveTo(a[0],a[1]);ctx.lineTo(b[0],b[1]);ctx.stroke();ctx.fillStyle='#2e5d47';ctx.beginPath();ctx.arc(b[0],b[1],7*s,0,Math.PI*2);ctx.fill();}
    const floors=state.flags.structure?6:5;const clip=Number(document.getElementById('model-height-clip')?.value||23);
    for(let f=0;f<floors;f++){const z0=f*3.6,z1=Math.min((f+1)*3.6,clip);if(z1<=z0)continue;const x0=-36,x1=36,y0=-20,y1=20;
      const p1=iso(x0,y0,z1),p2=iso(x1,y0,z1),p3=iso(x1,y1,z1),p4=iso(x0,y1,z1);
      const b1=iso(x0,y0,z0),b2=iso(x1,y0,z0),b3=iso(x1,y1,z0);
      ctx.fillStyle=f===5?'#fff0cc':'#dce6eb';ctx.strokeStyle='#47616f';
      ctx.beginPath();ctx.moveTo(b1[0],b1[1]);ctx.lineTo(b2[0],b2[1]);ctx.lineTo(p2[0],p2[1]);ctx.lineTo(p1[0],p1[1]);ctx.closePath();ctx.fill();ctx.stroke();
      ctx.fillStyle='#b8c7cf';ctx.beginPath();ctx.moveTo(b2[0],b2[1]);ctx.lineTo(b3[0],b3[1]);ctx.lineTo(p3[0],p3[1]);ctx.lineTo(p2[0],p2[1]);ctx.closePath();ctx.fill();ctx.stroke();
      ctx.fillStyle='#eef3f4';ctx.beginPath();ctx.moveTo(p1[0],p1[1]);ctx.lineTo(p2[0],p2[1]);ctx.lineTo(p3[0],p3[1]);ctx.lineTo(p4[0],p4[1]);ctx.closePath();ctx.fill();ctx.stroke();
      ctx.fillStyle=f===5?'#e3bf58':'#466d82';for(let w=0;w<6;w++){const wa=iso(x0+6+w*11,y0,z0+1.2),wb=iso(x0+10+w*11,y0,z0+2.7);ctx.fillRect(Math.min(wa[0],wb[0]),Math.min(wa[1],wb[1]),Math.max(3,Math.abs(wb[0]-wa[0])),Math.max(4,Math.abs(wb[1]-wa[1])));}
    }
    const ea=iso(-150,-130,0),eb=iso(-150,130,0);ctx.strokeStyle='rgba(230,95,83,.8)';ctx.setLineDash([5,4]);ctx.beginPath();ctx.moveTo(ea[0],ea[1]);ctx.lineTo(eb[0],eb[1]);ctx.stroke();ctx.setLineDash([]);
    const off=document.createElement('canvas');off.width=620;off.height=110;const oc=off.getContext('2d');oc.fillStyle='white';oc.font='bold 54px "Noto Sans CJK SC",sans-serif';oc.fillText('门不在原来的坐标上',10,76);
    const data=oc.getImageData(0,0,off.width,off.height).data;const pts=[];
    for(let y=0;y<off.height;y+=6)for(let x=0;x<off.width;x+=6)if(data[(y*off.width+x)*4+3]>120)pts.push([x,y]);
    const prog=Math.min(1,0.18+(state.materials.length*0.065)+(canEnterCore()?0.36:0));const n=Math.floor(pts.length*prog);
    for(let i=0;i<n;i++){const [gx,gy]=pts[i];const p=iso((gx-310)*0.55,120-gy*0.35,42+(i%5)*0.5);ctx.fillStyle='#59f0b5';ctx.fillRect(p[0],p[1],2.6,2.6);}
    ctx.fillStyle='#8aa6b5';ctx.font='12px Consolas,monospace';ctx.fillText('X↑东  Y↑北  层高 3.6m  当前显示：'+floors+' 层  绿点解析度 '+Math.round(prog*100)+'%',14,24);
  }
  if(!cv.dataset.bound){cv.dataset.bound='1';let drag=false,lx=0;cv.addEventListener('mousedown',e=>{drag=true;lx=e.clientX;});window.addEventListener('mouseup',()=>drag=false);window.addEventListener('mousemove',e=>{if(drag){angle+=(e.clientX-lx)*0.009;lx=e.clientX;draw();}});document.getElementById('model-height-clip')?.addEventListener('input',draw);window.addEventListener('resize',()=>initModelCanvas());}
  draw();window.__redrawModel=draw;
}

function drawMapCanvas(showBad=false){
  const cv=document.getElementById('map-canvas');if(!cv)return;const ctx=cv.getContext('2d');const W=cv.width,H=cv.height;
  const xMin=680,xMax=820,yMin=640,yMax=740;
  const px=x=>45+(x-xMin)/(xMax-xMin)*(W-80),py=y=>H-40-(y-yMin)/(yMax-yMin)*(H-80);
  ctx.fillStyle='#eef3ee';ctx.fillRect(0,0,W,H);
  ctx.strokeStyle='#d1ddd3';ctx.lineWidth=1;ctx.font='12px sans-serif';ctx.fillStyle='#6c7c71';
  for(let x=680;x<=820;x+=10){ctx.beginPath();ctx.moveTo(px(x),py(yMin));ctx.lineTo(px(x),py(yMax));ctx.stroke();ctx.fillText(x,px(x)-10,py(yMin)+18);}
  for(let y=640;y<=740;y+=10){ctx.beginPath();ctx.moveTo(px(xMin),py(y));ctx.lineTo(px(xMax),py(y));ctx.stroke();ctx.fillText(y,8,py(y)+4);}
  ctx.fillStyle='rgba(88,137,92,.25)';ctx.fillRect(px(700),py(780>yMax?yMax:740),px(820)-px(700),py(640)-py(740));
  ctx.strokeStyle='#7c857f';ctx.lineWidth=8;ctx.beginPath();ctx.moveTo(px(700),py(640));ctx.lineTo(px(700),py(680));ctx.moveTo(px(700),py(700));ctx.lineTo(px(700),py(740));ctx.stroke();
  ctx.fillStyle='#335c40';ctx.font='bold 13px sans-serif';ctx.fillText('东围墙 X=700',px(700)-65,py(735)-12);ctx.fillText('旧西门',px(700)-42,py(690)-8);
  ctx.strokeStyle='#5c7890';ctx.setLineDash([4,4]);ctx.strokeRect(px(782),py(714),px(806)-px(782),py(666)-py(714));ctx.setLineDash([]);ctx.fillStyle='#5c7890';ctx.fillText('白楼原分块',px(782)-6,py(716)-8);
  const x=Number(document.getElementById('coord-x')?.value||0),y=Number(document.getElementById('coord-y')?.value||0);
  if(x>=xMin&&x<=xMax&&y>=yMin&&y<=yMax){
    ctx.strokeStyle=(state.calibrated&&!showBad)?'#e8b84b':(showBad?'#d95145':'#315d7c');ctx.lineWidth=4;
    const bx=px(x)-18,by=py(y)-34;ctx.strokeRect(bx,by,36,34);ctx.beginPath();ctx.moveTo(bx,by);ctx.lineTo(bx-10,by+15);ctx.stroke();
    if(state.calibrated&&!showBad){ctx.save();ctx.fillStyle='rgba(255,246,200,.35)';ctx.shadowColor='#fff2a8';ctx.shadowBlur=24;ctx.fillRect(bx,by,36,34);ctx.restore();}
  }
  if(!cv.dataset.bound){cv.dataset.bound='1';cv.addEventListener('click',e=>{const r=cv.getBoundingClientRect();const sx=cv.width/r.width,sy=cv.height/r.height;const cx=(e.clientX-r.left)*sx,cy=(e.clientY-r.top)*sy;const x=Math.round(xMin+(cx-45)/(W-80)*(xMax-xMin));const y=Math.round(yMin+(H-40-cy)/(H-80)*(yMax-yMin));document.getElementById('coord-x').value=x;document.getElementById('coord-y').value=y;state.draft=state.draft||{};state.draft.x=String(x);state.draft.y=String(y);state.calibrated=false;save();drawMapCanvas();});}
}
function initAlignDraft(){
  const x=document.getElementById('coord-x');if(!x)return;
  state.draft=state.draft||{};
  if(state.draft.x!==undefined&&state.draft.x!==null)x.value=state.draft.x;
  const y=document.getElementById('coord-y');if(y&&state.draft.y!==undefined&&state.draft.y!==null)y.value=state.draft.y;
  const d=document.getElementById('door-object');if(d&&state.draft.door&&[...d.options].some(o=>o.value===state.draft.door))d.value=state.draft.door;
  const m=document.getElementById('record-mode');if(m&&state.recordMode)m.value=state.recordMode;
}
function initAlignResult(){
  const el=document.querySelector('[data-align-result]');if(!el)return;
  const locked=el.querySelector('[data-align-locked]'),content=el.querySelector('[data-align-content]');
  if(state.calibrated&&state.doorTarget){if(locked)locked.classList.add('hidden');if(content){content.classList.remove('hidden');const put=(sel,v)=>{const n=el.querySelector(sel);if(n)n.textContent=v;};put('[data-align-x]',state.doorTarget.x);put('[data-align-y]',state.doorTarget.y);put('[data-align-door]',state.doorTarget.obj);put('[data-align-mode]',state.recordMode==='personal'?'保存为公开实训平台个人图层':'并入正式地形成果');}}
  else{if(locked)locked.classList.remove('hidden');if(content)content.classList.add('hidden');}
}

// Desk workbench & record pages
const ANNEX_NAMES={annex1:'附件一',annex2:'附件二',annex3:'附件三'};
function initDesk(){
  const root=document.querySelector('[data-desk-root]');if(!root)return;
  const cc=root.querySelector('[data-desk-core-count]');if(cc)cc.textContent=[state.flags.structure,state.flags.wall,state.flags.q0].filter(Boolean).length+'/3';
  const ml=root.querySelector('[data-desk-materials]');
  if(ml){ml.innerHTML=['A','B','C','D','E','F'].filter(m=>state.materials.includes(m)).map(m=>'<li>已入卷 · 核查资料 '+m+' · '+esc(state.materialNames[m]||'已归档资料')+' <a href="'+esc(relToRoute('desk/records/'+m+'/'))+'">查看入卷记录</a></li>').join('')||'<li class="muted">尚未归档核查资料。</li>';}
  const al=root.querySelector('[data-desk-annexes]');
  if(al){al.innerHTML=['annex1','annex2','annex3'].filter(x=>state.sides.includes(x)).map(x=>'<li>已存档 · '+esc(state.sideNames[x]||('补充资料 '+x.slice(-1)))+' <a href="'+esc(relToRoute('desk/records/'+x+'/'))+'">查看存档记录</a></li>').join('')||'<li class="muted">尚未存档补充资料。</li>';}
  const rl=root.querySelector('[data-desk-records]');
  if(rl){rl.innerHTML=state.records.map(k=>'<li>已保存 · '+esc(state.recordNames[k]||'处理回执')+' <a href="'+esc(relToRoute(RECEIPT_ROUTES[k]||'desk/'))+'">查看处理回执</a></li>').join('')||'<li class="muted">本机尚无处理回执。</li>';}
  const rvl=root.querySelector('[data-desk-reviews]');
  if(rvl){rvl.innerHTML=state.reviews&&state.reviews.includes('review-20161016')?'<li>已生成 · 2016-10-16 外业配合过程复核纪要 <a href="'+esc(relToRoute('desk/records/review-20161016/'))+'">查看入卷记录</a> · <a href="'+esc(relToRoute('mapping/review/20161016/record/'))+'">查看复核纪要</a></li>':'<li class="muted">尚未生成复核纪要。</li>';}
  const nx=root.querySelector('[data-desk-next]');
  if(nx){
    let t='';
    if(!state.flags.structure||!state.flags.wall||!state.flags.q0){
      const miss=[];if(!state.flags.structure)miss.push('建筑结构');if(!state.flags.wall)miss.push('外墙分块');if(!state.flags.q0)miss.push('原门位置');
      t='先核对'+miss.join('、')+'三项记录。';
    }else if(!state.flags.insideVisited){t='已取得三项核对记录，前往白楼一楼门厅查看现场。';}
    else if(!state.calibrated){t='前往苗圃落位标定页复核原门落位。';}
    else if(!state.records.length){t='回白楼一楼门厅查看现状，确认是否推门。';}
    else if(state.records.includes('zhijian')){t='本机已保存默认成果提交回执；可查看回执或回退到提交前重新核对。';}
    else{t='本机已保存处理回执；可回查记录或回退到此前状态。';}
    nx.textContent=t;
  }
}
function initRecordPage(){
  const el=document.querySelector('[data-record-page]');if(!el)return;
  const id=el.dataset.recordPage;let ok=false;let title='';let fact='';let source='';let extra='';
  if(id==='review-20161016'){ok=state.reviews&&state.reviews.includes(id);title='2016-10-16 外业配合过程复核纪要';fact='已按实际发生顺序核对八条时间节点，复核纪要已生成。';source='来源：气象台预警档案、外业手簿、项目处置链、后勤原单。';extra='<p><a class="btn primary" href="'+esc(relToRoute('mapping/review/20161016/record/'))+'">查看复核纪要全文 →</a></p>';}
  else if('ABCDEF'.indexOf(id)>=0){ok=state.materials.includes(id);title='核查资料 '+id+(state.materialNames[id]?' · '+state.materialNames[id]:'');const f=state.recordFacts[id]||{};fact=f.fact||'已通过对应核对页验证并存入核查资料。';source=f.source||'来源：本机核对记录，可在对应资料页回查原始出处。';extra='<p><a href="'+esc(relToRoute('desk/'))+'">返回查档工作台</a></p>';}
  else if(/^annex[123]$/.test(id)){ok=state.sides.includes(id);title='补充资料存档 · '+ANNEX_NAMES[id]+(state.sideNames[id]?' · '+state.sideNames[id]:'');const f=state.recordFacts[id]||{};fact=f.fact||'已核对原始页面并存入补充资料存档。';source=f.source||'来源：对应原始页面的公开记录与本地存档标记。';extra='<p><a href="'+esc(relToRoute('desk/'))+'">返回查档工作台</a></p>';}
  const locked=el.querySelector('[data-record-locked]'),content=el.querySelector('[data-record-content]');
  if(ok&&content){if(locked)locked.classList.add('hidden');content.classList.remove('hidden');const cleanSource=String(source||'').replace(/^来源：+/, '');content.innerHTML='<div class="notice ok"><b>'+esc(title)+'</b></div><p><b>记录事实：</b>'+esc(fact)+'</p><p><b>来源：</b>'+esc(cleanSource)+'</p>'+extra;}
  else{if(locked)locked.classList.remove('hidden');if(content)content.classList.add('hidden');}
}

// Search page client rendering (index is base64-encoded JSON; real GET query)
function decodeB64Json(raw){const bin=atob((raw||'').trim());const bytes=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);return JSON.parse(new TextDecoder().decode(bytes));}
function initPortalUI(){
  document.querySelectorAll('[data-carousel]').forEach(root=>{
    const slides=[...root.querySelectorAll('[data-slide]')];
    const dots=[...root.querySelectorAll('[data-slide-dot]')];
    if(!slides.length)return;
    let idx=0,timer=null;
    const show=n=>{idx=(n+slides.length)%slides.length;slides.forEach((el,i)=>el.classList.toggle('active',i===idx));dots.forEach((el,i)=>el.classList.toggle('active',i===idx));};
    const start=()=>{if(slides.length<2)return;stop();if(isMotionReduced())return;timer=setInterval(()=>show(idx+1),5200);};
    const stop=()=>{if(timer){clearInterval(timer);timer=null;}};
    dots.forEach((d,i)=>d.addEventListener('click',()=>{show(i);start();}));
    root.addEventListener('mouseenter',stop);root.addEventListener('mouseleave',start);
    root._carouselStart=start;root._carouselStop=stop;
    show(0);start();
  });
  document.querySelectorAll('[data-tabs]').forEach(group=>{
    const btns=[...group.querySelectorAll('[data-tab]')];
    const panels=[...group.querySelectorAll('[data-tab-panel]')];
    btns.forEach(btn=>btn.addEventListener('click',()=>{
      const key=btn.dataset.tab;
      btns.forEach(b=>b.classList.toggle('active',b===btn));
      panels.forEach(p=>p.classList.toggle('active',p.dataset.tabPanel===key));
    }));
  });
}
function escRe(s){return s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');}
function markTerms(text,terms){let out=esc(text||'');terms.forEach(t=>{if(!t)return;try{out=out.replace(new RegExp('('+escRe(esc(t))+')','gi'),'<mark>$1</mark>');}catch(e){}});return out;}
function searchCategory(r){if(r.startsWith('www/2016/')||r.startsWith('news/2016/')||r.startsWith('course/portal/2016/')||r.startsWith('bbs/2016/'))return 'archive';if(r.startsWith('hq/'))return 'service';if(r.startsWith('bbs/')||r.startsWith('wall/'))return 'bbs';if(r.startsWith('course/')||r.startsWith('model/')||r.startsWith('mapping/')||r.startsWith('photo/'))return 'study';return 'official';}
function initSearch(){
  const el=document.getElementById('search-index');if(!el)return;let data=[];try{data=decodeB64Json(el.textContent);}catch(e){data=[];}
  const params=new URLSearchParams(location.search);const q=(params.get('q')||'').trim();
  const inp=document.getElementById('search-q');if(inp)inp.value=q;
  const box=document.getElementById('search-results');if(!box)return;
  const home=document.getElementById('search-home');const tabs=document.getElementById('search-tabs');
  let recent=[];try{recent=JSON.parse(localStorage.getItem('lww_recent_q')||'[]');}catch(e){recent=[];}
  if(q){const ri=recent.indexOf(q);if(ri>=0)recent.splice(ri,1);recent.unshift(q);if(recent.length>6)recent.length=6;try{localStorage.setItem('lww_recent_q',JSON.stringify(recent));}catch(e){}}
  const rh=document.getElementById('recent-searches');if(rh){rh.innerHTML=recent.length?'最近搜索过：'+recent.map(x=>'<a href="?q='+encodeURIComponent(x)+'">'+esc(x)+'</a>').join('　')+'　<button type="button" class="link-btn" data-action="clear-recent-q">清空历史</button>':'<span class="muted">还没有搜索记录，搜过的词会记在这里（只存在本机）。</span>';}
  const terms=q.toLowerCase().split(/\s+/).filter(Boolean);let rows=[];
  if(terms.length){rows=data.map(item=>{let score=0;const hay=(item.title+' '+item.text).toLowerCase();for(const t of terms){if(item.title.toLowerCase().includes(t))score+=10;if(hay.includes(t))score+=4;}return {item,score};}).filter(x=>x.score>0).sort((a,b)=>b.score-a.score||a.item.rank-b.item.rank).map(x=>x.item);}
  const cnt=document.getElementById('search-count');if(cnt)cnt.textContent=terms.length?`“${q}”共找到 ${rows.length} 条相关结果（含历史归档与公开资料摘要）`:'输入关键词开始搜索，例如：苗圃、报修、图幅、补飞、航摄。';
  if(!terms.length){document.body.classList.add('search-home-mode');if(home)home.classList.remove('hidden');if(tabs)tabs.classList.add('hidden');box.innerHTML='';return;}
  if(home)home.classList.add('hidden');
  const cats=[['all','全部'],['official','官网与院部'],['study','课程与实训'],['service','后勤与服务'],['bbs','BBS 与校园墙'],['archive','历史归档']];
  let active='all';
  function render(){
    if(tabs){
      tabs.classList.remove('hidden');
      const counts={all:rows.length};cats.forEach(([k])=>{if(k!=='all')counts[k]=rows.filter(r=>searchCategory(r.route)===k).length;});
      tabs.innerHTML=cats.map(([k,label])=>`<button type="button" data-cat="${k}" class="${k===active?'active':''}">${label}（${counts[k]||0}）</button>`).join('');
      tabs.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{active=b.dataset.cat;render();}));
    }
    const list=active==='all'?rows:rows.filter(r=>searchCategory(r.route)===active);
    box.innerHTML=list.length?list.slice(0,30).map(r=>`<div class="search-result"><h3><a href="${esc(relToRoute(r.route))}">${markTerms(r.title,terms)}</a></h3><div class="meta">${esc(r.siteLabel||'校园网页')} · ${esc(r.route)}</div><p>${markTerms(r.text,terms)}</p></div>`).join(''):`<div class="notice">${rows.length?'该分类下没有匹配结果，可切换到“全部”。':'没有找到直接匹配结果。请核对姓名、数字、编号，或换用更短的关键词再试。'}</div><div class="search-related"><b>相关搜索：</b>${['苗圃','报修','图幅','补飞','航摄','手簿'].map(w=>`<a href="?q=${encodeURIComponent(w)}">${w}</a>`).join('')}</div>`;
  }
  render();
}

function bindDynamic(root){
  const personal=document.getElementById('mode-personal');if(personal){personal.disabled=!canPersonal();}
  initModelCanvas();drawMapCanvas();
  initAlignDraft();
}

document.addEventListener('DOMContentLoaded',async()=>{
  renderBookmarkShell();bindDynamic(document);initPortalUI();
  await restoreResultBoxes();
  await initRecordReceipts();
  await initReviewResult();
  initGateResume();
  refreshDynamicUI();initSearch();initNightBar();drawMapCanvas();initAlignDraft();initExtraUI();
  document.querySelectorAll('[data-fill-player]').forEach(el=>el.textContent=state.playerName);
  const np=document.getElementById('player-name-input');if(np){np.value=state.playerName==='同学'?'':state.playerName;np.addEventListener('change',()=>{state.playerName=np.value.trim()||'同学';save();toast('称呼已更新');});}
  const nameForm=document.getElementById('nickname-form');if(nameForm)nameForm.addEventListener('submit',e=>{e.preventDefault();state.playerName=document.getElementById('player-name-input').value.trim()||'同学';save();toast('已更新称呼');document.querySelectorAll('[data-fill-player]').forEach(el=>el.textContent=state.playerName);});
  document.querySelectorAll('[data-thread-id]').forEach(el=>{if(state.readThreads.includes(el.dataset.threadId))el.classList.add('is-read');});
});

// ===== v1.6.3 全站交互规范化 =====
const A11Y_KEY='lww_a11y_mode', ELDER_KEY='lww_elder_mode', A11Y_SCALE_KEY='lww_a11y_scale', A11Y_CONTRAST_KEY='lww_a11y_contrast', A11Y_MOTION_KEY='lww_a11y_motion';
let a11yLastTrigger=null;
function readLocalFlag(k){try{return localStorage.getItem(k)==='1';}catch(e){return false;}}
function writeLocalFlag(k,on){try{localStorage.setItem(k,on?'1':'0');}catch(e){}}
function supportsA11y(){return !!document.getElementById('a11y-toolbar');}
function supportsElder(){return !!document.querySelector('[data-action="toggle-elder"]');}
function getA11yScale(){try{const v=localStorage.getItem(A11Y_SCALE_KEY);return v==='large'||v==='xlarge'?v:'normal';}catch(e){return 'normal';}}
function isMotionReduced(){return document.body.classList.contains('a11y-reduce-motion')||document.body.classList.contains('elder-mode')||!!(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches);}
function updateCarouselMotion(){
  const reduced=document.body.classList.contains('a11y-reduce-motion')||document.body.classList.contains('elder-mode')||!!(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  document.querySelectorAll('[data-carousel]').forEach(root=>{if(reduced){if(root._carouselStop)root._carouselStop();}else if(root._carouselStart)root._carouselStart();});
}
function updateDisabledControls(){
  document.querySelectorAll('[data-action="go-last"]').forEach(b=>{const ok=!!(state.lastPage&&state.lastPage.route!==currentRouteKey());b.disabled=!ok;b.setAttribute('aria-disabled',String(!ok));b.title=ok?('回到：'+state.lastPage.title):'本机暂无上次停留页面';});
  document.querySelectorAll('[data-action="restore-snapshot"]').forEach(b=>{const ok=!!(state.snapshots&&state.snapshots.length);b.disabled=!ok;b.setAttribute('aria-disabled',String(!ok));b.title=ok?'回退到最近一次本机自动快照':'本机暂无自动快照';});
}
function updateModeButtons(){
  const aOn=document.body.classList.contains('a11y-mode'), eOn=document.body.classList.contains('elder-mode');
  const scale=getA11yScale();
  document.querySelectorAll('[data-action="toggle-a11y"]').forEach(b=>{b.textContent=aOn?'退出无障碍':'无障碍浏览';b.setAttribute('aria-pressed',aOn?'true':'false');b.setAttribute('aria-expanded',aOn?'true':'false');});
  document.querySelectorAll('[data-action="toggle-elder"]').forEach(b=>{b.textContent=eOn?'退出长辈版':'长辈版';b.setAttribute('aria-pressed',eOn?'true':'false');});
  const tb=document.getElementById('a11y-toolbar');if(tb)tb.classList.toggle('hidden',!aOn);
  document.querySelectorAll('[data-a11y-scale]').forEach(b=>{const on=b.dataset.a11yScale===scale;b.classList.toggle('active',on);b.setAttribute('aria-pressed',on?'true':'false');});
  const cOn=aOn&&readLocalFlag(A11Y_CONTRAST_KEY), mOn=aOn&&readLocalFlag(A11Y_MOTION_KEY);
  document.querySelectorAll('[data-a11y-toggle]').forEach(b=>{const k=b.dataset.a11yToggle;const on=k==='contrast'?cOn:mOn;b.setAttribute('aria-pressed',on?'true':'false');const em=b.querySelector('em');if(em)em.textContent=on?'开':'关';});
}
function applyStoredModes(){
  const aOn=readLocalFlag(A11Y_KEY)&&supportsA11y();
  const eOn=readLocalFlag(ELDER_KEY)&&supportsElder();
  const scale=getA11yScale();
  const cOn=aOn&&readLocalFlag(A11Y_CONTRAST_KEY);
  const mOn=aOn&&readLocalFlag(A11Y_MOTION_KEY);
  document.body.classList.toggle('a11y-mode',aOn);
  document.body.classList.toggle('elder-mode',eOn);
  document.body.classList.toggle('a11y-contrast',cOn);
  document.body.classList.toggle('a11y-reduce-motion',mOn||eOn);
  document.body.classList.remove('a11y-scale-normal','a11y-scale-large','a11y-scale-xlarge');
  if(aOn)document.body.classList.add('a11y-scale-'+scale);
  updateModeButtons();
  updateCarouselMotion();
}
function setA11yMode(on){
  writeLocalFlag(A11Y_KEY,on);
  if(on)a11yLastTrigger=document.activeElement;
  applyStoredModes();
  if(on){const tb=document.getElementById('a11y-toolbar');if(tb){tb.classList.remove('hidden');const first=tb.querySelector('[data-a11y-scale]');if(first&&first.focus){try{first.focus();}catch(e){}}}}
  else if(a11yLastTrigger&&a11yLastTrigger.focus){try{a11yLastTrigger.focus();}catch(e){}a11yLastTrigger=null;}
  toast(on?'已开启无障碍浏览，可在左下角工具条调整':'已关闭无障碍浏览');
}
function setElderMode(on){writeLocalFlag(ELDER_KEY,on);applyStoredModes();toast(on?'已开启长辈版：大字与单栏阅读':'已关闭长辈版');}
function setA11yScale(scale){
  if(scale!=='normal'&&scale!=='large'&&scale!=='xlarge')return;
  try{localStorage.setItem(A11Y_SCALE_KEY,scale);}catch(e){}
  applyStoredModes();
  const names={normal:'标准',large:'大',xlarge:'特大'};
  toast('字号已切换为'+names[scale]);
}
function toggleA11yPref(key){writeLocalFlag(key,!readLocalFlag(key));applyStoredModes();}
function resetA11y(){
  try{localStorage.setItem(A11Y_SCALE_KEY,'normal');}catch(e){}
  writeLocalFlag(A11Y_CONTRAST_KEY,false);writeLocalFlag(A11Y_MOTION_KEY,false);
  applyStoredModes();toast('已恢复无障碍默认设置');
}
function closeAllModals(){document.querySelectorAll('.modal-backdrop').forEach(m=>m.classList.add('hidden'));const bm=document.getElementById('bm-panel');if(bm)bm.classList.add('bm-hidden');document.querySelectorAll('.gov-nav-item.open').forEach(x=>{x.classList.remove('open');const b=x.querySelector('.nav-caret');if(b)b.setAttribute('aria-expanded','false');});}
function updateBackTop(){const b=document.getElementById('back-to-top');if(b)b.classList.toggle('hidden',window.scrollY<600);}
function applyWallFilter(val){
  const buttons=Array.from(document.querySelectorAll('[data-wall-cat]'));if(!buttons.length)return;
  if(!buttons.some(b=>b.dataset.wallCat===val))val='all';
  buttons.forEach(b=>{const on=b.dataset.wallCat===val;b.classList.toggle('active',on);b.setAttribute('aria-pressed',on?'true':'false');});
  let shown=0;
  document.querySelectorAll('[data-wall-feed] .wall-post').forEach(c=>{const cats=(c.dataset.cats||'').split(',');const ok=val==='all'||cats.includes(val);c.classList.toggle('hidden',!ok);if(ok)shown++;});
  const empty=document.querySelector('[data-wall-empty]');if(empty)empty.classList.toggle('hidden',shown>0);
}
function applyMapKey(key){
  const valid=Array.from(document.querySelectorAll('[data-map-info]')).some(c=>c.dataset.mapInfo===key);if(!valid)return;
  document.querySelectorAll('[data-map-key]').forEach(el=>{const on=el.dataset.mapKey===key;el.classList.toggle('active',on);if(el.tagName==='BUTTON')el.setAttribute('aria-pressed',on?'true':'false');});
  document.querySelectorAll('[data-map-info]').forEach(c=>c.classList.toggle('active',c.dataset.mapInfo===key));
}
function initExtraUI(){
  applyStoredModes();updateDisabledControls();updateBackTop();
  window.addEventListener('scroll',updateBackTop,{passive:true});
  window.addEventListener('storage',ev=>{if(ev.key&&ev.key.indexOf('lww_')===0)applyStoredModes();});
  if(currentRouteKey()==='wall/'){
    let cat='all';try{cat=new URLSearchParams(location.search).get('cat')||'all';}catch(e){}
    applyWallFilter(cat);
  }
  const bt=document.getElementById('back-to-top');if(bt&&!bt.dataset.bound){bt.dataset.bound='1';bt.addEventListener('click',()=>{try{window.scrollTo({top:0,behavior:'smooth'});}catch(e){window.scrollTo(0,0);}});}
}
document.addEventListener('click',e=>{
  const scaleBtn=e.target.closest('[data-a11y-scale]');
  if(scaleBtn){setA11yScale(scaleBtn.dataset.a11yScale);return;}
  const prefBtn=e.target.closest('[data-a11y-toggle]');
  if(prefBtn){toggleA11yPref(prefBtn.dataset.a11yToggle==='contrast'?A11Y_CONTRAST_KEY:A11Y_MOTION_KEY);return;}
  const fa=e.target.closest('[data-filter-btn]');
  if(fa){
    const group=fa.dataset.filterBtn,val=fa.dataset.filterValue;
    Array.from(document.querySelectorAll('[data-filter-btn]')).filter(b=>b.dataset.filterBtn===group).forEach(b=>{const on=b.dataset.filterValue===val;b.classList.toggle('active',on);b.setAttribute('aria-pressed',on?'true':'false');});
    if(group==='news-2026'){
      document.querySelectorAll('[data-news-panel]').forEach(p=>p.classList.toggle('hidden',val!=='all'&&p.dataset.newsPanel!==val));
      const grid=document.querySelector('[data-news-grid]');if(grid)grid.classList.toggle('news-media-only',val==='media');
      return;
    }
    let shown=0;
    document.querySelectorAll('[data-filter-item]').forEach(li=>{if(li.dataset.filterItem!==group)return;const ok=val==='all'||li.dataset.cat===val;li.style.display=ok?'':'none';if(ok)shown++;});
    const empty=document.querySelector('[data-filter-empty="'+group+'"]');if(empty)empty.classList.toggle('hidden',shown>0);
    return;
  }
  const wc=e.target.closest('[data-wall-cat]');
  if(wc){const val=wc.dataset.wallCat;applyWallFilter(val);try{history.replaceState(null,'',val==='all'?location.pathname:location.pathname+'?cat='+encodeURIComponent(val));}catch(err){}return;}
  const mk=e.target.closest('[data-map-key]');
  if(mk){applyMapKey(mk.dataset.mapKey);return;}
  const sb=e.target.closest('[data-school-name]');
  if(sb){const name=sb.dataset.schoolName,org=sb.dataset.schoolOrg||'';const body=document.getElementById('generic-modal-body');const modal=document.getElementById('generic-modal');if(body&&modal){body.innerHTML='<h3>'+esc(name)+'</h3><p>该院部独立站点正在迁移中，暂未开放单独网站。</p><p class="muted">可先在 <a href="'+esc(org)+'">机构设置</a> 查看学校院部与部门信息。</p><button type="button" class="btn" data-action="close-modal">关闭</button>';modal.classList.remove('hidden');}return;}
  const nt=e.target.closest('[data-nav-toggle]');
  if(nt){const item=nt.closest('.gov-nav-item');if(!item)return;const willOpen=!item.classList.contains('open');document.querySelectorAll('.gov-nav-item.open').forEach(x=>{if(x!==item){x.classList.remove('open');const b=x.querySelector('.nav-caret');if(b)b.setAttribute('aria-expanded','false');}});item.classList.toggle('open',willOpen);nt.setAttribute('aria-expanded',willOpen?'true':'false');return;}
  if(e.target.classList.contains('modal-backdrop')){closeAllModals();return;}
  const btn=e.target.closest('button[data-action]');
  if(btn){
    const act=btn.dataset.action;
    if(act==='toggle-a11y'){setA11yMode(!document.body.classList.contains('a11y-mode'));return;}
    if(act==='toggle-elder'){setElderMode(!document.body.classList.contains('elder-mode'));return;}
    if(act==='close-a11y-toolbar'){setA11yMode(false);return;}
    if(act==='reset-a11y'){resetA11y();return;}
    if(act==='clear-recent-q'){try{localStorage.removeItem('lww_recent_q');}catch(err){}const rh=document.getElementById('recent-searches');if(rh)rh.innerHTML='<span class="muted">搜索记录已清空（只保存在本机）。</span>';toast('已清空搜索历史');return;}
    if(act==='lightbox-prev'){stepLightbox(-1);return;}
    if(act==='lightbox-next'){stepLightbox(1);return;}
    if(act==='close-modal'){if(!document.getElementById('lightbox-modal').classList.contains('hidden')&&lbLastFocus&&lbLastFocus.focus){try{lbLastFocus.focus();}catch(err){}}return;}
  }
});
document.addEventListener('keydown',e=>{
  const lb=document.getElementById('lightbox-modal');
  if(e.key==='Escape'){
    if(lb&&!lb.classList.contains('hidden')){closeAllModals();if(lbLastFocus&&lbLastFocus.focus){try{lbLastFocus.focus();}catch(err){}}}
    else if(document.querySelector('.gov-nav-item.open')){closeAllModals();}
    else if(document.body.classList.contains('a11y-mode')&&supportsA11y()){setA11yMode(false);}
    else{closeAllModals();}
    return;
  }
  if(lb&&!lb.classList.contains('hidden')){
    if(e.key==='ArrowLeft'){e.preventDefault();stepLightbox(-1);}
    if(e.key==='ArrowRight'){e.preventDefault();stepLightbox(1);}
  }
});
document.addEventListener('click',e=>{
  if(!e.target.closest('.gov-nav-item')&&!e.target.closest('[data-nav-toggle]')){document.querySelectorAll('.gov-nav-item.open').forEach(x=>{x.classList.remove('open');const b=x.querySelector('.nav-caret');if(b)b.setAttribute('aria-expanded','false');});}
});
window.__lww={getState:()=>JSON.parse(JSON.stringify(state)),clear:()=>{try{localStorage.removeItem(KEY);localStorage.removeItem('lww_recent_q');}catch(e){}state=structuredClone(coreDefaults);save();location.reload();}};
})();

