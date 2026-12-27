#pragma once
#include <pgmspace.h>

// ============================================================================
// 4. BUILT-IN /upload FLASH FILE MANAGER UI (ADMIN-ONLY ENCRYPTED AUTH)
// ============================================================================
static const char UPLOAD_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MusicStation Flash Uploader</title>
<style>
  :root{--bg:#070910;--card:#111726;--bd:rgba(255,255,255,.14);--tx:#f8fafc;--mut:#94a3b8;--acc:#38bdf8;--ok:#4ade80;--warn:#fbbf24;--err:#f87171}
  *{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  body{margin:0;background:radial-gradient(circle at 18% 18%,rgba(56,189,248,.16),transparent 48%),radial-gradient(circle at 82% 80%,rgba(168,85,247,.14),transparent 52%),var(--bg);color:var(--tx);padding:20px;min-height:100vh}
  .wrap{max-width:740px;margin:0 auto}
  .card{background:rgba(17,23,38,.82);backdrop-filter:blur(16px);border:1px solid var(--bd);border-radius:18px;padding:18px;margin-bottom:16px;box-shadow:0 20px 50px rgba(0,0,0,.42)}
  .hidden{display:none!important}
  h1{margin:0 0 6px;font-size:18px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
  .sub{color:var(--mut);font-size:12.5px;margin:0 0 14px;line-height:1.4}
  .pill{font-size:11px;font-weight:700;padding:3px 9px;border-radius:99px;background:rgba(56,189,248,.16);border:1px solid rgba(125,211,252,.38);color:#bae6fd}
  .field{margin-bottom:11px}
  .field label{display:block;font-size:11.5px;color:var(--mut);margin-bottom:5px;font-weight:600}
  .field input{width:100%;height:38px;background:rgba(255,255,255,.07);border:1px solid var(--bd);border-radius:10px;padding:0 12px;color:var(--tx);font-size:13.5px;outline:none}
  .field input:focus{border-color:rgba(255,255,255,.35);background:rgba(255,255,255,.11)}
  .pw-wrap{position:relative;display:flex;align-items:center}
  .pw-wrap input{padding-right:38px}
  .pw-eye{position:absolute;right:6px;width:28px;height:28px;border:0;background:transparent;color:var(--mut);cursor:pointer;display:grid;place-items:center;border-radius:7px}
  .pw-eye:hover{color:#fff}
  .pw-eye svg{width:16px;height:16px}
  .alert{padding:9px 11px;border-radius:10px;font-size:12.5px;margin-bottom:12px;border:1px solid var(--bd);background:rgba(255,255,255,.05);line-height:1.35}
  .alert.err{border-color:rgba(248,113,113,.48);background:rgba(239,68,68,.14);color:#fecaca}
  .alert.ok{border-color:rgba(74,222,128,.45);background:rgba(34,197,94,.14);color:#bbf7d0}
  .alert.warn{border-color:rgba(251,191,36,.48);background:rgba(245,158,11,.14);color:#fde68a}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:12px}
  .stat{background:rgba(255,255,255,.04);border:1px solid var(--bd);border-radius:10px;padding:10px}
  .stat b{display:block;font-size:14px;margin-top:2px}
  .stat span{font-size:10.5px;color:var(--mut);text-transform:uppercase;letter-spacing:.05em}
  .bar{height:7px;background:rgba(255,255,255,.12);border-radius:99px;overflow:hidden}
  .bar>div{height:100%;background:var(--acc);width:0%;transition:width .18s}
  .drop{border:1.5px dashed rgba(255,255,255,.25);border-radius:12px;padding:24px 16px;text-align:center;cursor:pointer;transition:.15s;background:rgba(255,255,255,.03)}
  .drop.over{border-color:var(--acc);background:rgba(56,189,248,.1)}
  .drop.has-files{border-color:var(--ok);background:rgba(74,222,128,.05);text-align:left;padding:16px}
  .dz-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap}
  .dz-list{display:flex;flex-direction:column;gap:6px;max-height:220px;overflow:auto}
  .dz-item{display:flex;align-items:center;justify-content:space-between;gap:10px;background:rgba(0,0,0,.28);border:1px solid var(--bd);border-radius:8px;padding:7px 10px;font-size:13px}
  .dz-name{font-family:ui-monospace,Consolas,monospace;word-break:break-all}
  .dz-meta{display:flex;align-items:center;gap:8px;flex-shrink:0}
  .dz-sz{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--mut)}
  .dz-rm{background:transparent;border:1px solid rgba(248,113,113,.4);color:var(--err);border-radius:6px;padding:2px 7px;font-size:12px;cursor:pointer}
  .row{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px;align-items:center}
  button,a.btn{height:36px;background:#fff;color:#0b0f19;border:0;border-radius:10px;padding:0 15px;font-size:13px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px}
  button.sec,a.sec{background:rgba(255,255,255,.09);border:1px solid var(--bd);color:var(--tx)}
  button.warn{background:rgba(245,158,11,.16);border:1px solid rgba(251,191,36,.42);color:#fde68a}
  button.del{background:rgba(239,68,68,.16);border:1px solid rgba(248,113,113,.42);color:#fecaca;height:29px;padding:0 10px;font-size:12px}
  button:disabled{opacity:.45;cursor:not-allowed}
  #log{margin-top:12px;font-family:ui-monospace,Consolas,monospace;font-size:12px;background:rgba(0,0,0,.35);border:1px solid var(--bd);border-radius:8px;padding:10px;max-height:160px;overflow:auto;white-space:pre-wrap;display:none}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--bd)}
  th{color:var(--mut);font-weight:600;font-size:11.5px;text-transform:uppercase}
  td.sz{font-family:ui-monospace,Consolas,monospace;color:var(--mut);white-space:nowrap}
  td.act{text-align:right;white-space:nowrap}
</style>
</head>
<body>
<div class="wrap">
  <div class="card" id="authCard" style="max-width:360px;margin:52px auto;padding:20px">
    <h1 style="margin-bottom:4px"><span>Flash Uploader</span><span class="pill">Admin Only</span></h1>
    <p class="sub">Sign in with an existing Admin account to upload flash UI files.</p>
    <div id="authMsg" class="alert hidden"></div>
    <form id="loginForm" onsubmit="doLogin(event)">
      <div class="field">
        <label for="uName">Username</label>
        <input id="uName" type="text" autocomplete="username" placeholder="Enter admin username" required>
      </div>
      <div class="field">
        <label for="uPass">Password</label>
        <div class="pw-wrap">
          <input id="uPass" type="password" autocomplete="current-password" placeholder="Enter password" required>
          <button type="button" class="pw-eye" onclick="toggleEye()" aria-label="Toggle password">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
        </div>
      </div>
      <div class="row" style="justify-content:space-between;margin-top:14px">
        <button id="forgetBtn" type="button" class="warn" onclick="startForgetFlow()">Forget</button>
        <button id="loginBtn" type="submit">Sign In</button>
      </div>
    </form>
    <div id="forgetBox" class="hidden" style="margin-top:14px;padding-top:12px;border-top:1px solid var(--bd)">
      <div id="forgetText" style="font-size:12.5px;font-weight:600;margin-bottom:8px"></div>
      <div class="bar"><div id="forgetBar"></div></div>
    </div>
  </div>

  <div id="uploaderApp" class="hidden">
    <div class="card">
      <h1>
        <span>MusicStation Flash Uploader</span>
        <span style="display:flex;gap:8px;flex-wrap:wrap">
          <a class="btn sec" href="/">Open Player</a>
          <button class="sec" onclick="rebootHub()">Reboot</button>
          <button class="del" style="height:36px;padding:0 13px" onclick="doLogout()">Sign Out</button>
        </span>
      </h1>
      <p class="sub">Drop all <b>.gz</b> &amp; manifest files from your <code>data/</code> folder here to upload directly into flash.</p>
      <div class="stats">
        <div class="stat"><span>Board / FS</span><b id="stBoard">-</b></div>
        <div class="stat"><span>Flash Used</span><b id="stUsed">-</b></div>
        <div class="stat"><span>Flash Free</span><b id="stFree">-</b></div>
        <div class="stat"><span>PSRAM / SD</span><b id="stPsram">-</b></div>
      </div>
      <div class="bar"><div id="stBar"></div></div>
    </div>

    <div class="card">
      <div class="drop" id="dropZone" onclick="fileInput.click()">
        <div id="dzEmpty">
          <div style="font-size:14.5px;font-weight:600">Drag &amp; drop the files here</div>
          <div style="font-size:12px;color:var(--mut);margin-top:4px">player.html.gz, config.html.gz, sdCard.html.gz, songUpload.html.gz, *.svg.gz, manifest.webmanifest</div>
        </div>
        <div id="dzFilled" class="hidden">
          <div class="dz-head">
            <span style="font-size:13px;font-weight:600;color:var(--ok)" id="dzSummary">0 files ready</span>
            <span style="font-size:12px;color:var(--mut)">Click or drop more files to add</span>
          </div>
          <div id="dropFileList" class="dz-list"></div>
        </div>
        <input id="fileInput" type="file" multiple style="display:none">
      </div>
      <div class="row">
        <button id="upBtn" onclick="uploadQueued()" disabled>Upload (0)</button>
        <button id="clrBtn" class="sec" onclick="clearQueue()" disabled>Clear Queue</button>
        <button class="sec" onclick="loadList()">Refresh List</button>
        <span id="upStatus" style="font-size:12.5px;color:var(--mut)"></span>
      </div>
      <div class="bar" style="margin-top:10px"><div id="upBar"></div></div>
      <div id="log"></div>
    </div>

    <div class="card">
      <h1 style="font-size:15.5px;margin-bottom:10px"><span>Files in Flash (<span id="fCount">0</span>)</span></h1>
      <table>
        <thead><tr><th>Path</th><th>Size</th><th style="text-align:right">Action</th></tr></thead>
        <tbody id="fBody"><tr><td colspan="3" style="color:var(--mut)">Loading...</td></tr></tbody>
      </table>
    </div>
  </div>
</div>
<script>
var SALT='esp32_nvs_hub_v1_secret',authToken='',queued=[],forgetTimer=null,lockTimer=null;
var authCard=document.getElementById('authCard'),authMsg=document.getElementById('authMsg'),
loginBtn=document.getElementById('loginBtn'),forgetBtn=document.getElementById('forgetBtn'),
forgetBox=document.getElementById('forgetBox'),forgetText=document.getElementById('forgetText'),
forgetBar=document.getElementById('forgetBar'),uploaderApp=document.getElementById('uploaderApp'),
dropZone=document.getElementById('dropZone'),dzEmpty=document.getElementById('dzEmpty'),
dzFilled=document.getElementById('dzFilled'),dzSummary=document.getElementById('dzSummary'),
dropFileList=document.getElementById('dropFileList'),fileInput=document.getElementById('fileInput'),
upBtn=document.getElementById('upBtn'),clrBtn=document.getElementById('clrBtn'),
upStatus=document.getElementById('upStatus'),upBar=document.getElementById('upBar'),logEl=document.getElementById('log');

var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
var rotr=(x,n)=>(x>>>n)|(x<<(32-n));
var sha256=(str)=>{
  var b=new TextEncoder().encode(str),l=b.length,bit=l*8,pad=((l+9+63)&~63),buf=new Uint8Array(pad);
  buf.set(b);buf[l]=0x80;var dv=new DataView(buf.buffer);
  dv.setUint32(pad-8,Math.floor(bit/0x100000000),false);dv.setUint32(pad-4,bit>>>0,false);
  var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  var W=new Int32Array(64);
  for(var o=0;o<pad;o+=64){
    for(var i=0;i<16;i++)W[i]=dv.getInt32(o+i*4,false);
    for(var i=16;i<64;i++){var x=W[i-15],y=W[i-2];W[i]=(W[i-16]+(rotr(x,7)^rotr(x,18)^(x>>>3))+W[i-7]+(rotr(y,17)^rotr(y,19)^(y>>>10)))|0}
    var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],h=H[6],j=H[7];
    for(var i=0;i<64;i++){
      var s1=rotr(f,6)^rotr(f,11)^rotr(f,25),ch=(f&g)^(~f&h),t1=(j+s1+ch+K[i]+W[i])|0;
      var s0=rotr(a,2)^rotr(a,13)^rotr(a,22),mj=(a&c)^(a&d)^(c&d),t2=(s0+mj)|0;
      j=h;h=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0;
    }
    H=[(H[0]+a)|0,(H[1]+c)|0,(H[2]+d)|0,(H[3]+e)|0,(H[4]+f)|0,(H[5]+g)|0,(H[6]+h)|0,(H[7]+j)|0];
  }
  return H.map(v=>(v>>>0).toString(16).padStart(8,'0')).join('');
};
var legacyHash=(u,p)=>{
  var r=new TextEncoder().encode(u.trim()+':'+p+':'+SALT);
  var h1=(0xdeadbeef^r.length)>>>0,h2=(0x41c6ce57^r.length)>>>0;
  for(var i=0;i<r.length;i++){h1=Math.imul(h1^r[i],2654435761)>>>0;h2=Math.imul(h2^r[i],1597334677)>>>0}
  h1=(Math.imul(h1^(h1>>>16),2246822507)^Math.imul(h2^(h2>>>13),3266489909))>>>0;
  h2=(Math.imul(h2^(h2>>>16),2246822507)^Math.imul(h1^(h1>>>13),3266489909))>>>0;
  return 'sha:'+h2.toString(16).padStart(8,'0')+h1.toString(16).padStart(8,'0');
};

var toggleEye=()=>{var p=document.getElementById('uPass');p.type=p.type==='password'?'text':'password'};
var escHtml=(s)=>String(s).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
var fmtBytes=(b)=>{if(b>=1048576)return(b/1048576).toFixed(2)+' MB';if(b>=1024)return(b/1024).toFixed(1)+' KB';return b+' B'};
var fmtClock=(s)=>{var m=Math.floor(s/60),r=s%60;return String(m).padStart(2,'0')+':'+String(r).padStart(2,'0')};
var showAuthAlert=(t,m)=>{authMsg.className='alert '+t;authMsg.textContent=m;authMsg.classList.remove('hidden')};
var authHeaders=()=>authToken?{'X-Auth-Token':authToken}:{};
var lockUiToAuth=(m)=>{authToken='';uploaderApp.classList.add('hidden');authCard.classList.remove('hidden');if(m)showAuthAlert('err',m);checkAuthStatus()};
var addLog=(m)=>{logEl.style.display='block';logEl.textContent+=m+'\n';logEl.scrollTop=logEl.scrollHeight};

var stopLockCountdown=()=>{if(lockTimer){clearInterval(lockTimer);lockTimer=null}};
var startLockCountdown=(sec)=>{
  stopLockCountdown();
  var rem=Math.max(1,Math.ceil(sec||1));
  loginBtn.disabled=true;
  showAuthAlert('err','Locked due to failed attempts. Wait '+fmtClock(rem)+', restart ESP32, or use Forget.');
  lockTimer=setInterval(()=>{
    rem--;
    if(rem<=0){stopLockCountdown();loginBtn.disabled=false;showAuthAlert('ok','Lockout ended. You may sign in again.');return}
    showAuthAlert('err','Locked due to failed attempts. Wait '+fmtClock(rem)+', restart ESP32, or use Forget.');
  },1000);
};

var renderDropZone=()=>{
  upBtn.textContent='Upload ('+queued.length+')';upBtn.disabled=queued.length===0;clrBtn.disabled=queued.length===0;
  if(!queued.length){dropZone.classList.remove('has-files');dzEmpty.classList.remove('hidden');dzFilled.classList.add('hidden');dropFileList.innerHTML='';return}
  var tot=queued.reduce((s,f)=>s+f.size,0);
  dropZone.classList.add('has-files');dzEmpty.classList.add('hidden');dzFilled.classList.remove('hidden');
  dzSummary.textContent=queued.length+' file'+(queued.length>1?'s':'')+' ready ('+fmtBytes(tot)+')';
  dropFileList.innerHTML=queued.map((f,i)=>'<div class="dz-item" onclick="event.stopPropagation()"><span class="dz-name">'+escHtml(f.name)+'</span><span class="dz-meta"><span class="dz-sz">'+fmtBytes(f.size)+'</span><button type="button" class="dz-rm" onclick="removeQueued('+i+',event)">&times;</button></span></div>').join('');
};
var addFilesToQueue=(fl)=>{for(var f of Array.from(fl||[])){var idx=queued.findIndex(x=>x.name===f.name);if(idx>=0)queued[idx]=f;else queued.push(f)}fileInput.value='';renderDropZone()};
var removeQueued=(i,e)=>{if(e)e.stopPropagation();queued.splice(i,1);renderDropZone()};
var clearQueue=()=>{queued=[];fileInput.value='';renderDropZone()};

fileInput.addEventListener('change',e=>addFilesToQueue(e.target.files));
dropZone.addEventListener('dragover',e=>{e.preventDefault();dropZone.classList.add('over')});
dropZone.addEventListener('dragleave',()=>dropZone.classList.remove('over'));
dropZone.addEventListener('drop',e=>{e.preventDefault();dropZone.classList.remove('over');addFilesToQueue(e.dataTransfer.files)});

var checkAuthStatus=async()=>{
  try{
    var r=await fetch('/api/auth/status?scope=upload',{cache:'no-store'});var d=await r.json();
    if(d.locked){startLockCountdown(d.lockRemainingSec||60)}
    else{stopLockCountdown();loginBtn.disabled=false;if(d.failedAttempts>0&&d.maxAttempts>0)showAuthAlert('warn','Failed attempts: '+d.failedAttempts+'/'+d.maxAttempts+' ('+d.remainingAttempts+' left)')}
  }catch(e){}
};
var loadList=async()=>{
  try{
    var r=await fetch('/api/fs/list',{cache:'no-store',headers:authHeaders()});
    if(r.status===401){lockUiToAuth('Session expired. Please sign in again.');return}
    var d=await r.json();
    document.getElementById('stBoard').textContent=d.board+' / '+d.fsType;
    document.getElementById('stUsed').textContent=fmtBytes(d.usedBytes)+' / '+fmtBytes(d.totalBytes);
    document.getElementById('stFree').textContent=fmtBytes(d.freeBytes);
    document.getElementById('stPsram').textContent=(d.psramOk?fmtBytes(d.psramTotalBytes):'Off')+' / '+(d.sdOk?'SD OK':'No SD');
    var pct=d.totalBytes?Math.min(100,(d.usedBytes/d.totalBytes)*100):0;document.getElementById('stBar').style.width=pct.toFixed(1)+'%';
    document.getElementById('fCount').textContent=d.files.length;
    var tb=document.getElementById('fBody');
    if(!d.files.length){tb.innerHTML='<tr><td colspan="3" style="color:var(--mut)">No files in flash yet. Upload your data/ files above.</td></tr>';return}
    d.files.sort((a,b)=>a.name.localeCompare(b.name));
    tb.innerHTML=d.files.map(f=>'<tr><td>'+escHtml(f.name)+'</td><td class="sz">'+fmtBytes(f.size)+'</td><td class="act"><button class="del" onclick="delFile(\''+f.name.replace(/\\/g,'\\\\').replace(/'/g,"\\'")+'\')">Delete</button></td></tr>').join('');
  }catch(e){document.getElementById('fBody').innerHTML='<tr><td colspan="3" style="color:var(--err)">Failed to read flash list</td></tr>'}
};
var doLogin=async(ev)=>{
  ev.preventDefault();
  var username=document.getElementById('uName').value.trim(),password=document.getElementById('uPass').value;
  if(!username||!password)return;
  loginBtn.disabled=true;
  try{
    var cr=await fetch('/api/auth/challenge',{cache:'no-store'});var cd=await cr.json();
    if(cd.locked){startLockCountdown(cd.lockRemainingSec||60);return}
    var uLow=username.toLowerCase();
    var s256='s256:'+sha256(uLow+':'+password+':'+SALT);
    var leg=legacyHash(username,password);
    var proof=sha256(cd.nonce+':'+uLow+':'+s256);
    var proofLegacy=sha256(cd.nonce+':'+username+':'+leg);
    var r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,nonce:cd.nonce,proof,proofLegacy,scope:'upload'})});
    var d=await r.json();
    if(r.ok&&d.ok&&d.token){stopLockCountdown();authToken=d.token;document.getElementById('uPass').value='';authMsg.classList.add('hidden');authCard.classList.add('hidden');uploaderApp.classList.remove('hidden');await loadList();return}
    if(d.locked){startLockCountdown(d.lockRemainingSec||60)}
    else{loginBtn.disabled=false;var rem=d.maxAttempts>0?' ('+d.remainingAttempts+' left)':'';showAuthAlert('err',(d.error||'Invalid credentials')+rem)}
  }catch(e){loginBtn.disabled=false;showAuthAlert('err','Connection error: '+e.message)}
};
var doLogout=async()=>{try{await fetch('/api/auth/logout?scope=upload',{method:'POST',headers:authHeaders()})}catch(e){}clearQueue();lockUiToAuth('');showAuthAlert('ok','Signed out securely.')};
var pollForgetStatus=async()=>{
  try{
    var r=await fetch('/api/auth/forget/status',{cache:'no-store'});var d=await r.json();
    if(d.state==='wait_press'){var rem=(d.remainingMs/1000).toFixed(1);forgetBar.style.background='var(--warn)';forgetBar.style.width=Math.min(100,((5000-d.remainingMs)/5000)*100)+'%';forgetText.textContent='Press & hold BOOT button within '+rem+'s'}
    else if(d.state==='holding'){var held=(d.heldMs/1000).toFixed(1);forgetBar.style.background='var(--acc)';forgetBar.style.width=Math.min(100,(d.heldMs/10000)*100)+'%';forgetText.textContent='Keep holding BOOT button - '+held+'s / 10.0s'}
    else{clearInterval(forgetTimer);forgetTimer=null;forgetBtn.disabled=false;
      if(d.state==='done'){stopLockCountdown();forgetBar.style.background='var(--ok)';forgetBar.style.width='100%';forgetText.textContent='Reset complete!';loginBtn.disabled=false;document.getElementById('uName').value='esp';document.getElementById('uPass').value='';showAuthAlert('ok','All users erased! Default Admin: esp / 456456')}
      else{forgetBar.style.background='var(--err)';forgetText.textContent=d.message||'Reset cancelled.';showAuthAlert('err',d.message||'Hardware verification failed.')}
    }
  }catch(e){}
};
var startForgetFlow=async()=>{
  if(forgetTimer){clearInterval(forgetTimer);forgetTimer=null}
  forgetBtn.disabled=true;forgetBox.classList.remove('hidden');forgetBar.style.width='0%';forgetBar.style.background='var(--warn)';forgetText.textContent='Arming hardware reset...';
  try{
    var r=await fetch('/api/auth/forget/start',{method:'POST'});var d=await r.json();
    if(!r.ok||!d.ok){forgetBtn.disabled=false;forgetText.textContent=d.error||'Could not start forget process.';return}
    forgetTimer=setInterval(pollForgetStatus,200);pollForgetStatus();
  }catch(e){forgetBtn.disabled=false;forgetText.textContent='Request failed: '+e.message}
};
var uploadQueued=async()=>{
  if(!queued.length||!authToken)return;
  upBtn.disabled=true;clrBtn.disabled=true;logEl.textContent='';var okCount=0;
  for(var i=0;i<queued.length;i++){
    var f=queued[i];upStatus.textContent='Uploading '+(i+1)+'/'+queued.length+': '+f.name;upBar.style.width=Math.round((i/queued.length)*100)+'%';
    var fd=new FormData();fd.append('file',f,f.name);
    try{
      var r=await fetch('/api/fs/upload',{method:'POST',headers:authHeaders(),body:fd});
      if(r.status===401){lockUiToAuth('Session expired. Please sign in again.');return}
      var j=await r.json();
      if(r.ok&&j.ok){okCount++;addLog('[OK] '+j.path+' ('+fmtBytes(j.bytes)+')')}else addLog('[ERR] '+f.name+': '+(j.error||r.status));
    }catch(err){addLog('[ERR] '+f.name+': '+err.message)}
  }
  upBar.style.width='100%';upStatus.textContent='Done: '+okCount+'/'+queued.length+' uploaded.';clearQueue();await loadList();
};
var delFile=async(path)=>{if(!confirm('Delete '+path+'?'))return;var r=await fetch('/api/fs/delete?path='+encodeURIComponent(path),{method:'POST',headers:authHeaders()});if(r.status===401){lockUiToAuth('Session expired.');return}if(r.ok)await loadList()};
var rebootHub=async()=>{if(!confirm('Reboot device now?'))return;var r=await fetch('/api/fs/reboot',{method:'POST',headers:authHeaders()});if(r.status===401){lockUiToAuth('Session expired.');return}upStatus.textContent='Rebooting...'};
checkAuthStatus();
</script>
</body>
</html>)rawliteral";