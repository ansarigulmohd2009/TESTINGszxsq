// ── CONFIG ──────────────────────────────────────────────────────────────────
const googleScriptUrl = "https://script.google.com/macros/s/AKfycbxhVISVD8xDuKmKNdGNKpKi-6Z3bdKL35KTtDmtOG914xWkS0MRxNty5n5TZwAeW3sFAA/exec";
// BOQ Quotation only: stored through this Google Apps Script web app. Everything else uses googleScriptUrl above.
const BOQ_SCRIPT_URL = "https://script.google.com/macros/s/AKfycbxhVISVD8xDuKmKNdGNKpKi-6Z3bdKL35KTtDmtOG914xWkS0MRxNty5n5TZwAeW3sFAA/exec";

// Sent with every login attempt so validateLoginSecret() on the backend can
// reject requests that never went through this app's own login form (e.g.
// a bot hitting checkLogin blindly). NOTE: this file is public — anyone can
// view-source and read this value, so it is NOT a real secret and must
// never be treated as one. Its only value is filtering out automated/blind
// login attempts that never fetched this page at all; it adds nothing
// against a targeted attacker. Must match the API_SECRET Script Property
// on the backend exactly, or login will always fail.
const LOGIN_SECRET = "f221bbb2b7cde1221b660b06173627c7edbbf3e17184c645";

// COMPANY is populated entirely from the server (Tenant record in GScript) —
// on login (doLogin) and on session-restore (init) via loadCompanyInfo().
// No business details are hardcoded on the frontend; empty strings below
// are just safe placeholders until the server responds.
let COMPANY = {
  name:'', address:'', gstin:'', state:'', stateCode:'',
  phone:'', email:'', website:'', bank:'',
  acctName:'', acctNo:'', ifsc:'', upi:'', pan:'', logo:'', signature:'', calendarId:'', stamp:'', watermark:'',
  watermarkSrc:'', watermarkStyle:'tilted', tagline:'', defaultPrintFormat:'default', navStyle:'classic',
  showSignStamp:true
};

function escapeHtml(text){return String(text==null?'':text).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function safeHtml(value){return escapeHtml(value);}
// For a value spliced into onclick="doThing('${v}')"-style inline handlers.
// Two different breakout risks stack here: a raw ' ends the JS string early
// (letting arbitrary JS run inside the handler), and a raw " ends the HTML
// attribute early (letting a whole new attribute/event-handler be injected).
// HTML-entity-decoding of attribute values happens BEFORE the browser parses
// the decoded text as the onclick handler's JS, so a backslash-escaped quote
// (\') is what has to survive to reach the JS parser — escaping ' as an
// HTML entity instead would just decode back to a raw ' first and defeat
// the point. Backslashes are escaped first so an existing backslash in the
// data can't interfere with the escapes this function itself adds.
function escapeForInlineHandler(v){
  return String(v==null?'':v).replace(/\\/g,'\\\\').replace(/'/g,"\\'").replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── STATE ────────────────────────────────────────────────────────────────────
let invState = {
  invoiceMeta:{ invoiceNo:'', date:new Date().toISOString().split('T')[0], challanNo:'', printFormat:'default', showSignStamp:true, showGstin:true },
  buyer:{ name:'', address:'', gstin:'', state:'Maharashtra', stateCode:'27', phone:'', email:'' },
  taxes:{ cgst:9, sgst:9, igst:0 },
  lineItems:[], isSaved:false, savedBuyers:[], buyerSearchTimeout:null,
  editMode:false, originalInvoiceNo:''
};
// Guarantees unique line-item ids even when several rows are created in the
// same millisecond (e.g. bulk-loading items while opening Edit Invoice/Challan).
let __gmeItemIdSeq=0;

// Live data — loaded from GAS, no dummy entries
let liveInvoices=[], liveCustomers=[], liveItems=[];

// ── AMC API HELPERS ───────────────────────────────────────────────────────────
function gasGetAMC(){
  const token=sessionStorage.getItem('gme_token')||'';
  return fetch(`${googleScriptUrl}?action=getAMCData&token=${encodeURIComponent(token)}`)
    .then(r=>r.json())
    .then(d=>{
      if(d.sessionExpired){doLogout();throw'session';}
      if(!d.success)throw d.message||'Failed to load AMC data';
      return d.contracts||[];
    });
}

function gasPostAMC(action,body){
  const payload=Object.assign({action,token:sessionStorage.getItem('gme_token')||''},body);
  return fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)})
    .then(r=>r.json())
    .then(d=>{
      if(d.sessionExpired){doLogout();throw'session';}
      return d;
    });
}

// ── AUTH ─────────────────────────────────────────────────────────────────────
function toggleLoginPwd(){ const f=document.getElementById('login-password'); f.type=(f.type==='password')?'text':'password'; }

async function doLogin(){
  const username=(document.getElementById('login-username').value||'').trim();
  const password=(document.getElementById('login-password').value||'').trim();
  const errBox=document.getElementById('login-error'); const btn=document.getElementById('login-btn');
  errBox.style.display='none';
  if(!username||!password){errBox.textContent='Please enter both username and password.';errBox.style.display='block';return;}
  btn.disabled=true;btn.textContent='Signing in…';
  try{
    // POST with credentials in the body — never GET/query-string, which
    // browsers/proxies can log or cache in plaintext.
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify({action:'checkLogin',username,password,secret:LOGIN_SECRET})});
    const data=await res.json();
    if(data.success){
      sessionStorage.setItem('gme_token',data.token); sessionStorage.setItem('gme_username',data.username);
      sessionStorage.setItem('gme_display',data.displayName||data.username);
      sessionStorage.setItem('gme_role',data.role||'Admin');
      boqLogin(username,password); // background sign-in to the BOQ script (separate session); never blocks login
      if(data.company){
        COMPANY=Object.assign({},COMPANY,data.company);
        sessionStorage.setItem('gme_company',JSON.stringify(COMPANY));
      }
      showApp(data.displayName||data.username);
    }else{
      errBox.textContent=data.message||'Invalid username or password.';errBox.style.display='block';
      document.getElementById('login-password').value=''; document.getElementById('login-password').focus();
    }
  }catch(err){errBox.textContent='Connection failed. Check your internet.';errBox.style.display='block';}
  finally{btn.disabled=false;btn.textContent='Sign In';}
}

// Pushes the current COMPANY object into every place it's shown in the UI
// (sidebar + Settings page). Print/email templates read COMPANY directly,
// so nothing else needs to change.
function applyCompanyToUI(){
  const sc=document.getElementById('sidebar-company'); if(sc) sc.textContent=COMPANY.name||'—';
  const map={
    'settings-name':COMPANY.name,'settings-gstin':COMPANY.gstin,'settings-phone':COMPANY.phone,
    'settings-bank':COMPANY.bank,'settings-acctno':COMPANY.acctNo,'settings-ifsc':COMPANY.ifsc,'settings-upi':COMPANY.upi,
    'settings-website':COMPANY.website,'settings-email':COMPANY.email
  };
  Object.keys(map).forEach(id=>{const el=document.getElementById(id); if(el) el.value=map[id]||'';});
  const addr=document.getElementById('settings-address'); if(addr) addr.value=COMPANY.address||'';
  const state=document.getElementById('settings-state'); if(state) state.value=COMPANY.state?(COMPANY.state+(COMPANY.stateCode?' (Code: '+COMPANY.stateCode+')':'')):'';
  const calId=document.getElementById('settings-calendar-id'); if(calId) calId.value=COMPANY.calendarId||'';
  const tagline=document.getElementById('settings-tagline'); if(tagline) tagline.value=COMPANY.tagline||'';
  syncFmtPicker('settings-default-format',COMPANY.defaultPrintFormat);
  syncFmtPicker('settings-nav-style',COMPANY.navStyle);
  applyNavStyle(COMPANY.navStyle);
  const showSignStampEl=document.getElementById('settings-show-sign-stamp'); if(showSignStampEl) showSignStampEl.checked=COMPANY.showSignStamp!==false;
  ['logo','signature','stamp'].forEach(field=>{
    const val=COMPANY[field]||'';
    const valInput=document.getElementById('settings-'+field+'-value'); if(valInput) valInput.value=val;
    renderBrandingPreview(field, val);
  });
  const wmInput=document.getElementById('settings-watermark-value'); if(wmInput) wmInput.value=COMPANY.watermark||'';
  const wmSrcInput=document.getElementById('settings-watermarksrc-value');
  if(wmSrcInput){ wmSrcInput.value=COMPANY.watermarkSrc||''; renderBrandingPreview('watermarksrc', COMPANY.watermarkSrc||''); }
  const style=COMPANY.watermarkStyle||'tilted';
  const styleRadio=document.querySelector('input[name="settings-watermark-style"][value="'+style+'"]');
  if(styleRadio) styleRadio.checked=true;
}

// Shows the currently-saved (or just-uploaded) image for a branding field,
// framed on a white swatch so a transparent signature/stamp previews the
// same way it'll actually look sitting on a white invoice — this app's own
// theme is dark, which would otherwise make that hard to judge.
function renderBrandingPreview(field, dataUrl){
  const el=document.getElementById('settings-'+field+'-preview');
  if(!el) return;
  el.innerHTML=dataUrl
    ? `<div style="display:inline-block;background:#fff;padding:6px;border-radius:8px;"><img src="${dataUrl}" style="max-width:120px;max-height:80px;display:block;"></div>`
    : '';
}

function saveCalendarSettings(){
  const calendarId=(document.getElementById('settings-calendar-id').value||'').trim();
  const btn=document.getElementById('settings-calendar-save-btn');
  btn.disabled=true; btn.textContent='Saving…';
  gasPostAMC('saveCompanySettings',{data:{
    pan:COMPANY.pan||'', logo:COMPANY.logo||'', signature:COMPANY.signature||'',
    stamp:COMPANY.stamp||'', watermark:COMPANY.watermark||'', calendarId,
    watermarkSrc:COMPANY.watermarkSrc||'', watermarkStyle:COMPANY.watermarkStyle||'tilted',
    tagline:COMPANY.tagline||'', defaultPrintFormat:COMPANY.defaultPrintFormat||'default',
    navStyle:COMPANY.navStyle||'classic', showSignStamp:COMPANY.showSignStamp!==false
  }}).then(d=>{
    btn.disabled=false; btn.textContent='Save';
    if(d.success){
      COMPANY.calendarId=calendarId;
      sessionStorage.setItem('gme_company',JSON.stringify(COMPANY));
      showToast('Calendar settings saved.','success');
    } else {
      showToast(d.message||'Save failed.','error');
    }
  }).catch(()=>{
    btn.disabled=false; btn.textContent='Save';
    showToast('Save failed — check connection.','error');
  });
}

// ── BRANDING (Logo / Signature / Stamp) ─────────────────────────────────────
// Removes a photo's background by sampling the average color of its four
// corners and making close-matching pixels transparent — safe to assume for
// a signature (ink on a plain page) or a stamp (art on one flat color), but
// NOT applied to Logo, which may legitimately be a multi-color image where
// the corners aren't "background" at all.
// darkenFactor (0..1) scales down the RGB of every non-background pixel —
// baked into the stored PNG once here, rather than a CSS filter applied at
// render time, since the same processed image is reused as-is by the
// browser print engine AND the server-side (Google Drive) PDF renderer for
// WhatsApp/Email — a render-time filter would need separate support in both
// places and Drive's HTML-to-PDF converter isn't confirmed to honor it.
function chromaKeyToTransparentPng(img, threshold, darkenFactor){
  const canvas=document.createElement('canvas');
  canvas.width=img.naturalWidth; canvas.height=img.naturalHeight;
  const ctx=canvas.getContext('2d');
  ctx.drawImage(img,0,0);
  const frame=ctx.getImageData(0,0,canvas.width,canvas.height);
  const d=frame.data, w=canvas.width, h=canvas.height;
  const corners=[0, (w-1)*4, (h-1)*w*4, ((h-1)*w+(w-1))*4];
  let br=0,bg=0,bb=0;
  corners.forEach(i=>{ br+=d[i]; bg+=d[i+1]; bb+=d[i+2]; });
  br/=4; bg/=4; bb/=4;
  const keep=1-(darkenFactor||0);
  for(let i=0;i<d.length;i+=4){
    const dr=d[i]-br, dg=d[i+1]-bg, db=d[i+2]-bb;
    if(Math.sqrt(dr*dr+dg*dg+db*db)<threshold){ d[i+3]=0; continue; }
    if(darkenFactor){ d[i]*=keep; d[i+1]*=keep; d[i+2]*=keep; }
  }
  ctx.putImageData(frame,0,0);
  return canvas.toDataURL('image/png');
}

// Builds a faint, optionally-rotated watermark from the tenant's own
// uploaded watermark image (a separate upload from Logo) — baked into the
// PNG's own pixels ONCE here (rotation via canvas + a fixed alpha per
// pixel), rather than a live CSS transform/opacity applied at print time.
// That's deliberate: this same processed image is later embedded as a
// plain background-image by BOTH the browser print engine and the
// server-side (Google Drive) PDF renderer for WhatsApp/Email, and Drive's
// HTML-to-PDF converter has already shown it doesn't reliably handle
// position:absolute + transform (see LedgerPrintGas's header comment) —
// a live rotation there risks the same stray-line/broken-border bug. Baking
// the rotation into pixels means both renderers just need a plain, safe
// background-image with no transform at all. angleDeg=0 (the "Straight"
// style) still goes through this same rotate step — trivially, since
// rotating by 0 is a no-op — so both styles share one code path.
// The canvas is sized to the rotated image's full bounding box (not the
// original width/height) so corners don't get clipped off by the rotation.
function makeWatermarkImage(img, angleDeg, opacity){
  const rad=angleDeg*Math.PI/180;
  const w=img.naturalWidth||img.width, h=img.naturalHeight||img.height;
  const cos=Math.abs(Math.cos(rad)), sin=Math.abs(Math.sin(rad));
  const bw=Math.ceil(w*cos+h*sin), bh=Math.ceil(w*sin+h*cos);
  const canvas=document.createElement('canvas');
  canvas.width=bw; canvas.height=bh;
  const ctx=canvas.getContext('2d');
  ctx.translate(bw/2, bh/2);
  ctx.rotate(rad);
  ctx.globalAlpha=opacity;
  ctx.drawImage(img, -w/2, -h/2, w, h);
  return canvas.toDataURL('image/png');
}

// Downscales (long side capped) and re-encodes so a phone-camera photo
// doesn't bloat the sheet cell it ends up stored in.
function loadAndResizeImage(dataUrl, maxDim){
  return new Promise((resolve,reject)=>{
    const img=new Image();
    img.onload=()=>{
      let w=img.width, h=img.height;
      if(w>maxDim||h>maxDim){ const scale=maxDim/Math.max(w,h); w=Math.round(w*scale); h=Math.round(h*scale); }
      const canvas=document.createElement('canvas');
      canvas.width=w; canvas.height=h;
      canvas.getContext('2d').drawImage(img,0,0,w,h);
      const resizedImg=new Image();
      resizedImg.onload=()=>resolve(resizedImg);
      resizedImg.src=canvas.toDataURL('image/png');
    };
    img.onerror=reject;
    img.src=dataUrl;
  });
}

function onBrandingImageSelected(input, field, removeBg){
  const file=input.files&&input.files[0];
  if(!file) return;
  const reader=new FileReader();
  reader.onload=e=>{
    loadAndResizeImage(e.target.result, 500).then(img=>{
      // Stamp ink often photographs faded/light — darken it a bit so it
      // reads clearly once printed; signatures are already dark ink, so
      // they're left untouched.
      const darkenFactor = field==='stamp' ? 0.3 : 0;
      const out=removeBg ? chromaKeyToTransparentPng(img, 60, darkenFactor) : img.src;
      document.getElementById('settings-'+field+'-value').value=out;
      renderBrandingPreview(field, out);
    });
  };
  reader.readAsDataURL(file);
}

function saveBrandingSettings(){
  const logo=document.getElementById('settings-logo-value').value||'';
  const signature=document.getElementById('settings-signature-value').value||'';
  const stamp=document.getElementById('settings-stamp-value').value||'';
  const tagline=(document.getElementById('settings-tagline').value||'').trim();
  const showSignStamp=document.getElementById('settings-show-sign-stamp').checked;
  const btn=document.getElementById('settings-branding-save-btn');
  btn.disabled=true; btn.textContent='Saving…';
  // Watermark has its own Save button/card now — pass the existing value
  // through unchanged so this save doesn't clobber it.
  gasPostAMC('saveCompanySettings',{data:{
    pan:COMPANY.pan||'', logo, signature, stamp, watermark:COMPANY.watermark||'',
    watermarkSrc:COMPANY.watermarkSrc||'', watermarkStyle:COMPANY.watermarkStyle||'tilted',
    calendarId:COMPANY.calendarId||'', tagline, defaultPrintFormat:COMPANY.defaultPrintFormat||'default',
    navStyle:COMPANY.navStyle||'classic', showSignStamp
  }}).then(d=>{
    btn.disabled=false; btn.textContent='Save';
    if(d.success){
      // Adopt the short Drive links the backend actually stored — not the
      // raw base64 this function sent — so sessionStorage (and the next
      // page load) hold the same short link the sheet cell has, not a
      // multi-hundred-KB data URI.
      const saved=d.company||{};
      COMPANY.logo=saved.logo||''; COMPANY.signature=saved.signature||''; COMPANY.stamp=saved.stamp||'';
      COMPANY.tagline=saved.tagline||''; COMPANY.defaultPrintFormat=saved.defaultPrintFormat||'default';
      COMPANY.navStyle=saved.navStyle||'classic'; COMPANY.showSignStamp=saved.showSignStamp!==false;
      document.getElementById('settings-logo-value').value=COMPANY.logo;
      document.getElementById('settings-signature-value').value=COMPANY.signature;
      document.getElementById('settings-stamp-value').value=COMPANY.stamp;
      document.getElementById('settings-tagline').value=COMPANY.tagline;
      syncFmtPicker('settings-default-format',COMPANY.defaultPrintFormat);
      syncFmtPicker('settings-nav-style',COMPANY.navStyle);
      applyNavStyle(COMPANY.navStyle);
      const ssEl=document.getElementById('settings-show-sign-stamp'); if(ssEl) ssEl.checked=COMPANY.showSignStamp!==false;
      sessionStorage.setItem('gme_company',JSON.stringify(COMPANY));
      showToast('Branding saved.','success');
    } else {
      showToast(d.message||'Save failed.','error');
    }
  }).catch(()=>{
    btn.disabled=false; btn.textContent='Save';
    showToast('Save failed — check connection.','error');
  });
}

// ── WATERMARK (separate image from Logo, with a tilted/straight style choice) ─
// The uploaded image is kept in its raw, unprocessed form (settings-
// watermarksrc-value) specifically so switching Tilted <-> Straight can
// recompute cleanly from the original photo instead of re-rotating an
// already-rotated/faded copy (which would compound the fade and, for a
// tilt->straight switch, leave the image sitting crooked with no way back).
const WATERMARK_ANGLES = { tilted: -22, straight: 0 };
const WATERMARK_OPACITY = 0.07;

function onWatermarkImageSelected(input){
  const file=input.files&&input.files[0];
  if(!file) return;
  const reader=new FileReader();
  reader.onload=e=>{
    loadAndResizeImage(e.target.result, 700).then(img=>{
      document.getElementById('settings-watermarksrc-value').value=img.src;
      renderBrandingPreview('watermarksrc', img.src);
      regenerateWatermarkFromSrc();
    });
  };
  reader.readAsDataURL(file);
}

function onWatermarkStyleChanged(style){
  regenerateWatermarkFromSrc();
}

function getSelectedWatermarkStyle(){
  const checked=document.querySelector('input[name="settings-watermark-style"]:checked');
  return (checked&&checked.value)||'tilted';
}

// Recomputes settings-watermark-value (the actual final image every print
// engine uses) from settings-watermarksrc-value (the raw upload) plus
// whichever style radio is currently selected. Safe to call any time either
// one changes; a no-op if nothing has been uploaded yet.
function regenerateWatermarkFromSrc(){
  const srcVal=document.getElementById('settings-watermarksrc-value').value||'';
  if(!srcVal) return;
  const style=getSelectedWatermarkStyle();
  const angle=WATERMARK_ANGLES[style]!=null?WATERMARK_ANGLES[style]:WATERMARK_ANGLES.tilted;
  const img=new Image();
  img.onload=()=>{
    document.getElementById('settings-watermark-value').value=makeWatermarkImage(img, angle, WATERMARK_OPACITY);
  };
  img.src=srcVal;
}

function saveWatermarkSettings(){
  const watermarkSrc=document.getElementById('settings-watermarksrc-value').value||'';
  const watermark=document.getElementById('settings-watermark-value').value||'';
  const watermarkStyle=getSelectedWatermarkStyle();
  const btn=document.getElementById('settings-watermark-save-btn');
  btn.disabled=true; btn.textContent='Saving…';
  // Pass every other branding field through unchanged — this save must not
  // clobber Logo/Signature/Stamp/PAN/Calendar/Tagline, same reasoning as
  // saveCalendarSettings().
  gasPostAMC('saveCompanySettings',{data:{
    pan:COMPANY.pan||'', logo:COMPANY.logo||'', signature:COMPANY.signature||'',
    stamp:COMPANY.stamp||'', calendarId:COMPANY.calendarId||'',
    watermarkSrc, watermarkStyle, watermark, tagline:COMPANY.tagline||'', defaultPrintFormat:COMPANY.defaultPrintFormat||'default',
    navStyle:COMPANY.navStyle||'classic', showSignStamp:COMPANY.showSignStamp!==false
  }}).then(d=>{
    btn.disabled=false; btn.textContent='Save';
    if(d.success){
      const saved=d.company||{};
      COMPANY.watermarkSrc=saved.watermarkSrc||''; COMPANY.watermarkStyle=saved.watermarkStyle||'tilted';
      COMPANY.watermark=saved.watermark||'';
      document.getElementById('settings-watermarksrc-value').value=COMPANY.watermarkSrc;
      document.getElementById('settings-watermark-value').value=COMPANY.watermark;
      sessionStorage.setItem('gme_company',JSON.stringify(COMPANY));
      showToast('Watermark saved.','success');
    } else {
      showToast(d.message||'Save failed.','error');
    }
  }).catch(()=>{
    btn.disabled=false; btn.textContent='Save';
    showToast('Save failed — check connection.','error');
  });
}

// Fetches the tenant's company/bank details fresh from the server —
// used on session-restore (page refresh) when sessionStorage doesn't
// already have a cached copy from the most recent login.
async function loadCompanyInfo(){
  const token=sessionStorage.getItem('gme_token')||'';
  if(!token) return;
  try{
    const res=await fetch(`${googleScriptUrl}?action=getCompanyInfo&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(data.success&&data.company){
      COMPANY=Object.assign({},COMPANY,data.company);
      sessionStorage.setItem('gme_company',JSON.stringify(COMPANY));
      applyCompanyToUI();
    }
  }catch(e){/* non-fatal — Settings/print will just show blanks until next successful load */}
}

function showApp(displayName){
  document.getElementById('login-overlay').classList.add('hidden');
  document.getElementById('app-shell').style.display='flex';
  const uname=displayName||sessionStorage.getItem('gme_display')||'Admin';
  document.getElementById('sidebar-username').textContent=uname;
  document.getElementById('sidebar-avatar').textContent=uname.substring(0,2).toUpperCase();
  applyRoleUI();
  applyCompanyToUI();
  loadDashboard();
}

// Admin: everything. Biller: create/edit/print/send documents, no Settings/
// Reports/Manage Users/Deletion Log/delete. Viewer: read-only everywhere —
// can browse every page including Reports, but every create/save/delete
// button is hidden (and the backend rejects the POST regardless, see
// index.js's role==='Viewer' check — this is just keeping the UI honest).
function currentRole(){ return sessionStorage.getItem('gme_role')||'Admin'; }
function applyRoleUI(){
  const role=currentRole();
  document.body.classList.remove('role-admin','role-biller','role-viewer');
  document.body.classList.add('role-'+role.toLowerCase());
  const adminOnlyNav=['nav-settings','nav-manageusers','nav-deletionlog'];
  adminOnlyNav.forEach(id=>{const el=document.getElementById(id);if(el)el.style.display=(role==='Admin')?'':'none';});
  const reportsNav=document.getElementById('nav-reports');
  if(reportsNav) reportsNav.style.display=(role==='Biller')?'none':'';
  const badge=document.getElementById('sidebar-role-badge'); if(badge) badge.textContent=role;
}

// Sidebar Style — a pure CSS reskin toggled by a body class, same pattern as
// the Print Format pickers. Nav items/onclick handlers never change; only
// their look does. Tooltips for the icon-only Compact style come from each
// button's own visible text (still in the DOM, just font-size:0'd), read
// once here rather than hand-adding title="" to ~15 buttons.
function applyNavStyle(style){
  style=['classic','compact','modern'].includes(style)?style:'classic';
  document.body.classList.remove('nav-style-classic','nav-style-compact','nav-style-modern');
  document.body.classList.add('nav-style-'+style);
  document.querySelectorAll('.nav-item').forEach(b=>{ if(!b.title) b.title=b.textContent.trim(); });
}

function doLogout(){
  // Best-effort server-side session revocation — fire-and-forget so the UI
  // never waits on it (and still logs the user out locally if offline).
  // Without this, "logout" only forgot the token client-side; the session
  // row stayed valid server-side until its TTL ran out.
  const token=sessionStorage.getItem('gme_token');
  if(token){
    try{
      fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify({action:'logout',token})}).catch(()=>{});
    }catch(e){}
  }
  sessionStorage.clear();
  ['login-username','login-password'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('login-error').style.display='none';
  document.getElementById('app-shell').style.display='none';
  document.getElementById('login-overlay').classList.remove('hidden');
  liveInvoices=[];liveCustomers=[];liveItems=[];
}

// ── NAVIGATION ───────────────────────────────────────────────────────────────
// ── MOBILE SIDEBAR ────────────────────────────────────────────────────────────
function toggleSidebar(){
  const sb=document.querySelector('.sidebar');
  const ov=document.getElementById('sidebar-overlay');
  sb.classList.toggle('open');
  ov.classList.toggle('show');
}
function closeSidebar(){
  document.querySelector('.sidebar').classList.remove('open');
  document.getElementById('sidebar-overlay').classList.remove('show');
}

function navigate(page){
  const role=currentRole();
  const adminOnlyPages=['settings','manageusers','deletionlog'];
  if(role!=='Admin'&&adminOnlyPages.includes(page)){ showToast('You do not have access to this page.','error'); page='dashboard'; }
  else if(role==='Biller'&&page==='reports'){ showToast('You do not have access to this page.','error'); page='dashboard'; }
  closeSidebar();
  // Hide all full-page forms and restore topbar
  ['page-new-invoice','page-new-challan','page-new-quotation','page-new-creditnote','page-new-certificate'].forEach(id=>{const el=document.getElementById(id);if(el)el.classList.add('page-hidden');});
  const bbar=document.getElementById('inv-bottom-bar');if(bbar)bbar.style.display='none';
  const cnbbar=document.getElementById('cn-bottom-bar');if(cnbbar)cnbbar.style.display='none';
  const nhdr=document.getElementById('inv-page-header');if(nhdr)nhdr.style.display='none';
  const chdr=document.getElementById('challan-page-header');if(chdr)chdr.style.display='none';
  const qhdr=document.getElementById('quotation-page-header');if(qhdr)qhdr.style.display='none';
  const cnhdr=document.getElementById('creditnote-page-header');if(cnhdr)cnhdr.style.display='none';
  const certhdr=document.getElementById('certificate-page-header');if(certhdr)certhdr.style.display='none';
  document.getElementById('main-topbar').style.display='';

  document.querySelectorAll('.nav-item').forEach(el=>el.classList.remove('active'));
  const btn=[...document.querySelectorAll('.nav-item')].find(el=>(el.getAttribute('onclick')||'').includes("navigate('"+page+"')"));
  if(btn) btn.classList.add('active');

  document.querySelectorAll('[id^="page-"]').forEach(el=>{
    if(el.id!=='page-new-invoice'&&el.id!=='page-new-challan'&&el.id!=='page-new-quotation'&&el.id!=='page-new-creditnote'&&el.id!=='page-new-certificate') el.classList.add('page-hidden');
  });
  const pg=document.getElementById('page-'+page);
  if(pg) pg.classList.remove('page-hidden');

  const titles={dashboard:'Dashboard',invoices:'Invoices',challans:'Challans',quotations:'Quotations',creditnotes:'Credit/Debit Notes',certificates:'Certificates',amc:'AMC Contracts',payments:'Payments',ledger:'Ledger',customers:'Customers',items:'Products & Services',reports:'Reports',deletionlog:'Deletion Log',manageusers:'Manage Users',settings:'Settings'};
  document.getElementById('topbar-title').textContent=titles[page]||page;

  // Toggle topbar action buttons
  const invBtn=document.getElementById('topbar-new-inv-btn');
  const chBtn=document.getElementById('topbar-new-challan-btn');
  const qtBtn=document.getElementById('topbar-new-quot-btn');
  const cnBtn=document.getElementById('topbar-new-cn-btn');
  const amcBtn=document.getElementById('topbar-new-amc-btn');
  const certBtn=document.getElementById('topbar-new-cert-btn');
  if(page==='challans'){   if(invBtn)invBtn.style.display='none'; if(chBtn)chBtn.style.display=''; if(qtBtn)qtBtn.style.display='none'; if(cnBtn)cnBtn.style.display='none'; if(amcBtn)amcBtn.style.display='none'; if(certBtn)certBtn.style.display='none'; }
  else if(page==='quotations'){ if(invBtn)invBtn.style.display='none'; if(chBtn)chBtn.style.display='none'; if(qtBtn)qtBtn.style.display=''; if(cnBtn)cnBtn.style.display='none'; if(amcBtn)amcBtn.style.display='none'; if(certBtn)certBtn.style.display='none'; }
  else if(page==='creditnotes'){ if(invBtn)invBtn.style.display='none'; if(chBtn)chBtn.style.display='none'; if(qtBtn)qtBtn.style.display='none'; if(cnBtn)cnBtn.style.display=''; if(amcBtn)amcBtn.style.display='none'; if(certBtn)certBtn.style.display='none'; }
  else if(page==='certificates'){ if(invBtn)invBtn.style.display='none'; if(chBtn)chBtn.style.display='none'; if(qtBtn)qtBtn.style.display='none'; if(cnBtn)cnBtn.style.display='none'; if(amcBtn)amcBtn.style.display='none'; if(certBtn)certBtn.style.display=''; }
  else if(page==='amc'){ if(invBtn)invBtn.style.display='none'; if(chBtn)chBtn.style.display='none'; if(qtBtn)qtBtn.style.display='none'; if(cnBtn)cnBtn.style.display='none'; if(amcBtn)amcBtn.style.display=''; if(certBtn)certBtn.style.display='none'; }
  else { if(invBtn)invBtn.style.display=''; if(chBtn)chBtn.style.display='none'; if(qtBtn)qtBtn.style.display='none'; if(cnBtn)cnBtn.style.display='none'; if(amcBtn)amcBtn.style.display='none'; if(certBtn)certBtn.style.display='none'; }

  if(page==='invoices')    loadAndRenderInvoices();
  if(page==='challans')    loadAndRenderChallans();
  if(page==='quotations')  loadAndRenderQuotations();
  if(page==='creditnotes') loadAndRenderCreditNotes();
  if(page==='certificates')loadAndRenderCertificates();
  if(page==='amc')         loadAndRenderAMC();
  if(page==='customers')   loadAndRenderCustomers();
  if(page==='items')       loadAndRenderItems();
  if(page==='deletionlog') loadAndRenderDeletionLog();
  if(page==='manageusers') loadAndRenderMyTenantUsers();
  if(page==='ledger')      loadAndRenderLedger();
}

// ── NEW INVOICE PAGE ──────────────────────────────────────────────────────────
function openNewInvoicePage(){
  // Hide regular topbar and all other pages
  document.getElementById('main-topbar').style.display='none';
  const chdr=document.getElementById('challan-page-header');if(chdr)chdr.style.display='none';
  const qhdr=document.getElementById('quotation-page-header');if(qhdr)qhdr.style.display='none';
  const cnhdr2=document.getElementById('creditnote-page-header');if(cnhdr2)cnhdr2.style.display='none';
  const certhdr2=document.getElementById('certificate-page-header');if(certhdr2)certhdr2.style.display='none';
  document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

  // Reset state
  invState.invoiceMeta={invoiceNo:'',date:new Date().toISOString().split('T')[0],challanNo:'',printFormat:COMPANY.defaultPrintFormat||'default',showSignStamp:COMPANY.showSignStamp!==false,showGstin:true};
  syncFmtPicker('inv-print-format',invState.invoiceMeta.printFormat);
  const invSsEl=document.getElementById('inv-show-sign-stamp'); if(invSsEl) invSsEl.checked=invState.invoiceMeta.showSignStamp;
  const invGstEl=document.getElementById('inv-show-gstin'); if(invGstEl) invGstEl.checked=invState.invoiceMeta.showGstin;
  setInvShowHsn(true);
  invState.buyer={name:'',address:'',gstin:'',state:'Maharashtra',stateCode:'27',phone:'',email:''};
  invState.taxes={cgst:9,sgst:9,igst:0};
  invState.lineItems=[];invState.isSaved=false;
  invState.editMode=false;invState.originalInvoiceNo='';
  const ititle=document.getElementById('inv-page-title');if(ititle)ititle.textContent='New Invoice';
  const hlbl=document.getElementById('header-save-btn-label');if(hlbl)hlbl.textContent='Save';
  const plbl=document.getElementById('page-save-btn-label');if(plbl)plbl.textContent='Save Invoice';
  const ss=document.getElementById('inv-save-status');if(ss){ss.textContent='● Unsaved';ss.style.color='var(--text3)';}

  // Reset fields
  ['inv-no','inv-challan','buyer-name','buyer-address','buyer-gstin','buyer-phone','buyer-email'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('inv-date').value=invState.invoiceMeta.date;
  document.getElementById('inv-gst-type').value='CGST_SGST';
  document.getElementById('buyer-state').value='Maharashtra';
  document.getElementById('tax-cgst').value=9; document.getElementById('tax-sgst').value=9; document.getElementById('tax-igst').value=0;
  document.getElementById('buyer-dropdown').style.display='none';
  document.getElementById('line-items').innerHTML='';
  document.getElementById('inv-no-status').textContent='';

  document.getElementById('inv-page-header').style.display='flex';
  document.getElementById('page-new-invoice').classList.remove('page-hidden');
  document.getElementById('inv-bottom-bar').style.display='flex';
  addLineItem(); recalc(); fetchNextInvoiceNo();
}

function closeNewInvoicePage(){
  document.getElementById('inv-page-header').style.display='none';
  document.getElementById('page-new-invoice').classList.add('page-hidden');
  document.getElementById('inv-bottom-bar').style.display='none';
  document.getElementById('main-topbar').style.display='';
  navigate('invoices');
}

// ── TOAST ────────────────────────────────────────────────────────────────────
function syncFmtPicker(name,value){
  const r=document.querySelector('input[name="'+name+'"][value="'+(value||'default')+'"]');
  if(r) r.checked=true;
}

function showToast(msg,type=''){
  const t=document.getElementById('toast');
  t.textContent=msg; t.className='toast'+(type?' '+type:''); t.classList.add('show');
  setTimeout(()=>t.classList.remove('show'),4000);
}

// ── MODALS ───────────────────────────────────────────────────────────────────
function openModal(id){document.getElementById(id).classList.add('open');}
function closeModal(id){document.getElementById(id).classList.remove('open');}
document.querySelectorAll('.modal-overlay').forEach(el=>{el.addEventListener('click',e=>{if(e.target===el)el.classList.remove('open');});});

// ── DASHBOARD (live from GAS) ─────────────────────────────────────────────────
async function loadDashboard(){
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const [res,payRes]=await Promise.all([
      fetch(`${googleScriptUrl}?action=getDashboard&token=${encodeURIComponent(token)}`).then(r=>r.json()),
      fetch(`${googleScriptUrl}?action=getPaymentsData&token=${encodeURIComponent(token)}`).then(r=>r.json())
    ]);
    const data=res;
    if(data.sessionExpired||payRes.sessionExpired){doLogout();return;}
    liveInvoices=data.invoices||[];
    livePayments=payRes.payments||[];
    if(liveInvoices.length){
      const total=liveInvoices.reduce((a,i)=>a+(parseFloat(i['Grand Total'])||0),0);
      const collected=livePayments.reduce((a,p)=>a+(parseFloat(p['Amount'])||0),0);
      const outstanding=Math.max(0,total-collected);
      document.getElementById('dash-total').textContent='₹'+total.toLocaleString('en-IN');
      document.getElementById('dash-total-sub').textContent=liveInvoices.length+' invoice(s)';
      document.getElementById('dash-collected').textContent='₹'+collected.toLocaleString('en-IN');
      document.getElementById('dash-outstanding').textContent='₹'+outstanding.toLocaleString('en-IN');
      document.getElementById('dash-out-sub').textContent=(outstanding>0?'pending':'all collected');
      document.getElementById('dash-count').textContent=liveInvoices.length;
      const recent=[...liveInvoices].reverse().slice(0,5);
      document.getElementById('recent-invoices-body').innerHTML=recent.map(inv=>`
        <tr>
          <td style="font-weight:600;color:var(--accent)">${escapeHtml(inv['Invoice No'])||'-'}</td>
          <td>${escapeHtml(inv['Buyer Name'])||'-'}</td>
          <td>${fmtDate(inv['Date'])}</td>
          <td style="font-weight:600">₹${parseFloat(inv['Grand Total']||0).toLocaleString('en-IN')}</td>
          <td>₹${parseFloat(inv['Tax Amount']||0).toLocaleString('en-IN')}</td>
        </tr>`).join('');
    }else{
      ['dash-total','dash-collected','dash-outstanding'].forEach(id=>document.getElementById(id).textContent='₹0');
      document.getElementById('dash-total-sub').textContent='0 invoices';
      document.getElementById('dash-out-sub').textContent='0 pending';
      document.getElementById('dash-count').textContent='0';
      document.getElementById('recent-invoices-body').innerHTML='<tr><td colspan="5"><div class="empty-state" style="padding:30px;"><h3>No invoices yet</h3><p>Create your first invoice using the New Invoice button.</p></div></td></tr>';
    }
    renderDashboardTrend(liveInvoices);
    renderDashboardTopCustomers(liveInvoices);
  }catch(e){
    document.getElementById('recent-invoices-body').innerHTML='<tr><td colspan="5" class="loading-row">Could not load data. Check connection.</td></tr>';
  }
  // Load AMC renewal widget (local, always available)
  loadDashboardAMC();
}

function renderDashboardTrend(invoices){
  const el=document.getElementById('dash-trend-chart');
  if(!el) return;
  const now=new Date();
  const months=[];
  for(let i=5;i>=0;i--){
    const d=new Date(now.getFullYear(),now.getMonth()-i,1);
    months.push({key:`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`,label:d.toLocaleDateString('en-IN',{month:'short'}),total:0});
  }
  const byKey={}; months.forEach(m=>{byKey[m.key]=m;});
  invoices.forEach(i=>{
    const dt=new Date(i['Date']||'');
    if(isNaN(dt)) return;
    const key=`${dt.getFullYear()}-${String(dt.getMonth()+1).padStart(2,'0')}`;
    if(byKey[key]) byKey[key].total+=parseFloat(i['Grand Total']||0);
  });
  const max=Math.max(...months.map(m=>m.total),1);
  const w=320,h=140,barW=32,gap=(w-barW*6)/7;
  let bars='';
  months.forEach((m,idx)=>{
    const x=gap+idx*(barW+gap);
    const barH=Math.max(Math.round((m.total/max)*90),m.total>0?3:0);
    const y=110-barH;
    bars+=`<rect x="${x}" y="${y}" width="${barW}" height="${barH}" rx="3" fill="var(--accent)" opacity="${m.total?1:0.25}"><title>${m.label}: ₹${m.total.toLocaleString('en-IN')}</title></rect>`;
    bars+=`<text x="${x+barW/2}" y="128" text-anchor="middle" font-size="10" fill="var(--text3)">${m.label}</text>`;
  });
  el.innerHTML=`<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:140px;">${bars}</svg>`;
}

function renderDashboardTopCustomers(invoices){
  const el=document.getElementById('dash-top-customers');
  if(!el) return;
  const map={};
  invoices.forEach(i=>{
    const n=i['Buyer Name']||'Unknown';
    map[n]=(map[n]||0)+(parseFloat(i['Grand Total'])||0);
  });
  const top=Object.entries(map).sort((a,b)=>b[1]-a[1]).slice(0,5);
  if(!top.length){ el.innerHTML='<div style="padding:20px;text-align:center;color:var(--text3);font-size:13px;">No invoices yet</div>'; return; }
  const max=top[0][1]||1;
  el.innerHTML=top.map(([name,total])=>`
    <div style="padding:8px 20px;">
      <div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px;">
        <span style="font-weight:600;color:var(--text);">${escapeHtml(name)}</span>
        <span style="color:var(--text2);">₹${total.toLocaleString('en-IN')}</span>
      </div>
      <div style="background:var(--border);border-radius:4px;height:6px;overflow:hidden;">
        <div style="background:var(--accent);height:100%;width:${Math.round(total/max*100)}%;"></div>
      </div>
    </div>`).join('');
}

// ── INVOICES TABLE (live from GAS) ─────────────────────────────────────────────
async function loadAndRenderInvoices(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('invoices-body').innerHTML='<tr><td colspan="6" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getDashboard&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveInvoices=data.invoices||[];
    renderInvoicesTable(liveInvoices);
  }catch(e){
    document.getElementById('invoices-body').innerHTML='<tr><td colspan="6" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderInvoicesTable(data){
  if(!data.length){
    document.getElementById('invoices-body').innerHTML='<tr><td colspan="6"><div class="empty-state" style="padding:30px;"><h3>No invoices found</h3><p>Create your first invoice.</p></div></td></tr>';
    return;
  }
  document.getElementById('invoices-body').innerHTML=[...data].reverse().map(inv=>{
    const no=escapeForInlineHandler(inv['Invoice No']);
    const phone=escapeForInlineHandler(inv['Buyer Phone']);
    const email=escapeForInlineHandler(inv['Buyer Email']);
    return`
    <tr>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(inv['Invoice No'])||'-'}</td>
      <td>${escapeHtml(inv['Buyer Name'])||'-'}</td>
      <td class="hide-mobile">${fmtDate(inv['Date'])}</td>
      <td style="font-weight:600">₹${parseFloat(inv['Grand Total']||0).toLocaleString('en-IN')}</td>
      <td class="hide-mobile">₹${parseFloat(inv['Tax Amount']||0).toLocaleString('en-IN')}</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:4px 10px;font-size:12px;" onclick="viewInvoice('${no}')">View</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="editInvoice('${no}')">Edit</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="reprintInvoice('${no}')">Reprint</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendInvoiceWhatsapp('${no}','${phone}')">WhatsApp</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendInvoiceEmailToBuyer('${no}','${email}')">Email</button>
        <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="deleteInvoice('${no}')">Delete</button>
      </td>
    </tr>`;}).join('');
}

function filterInvoices(val){
  const q=val.toLowerCase();
  renderInvoicesTable(liveInvoices.filter(i=>(i['Invoice No']||'').toLowerCase().includes(q)||(i['Buyer Name']||'').toLowerCase().includes(q)));
}

// ── LEDGER (Invoices + Credit/Debit Notes as debits/credits, Payments as credits) ──
let livePayments=[];
async function loadAndRenderLedger(){
  const sel=document.getElementById('ledger-buyer-select');
  sel.innerHTML='<option value="">Loading…</option>';
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const [invRes,noteRes,payRes]=await Promise.all([
      liveInvoices.length?Promise.resolve({invoices:liveInvoices}):fetch(`${googleScriptUrl}?action=getDashboard&token=${encodeURIComponent(token)}`).then(r=>r.json()),
      fetch(`${googleScriptUrl}?action=getCreditDebitNotesData&token=${encodeURIComponent(token)}`).then(r=>r.json()),
      fetch(`${googleScriptUrl}?action=getPaymentsData&token=${encodeURIComponent(token)}`).then(r=>r.json())
    ]);
    if(invRes.sessionExpired||noteRes.sessionExpired||payRes.sessionExpired){doLogout();return;}
    if(invRes.invoices) liveInvoices=invRes.invoices;
    liveCreditNotes=noteRes.notes||liveCreditNotes;
    livePayments=payRes.payments||[];
  }catch(e){}

  const names=new Set();
  liveInvoices.forEach(i=>{if(i['Buyer Name'])names.add(i['Buyer Name']);});
  liveCreditNotes.forEach(n=>{if(n['Buyer Name'])names.add(n['Buyer Name']);});
  livePayments.forEach(p=>{if(p['Buyer Name'])names.add(p['Buyer Name']);});
  const sorted=[...names].sort((a,b)=>a.localeCompare(b));
  const prev=sel.value;
  sel.innerHTML='<option value="">Select a customer…</option>'+sorted.map(n=>`<option value="${escapeHtml(n)}">${escapeHtml(n)}</option>`).join('');
  if(prev&&sorted.includes(prev)){ sel.value=prev; renderLedgerForBuyer(prev); }
  else{
    document.getElementById('ledger-summary').style.display='none';
    document.getElementById('ledger-table-card').style.display='none';
    document.getElementById('ledger-empty').style.display='';
  }
}

function renderLedgerForBuyer(name){
  if(!name){
    document.getElementById('ledger-summary').style.display='none';
    document.getElementById('ledger-table-card').style.display='none';
    document.getElementById('ledger-empty').style.display='';
    return;
  }
  const txns=[];
  liveInvoices.filter(i=>i['Buyer Name']===name).forEach(i=>txns.push({
    date:i['Date']||'', sortDate:new Date(i['Date']||0).getTime()||0, type:'Invoice', ref:i['Invoice No']||'',
    debit:parseFloat(i['Grand Total']||0), credit:0
  }));
  liveCreditNotes.filter(n=>n['Buyer Name']===name).forEach(n=>{
    const amt=parseFloat(n['Grand Total']||0);
    const isCredit=(n['Note Type']||'CREDIT')==='CREDIT';
    txns.push({
      date:n['Date']||'', sortDate:new Date(n['Date']||0).getTime()||0,
      type:isCredit?'Credit Note':'Debit Note', ref:n['Note No']||'',
      debit:isCredit?0:amt, credit:isCredit?amt:0
    });
  });
  livePayments.filter(p=>p['Buyer Name']===name).forEach(p=>txns.push({
    date:p['Date']||'', sortDate:new Date(p['Date']||0).getTime()||0,
    type:'Payment ('+(p['Mode']||'Cash')+')', ref:p['Against Invoice No']||p['Notes']||'-',
    debit:0, credit:parseFloat(p['Amount']||0)
  }));
  txns.sort((a,b)=>a.sortDate-b.sortDate);

  let balance=0, totalDebit=0, totalCredit=0;
  const rows=txns.map(t=>{
    balance+=t.debit-t.credit; totalDebit+=t.debit; totalCredit+=t.credit;
    return `<tr>
      <td>${fmtDate(t.date)}</td>
      <td>${escapeHtml(t.type)}</td>
      <td>${escapeHtml(t.ref)}</td>
      <td class="r">${t.debit?'₹'+t.debit.toLocaleString('en-IN',{minimumFractionDigits:2}):''}</td>
      <td class="r">${t.credit?'₹'+t.credit.toLocaleString('en-IN',{minimumFractionDigits:2}):''}</td>
      <td class="r" style="font-weight:600;">₹${balance.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
    </tr>`;
  }).join('');

  document.getElementById('ledger-body').innerHTML=rows||'<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--text3);">No transactions for this customer yet.</td></tr>';
  document.getElementById('ledger-total-invoiced').textContent='₹'+totalDebit.toLocaleString('en-IN');
  document.getElementById('ledger-total-paid').textContent='₹'+totalCredit.toLocaleString('en-IN');
  document.getElementById('ledger-balance').textContent='₹'+balance.toLocaleString('en-IN');
  document.getElementById('ledger-summary').style.display='';
  document.getElementById('ledger-table-card').style.display='';
  document.getElementById('ledger-empty').style.display='none';
}

function openRecordPaymentModal(buyerName){
  document.getElementById('pmt-buyer').value=buyerName||document.getElementById('ledger-buyer-select').value||'';
  document.getElementById('pmt-amount').value='';
  document.getElementById('pmt-date').value=new Date().toISOString().split('T')[0];
  document.getElementById('pmt-mode').value='Cash';
  document.getElementById('pmt-invoice').value='';
  document.getElementById('pmt-notes').value='';
  openModal('payment-modal');
}

function saveLedgerPayment(){
  const buyerName=document.getElementById('pmt-buyer').value.trim();
  const amount=parseFloat(document.getElementById('pmt-amount').value)||0;
  if(!buyerName){showToast('Customer name is required.','error');return;}
  if(!(amount>0)){showToast('Enter a valid amount.','error');return;}
  const btn=document.getElementById('pmt-save-btn'); btn.disabled=true; btn.textContent='Saving…';
  const data={
    buyerName, amount,
    date:document.getElementById('pmt-date').value,
    mode:document.getElementById('pmt-mode').value,
    againstInvoiceNo:document.getElementById('pmt-invoice').value.trim(),
    notes:document.getElementById('pmt-notes').value.trim()
  };
  const payload={action:'savePayment',token:sessionStorage.getItem('gme_token')||'',data};
  fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)})
    .then(r=>r.json()).then(d=>{
      btn.disabled=false; btn.textContent='Save Payment';
      if(d.sessionExpired){doLogout();return;}
      if(!d.success){showToast(d.message||'Failed to save payment.','error');return;}
      showToast('Payment recorded.','success');
      closeModal('payment-modal');
      loadAndRenderLedger().then(()=>{
        const s=document.getElementById('ledger-buyer-select');
        s.value=buyerName; renderLedgerForBuyer(buyerName);
      });
      loadDashboard();
    }).catch(()=>{btn.disabled=false; btn.textContent='Save Payment'; showToast('Network error.','error');});
}

// ── CUSTOMERS (live from GAS Buyers sheet) ────────────────────────────────────
async function loadAndRenderCustomers(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('customers-body').innerHTML='<tr><td colspan="6" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getBuyers&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveCustomers=data.buyers||[];
    renderCustomersTable(liveCustomers);
  }catch(e){
    document.getElementById('customers-body').innerHTML='<tr><td colspan="6" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderCustomersTable(customers){
  if(!customers.length){
    document.getElementById('customers-body').innerHTML='<tr><td colspan="6"><div class="empty-state" style="padding:30px;"><h3>No customers yet</h3><p>Add a customer using the button above, or save a buyer from the New Invoice page.</p></div></td></tr>';
    return;
  }
  document.getElementById('customers-body').innerHTML=customers.map(c=>`
    <tr>
      <td style="font-weight:600">${escapeHtml(c['Name']||c.name)||'-'}</td>
      <td style="font-family:monospace;font-size:12px;">${escapeHtml(c['GSTIN']||c.gstin)||'-'}</td>
      <td>${escapeHtml(c['Phone']||c.phone)||'-'}</td>
      <td style="color:var(--info);">${escapeHtml(c['Email']||c.email)||'-'}</td>
      <td>${escapeHtml(c['State']||c.state)||'-'}</td>
      <td style="font-size:11px;color:var(--text3);">${escapeHtml(c['Timestamp']||c.timestamp)||'-'}</td>
    </tr>`).join('');
}

function filterCustomers(val){
  const q=val.toLowerCase();
  renderCustomersTable(liveCustomers.filter(c=>(c['Name']||c.name||'').toLowerCase().includes(q)||(c['GSTIN']||c.gstin||'').toLowerCase().includes(q)));
}

function openNewCustomer(){
  ['cust-name','cust-gstin','cust-phone','cust-email','cust-address'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('cust-state').value='Maharashtra';
  document.getElementById('cust-state-code').value='27';
  openModal('customer-modal');
}

// Save customer → GAS addBuyer (same logic as Save Buyer in invoice)
async function saveCustomer(){
  const name=document.getElementById('cust-name').value.trim();
  if(!name){showToast('Please enter a customer name','error');return;}
  const btn=document.getElementById('cust-save-btn');
  btn.disabled=true;btn.textContent='Saving…';
  const payload={
    action:'addBuyer',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    data:{
      name, address:document.getElementById('cust-address').value.trim(),
      gstin:document.getElementById('cust-gstin').value.trim(),
      state:document.getElementById('cust-state').value.trim(),
      stateCode:document.getElementById('cust-state-code').value.trim(),
      phone:document.getElementById('cust-phone').value.trim(),
      email:document.getElementById('cust-email').value.trim()
    }
  };
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.result==='success'){
      showToast(`Customer "${name}" saved to Google Sheets!`,'success');
      closeModal('customer-modal'); loadAndRenderCustomers();
    }else{showToast('Error: '+(result.message||'Unknown error'),'error');}
  }catch(e){showToast('Could not reach Google Sheets.','error');}
  finally{btn.disabled=false;btn.textContent='Save Customer';}
}

// ── PRODUCTS / SERVICES (live from GAS Items sheet) ───────────────────────────
async function loadAndRenderItems(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('items-body').innerHTML='<tr><td colspan="7" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getItems&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveItems=data.items||[];
    renderItemsTable(liveItems);
  }catch(e){
    document.getElementById('items-body').innerHTML='<tr><td colspan="7" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderItemsTable(items){
  if(!items.length){
    document.getElementById('items-body').innerHTML='<tr><td colspan="7"><div class="empty-state" style="padding:30px;"><h3>No items yet</h3><p>Add a product or service using the button above.</p></div></td></tr>';
    return;
  }
  document.getElementById('items-body').innerHTML=items.map(it=>`
    <tr>
      <td style="font-weight:600">${escapeHtml(it['Name']||it.name)||'-'}</td>
      <td><span class="badge ${(it['Type']||it.type||'')==='Service'?'sent':'draft'}">${escapeHtml(it['Type']||it.type)||'-'}</span></td>
      <td style="font-family:monospace;font-size:12px;">${escapeHtml(it['HSN']||it.hsn)||'-'}</td>
      <td>${escapeHtml(it['Unit']||it.unit)||'-'}</td>
      <td style="font-weight:600">₹${parseFloat(it['Rate']||it.rate||0).toLocaleString('en-IN')}</td>
      <td>${escapeHtml(it['GST']||it.gst||0)}%</td>
      <td style="font-size:11px;color:var(--text3);">${escapeHtml(it['Timestamp']||it.timestamp)||'-'}</td>
    </tr>`).join('');
}

function filterItems(val){
  const q=val.toLowerCase();
  renderItemsTable(liveItems.filter(it=>(it['Name']||it.name||'').toLowerCase().includes(q)||(it['HSN']||it.hsn||'').toLowerCase().includes(q)));
}

function openNewItem(){
  ['item-name','item-hsn','item-rate'].forEach(id=>document.getElementById(id).value='');
  document.getElementById('item-type').value='Service';
  document.getElementById('item-unit').value='Nos';
  document.getElementById('item-gst').value='18';
  openModal('item-modal');
}

// Save item → GAS addItem action
async function saveItem(){
  const name=document.getElementById('item-name').value.trim();
  if(!name){showToast('Please enter an item name','error');return;}
  const btn=document.getElementById('item-save-btn');
  btn.disabled=true;btn.textContent='Saving…';
  const payload={
    action:'addItem',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    data:{
      name, type:document.getElementById('item-type').value,
      hsn:document.getElementById('item-hsn').value.trim(),
      unit:document.getElementById('item-unit').value,
      rate:parseFloat(document.getElementById('item-rate').value)||0,
      gst:document.getElementById('item-gst').value
    }
  };
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.result==='success'){
      showToast(`"${name}" saved to Google Sheets!`,'success');
      closeModal('item-modal'); loadAndRenderItems();
    }else{showToast('Error: '+(result.message||'Unknown error'),'error');}
  }catch(e){showToast('Could not reach Google Sheets.','error');}
  finally{btn.disabled=false;btn.textContent='Save Item';}
}

// ── REPORTS (live data) ───────────────────────────────────────────────────────
// ── REPORTS ───────────────────────────────────────────────────────────────────
let currentReportType = '';
let currentReportData = { headers:[], rows:[], title:'' };

function showReport(type){
  currentReportType = type;
  document.getElementById('report-output').style.display='block';
  const titles={
    'sales-register':'Sales Register',
    'gst-summary':'GSTR-1 / Tax Summary',
    'customer-wise':'Customer-wise Sales',
    'month-wise':'Month-wise Sales',
    'hsn-summary':'HSN Summary'
  };
  const title = titles[type]||type;
  document.getElementById('report-title').textContent = title;
  currentReportData.title = title;

  let html='';
  const fromVal=document.getElementById('report-from-date').value;
  const toVal=document.getElementById('report-to-date').value;
  const fromDate=fromVal?new Date(fromVal):null;
  const toDate=toVal?new Date(toVal):null;
  if(toDate) toDate.setHours(23,59,59,999);
  const invs=liveInvoices.filter(i=>{
    if(!fromDate&&!toDate) return true;
    const dt=new Date(i['Date']||'');
    if(isNaN(dt)) return true;
    if(fromDate&&dt<fromDate) return false;
    if(toDate&&dt>toDate) return false;
    return true;
  });

  if(!invs.length){
    html=(fromDate||toDate)
      ? '<div class="empty-state" style="padding:40px;"><h3>No invoices in this date range</h3><p>Try a wider From/To range or clear the filter.</p></div>'
      : '<div class="empty-state" style="padding:40px;"><h3>No invoice data yet</h3><p>Invoices saved to Google Sheets will appear in reports.</p></div>';
    currentReportData = {title, headers:[], rows:[]};

  }else if(type==='sales-register'){
    const headers=['Invoice #','Customer','Date','Taxable (₹)','Tax (₹)','Total (₹)'];
    const rows=[...invs].reverse().map(i=>[
      i['Invoice No']||'-',
      i['Buyer Name']||'-',
      fmtDate(i['Date']),
      parseFloat(i['Sub Total']||0).toFixed(2),
      parseFloat(i['Tax Amount']||0).toFixed(2),
      parseFloat(i['Grand Total']||0).toFixed(2)
    ]);
    const totSub=invs.reduce((a,i)=>a+(parseFloat(i['Sub Total'])||0),0);
    const totTax=invs.reduce((a,i)=>a+(parseFloat(i['Tax Amount'])||0),0);
    const totGrand=invs.reduce((a,i)=>a+(parseFloat(i['Grand Total'])||0),0);
    rows.push(['','','TOTAL',totSub.toFixed(2),totTax.toFixed(2),totGrand.toFixed(2)]);
    currentReportData={title,headers,rows};

    html=`<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>
      ${[...rows].slice(0,-1).map(r=>`<tr>
        <td style="font-weight:600;color:var(--accent)">${escapeHtml(r[0])}</td>
        <td>${escapeHtml(r[1])}</td><td>${r[2]}</td>
        <td>₹${parseFloat(r[3]).toLocaleString('en-IN')}</td>
        <td>₹${parseFloat(r[4]).toLocaleString('en-IN')}</td>
        <td style="font-weight:600">₹${parseFloat(r[5]).toLocaleString('en-IN')}</td>
      </tr>`).join('')}
      <tr style="background:var(--accent-light);font-weight:700;">
        <td colspan="3" style="text-align:right;padding-right:16px;">TOTAL</td>
        <td>₹${totSub.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${totTax.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td style="color:var(--accent);">₹${totGrand.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      </tr>
    </tbody></table>`;

  }else if(type==='gst-summary'){
    const headers=['Invoice #','Customer','Date','Taxable (₹)','CGST (₹)','SGST (₹)','IGST (₹)','Total Tax (₹)'];
    const rows=[...invs].reverse().map(i=>[
      i['Invoice No']||'-',
      i['Buyer Name']||'-',
      fmtDate(i['Date']),
      parseFloat(i['Sub Total']||0).toFixed(2),
      parseFloat(i['CGST Amount']||0).toFixed(2),
      parseFloat(i['SGST Amount']||0).toFixed(2),
      parseFloat(i['IGST Amount']||0).toFixed(2),
      parseFloat(i['Tax Amount']||0).toFixed(2)
    ]);
    const totSub=invs.reduce((a,i)=>a+(parseFloat(i['Sub Total'])||0),0);
    const totCgst=invs.reduce((a,i)=>a+(parseFloat(i['CGST Amount'])||0),0);
    const totSgst=invs.reduce((a,i)=>a+(parseFloat(i['SGST Amount'])||0),0);
    const totIgst=invs.reduce((a,i)=>a+(parseFloat(i['IGST Amount'])||0),0);
    const totTax=invs.reduce((a,i)=>a+(parseFloat(i['Tax Amount'])||0),0);
    rows.push(['','','TOTAL',totSub.toFixed(2),totCgst.toFixed(2),totSgst.toFixed(2),totIgst.toFixed(2),totTax.toFixed(2)]);
    currentReportData={title,headers,rows};

    html=`<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>
      ${[...rows].slice(0,-1).map(r=>`<tr>
        <td style="font-weight:600;color:var(--accent)">${escapeHtml(r[0])}</td>
        <td>${escapeHtml(r[1])}</td><td>${r[2]}</td>
        <td>₹${parseFloat(r[3]).toLocaleString('en-IN')}</td>
        <td>₹${parseFloat(r[4]).toLocaleString('en-IN')}</td>
        <td>₹${parseFloat(r[5]).toLocaleString('en-IN')}</td>
        <td>₹${parseFloat(r[6]).toLocaleString('en-IN')}</td>
        <td style="font-weight:600">₹${parseFloat(r[7]).toLocaleString('en-IN')}</td>
      </tr>`).join('')}
      <tr style="background:var(--accent-light);font-weight:700;">
        <td colspan="3" style="text-align:right;padding-right:16px;">TOTAL</td>
        <td>₹${totSub.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${totCgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${totSgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${totIgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td style="color:var(--accent);">₹${totTax.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      </tr>
    </tbody></table>`;

  }else if(type==='customer-wise'){
    const map={};
    invs.forEach(i=>{
      const k=i['Buyer Name']||'Unknown';
      if(!map[k])map[k]={taxable:0,tax:0,total:0,count:0};
      map[k].taxable+=parseFloat(i['Sub Total']||0);
      map[k].tax+=parseFloat(i['Tax Amount']||0);
      map[k].total+=parseFloat(i['Grand Total']||0);
      map[k].count++;
    });
    const sorted=Object.entries(map).sort((a,b)=>b[1].total-a[1].total);
    const headers=['Customer','Invoices','Taxable (₹)','Tax (₹)','Total (₹)'];
    const rows=sorted.map(([n,v])=>[n,v.count,v.taxable.toFixed(2),v.tax.toFixed(2),v.total.toFixed(2)]);
    const gtTotal=sorted.reduce((a,[,v])=>a+v.total,0);
    const gtTax=sorted.reduce((a,[,v])=>a+v.tax,0);
    const gtSub=sorted.reduce((a,[,v])=>a+v.taxable,0);
    rows.push(['TOTAL',invs.length,gtSub.toFixed(2),gtTax.toFixed(2),gtTotal.toFixed(2)]);
    currentReportData={title,headers,rows};

    html=`<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>
      ${sorted.map(([n,v])=>`<tr>
        <td style="font-weight:600">${escapeHtml(n)}</td>
        <td style="text-align:center;">${v.count}</td>
        <td>₹${v.taxable.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${v.tax.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td style="font-weight:600;color:var(--accent)">₹${v.total.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      </tr>`).join('')}
      <tr style="background:var(--accent-light);font-weight:700;">
        <td>TOTAL</td>
        <td style="text-align:center;">${invs.length}</td>
        <td>₹${gtSub.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${gtTax.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td style="color:var(--accent);">₹${gtTotal.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      </tr>
    </tbody></table>`;

  }else if(type==='month-wise'){
    const map={};
    invs.forEach(i=>{
      const raw=i['Date']||'';
      let dt=new Date(raw);
      if(isNaN(dt))dt=new Date();
      const key=`${dt.getFullYear()}-${String(dt.getMonth()+1).padStart(2,'0')}`;
      const label=dt.toLocaleDateString('en-IN',{month:'long',year:'numeric'});
      if(!map[key])map[key]={label,taxable:0,tax:0,cgst:0,sgst:0,igst:0,total:0,count:0};
      map[key].taxable+=parseFloat(i['Sub Total']||0);
      map[key].tax+=parseFloat(i['Tax Amount']||0);
      map[key].cgst+=parseFloat(i['CGST Amount']||0);
      map[key].sgst+=parseFloat(i['SGST Amount']||0);
      map[key].igst+=parseFloat(i['IGST Amount']||0);
      map[key].total+=parseFloat(i['Grand Total']||0);
      map[key].count++;
    });
    const sorted=Object.entries(map).sort((a,b)=>a[0].localeCompare(b[0]));
    const headers=['Month','Invoices','Taxable (₹)','CGST (₹)','SGST (₹)','IGST (₹)','Total Tax (₹)','Grand Total (₹)'];
    const rows=sorted.map(([,v])=>[v.label,v.count,v.taxable.toFixed(2),v.cgst.toFixed(2),v.sgst.toFixed(2),v.igst.toFixed(2),v.tax.toFixed(2),v.total.toFixed(2)]);
    const gtCount=sorted.reduce((a,[,v])=>a+v.count,0);
    const gtSub=sorted.reduce((a,[,v])=>a+v.taxable,0);
    const gtCgst=sorted.reduce((a,[,v])=>a+v.cgst,0);
    const gtSgst=sorted.reduce((a,[,v])=>a+v.sgst,0);
    const gtIgst=sorted.reduce((a,[,v])=>a+v.igst,0);
    const gtTax=sorted.reduce((a,[,v])=>a+v.tax,0);
    const gtTotal=sorted.reduce((a,[,v])=>a+v.total,0);
    rows.push(['TOTAL',gtCount,gtSub.toFixed(2),gtCgst.toFixed(2),gtSgst.toFixed(2),gtIgst.toFixed(2),gtTax.toFixed(2),gtTotal.toFixed(2)]);
    currentReportData={title,headers,rows};

    html=`<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>
      ${sorted.map(([,v])=>`<tr>
        <td style="font-weight:600">${v.label}</td>
        <td style="text-align:center;">${v.count}</td>
        <td>₹${v.taxable.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${v.cgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${v.sgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${v.igst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${v.tax.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td style="font-weight:600;color:var(--accent)">₹${v.total.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      </tr>`).join('')}
      <tr style="background:var(--accent-light);font-weight:700;">
        <td>TOTAL</td>
        <td style="text-align:center;">${gtCount}</td>
        <td>₹${gtSub.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${gtCgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${gtSgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${gtIgst.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td>₹${gtTax.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        <td style="color:var(--accent);">₹${gtTotal.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      </tr>
    </tbody></table>`;

  }else if(type==='hsn-summary'){
    const map={};
    invs.forEach(i=>{
      let items=[];
      try{ items=JSON.parse(i['Items (JSON)']||'[]'); }catch(e){}
      items.forEach(it=>{
        const hsn=it.hsn||'-';
        const gstPct=parseFloat(it.gstPct)||0;
        const key=hsn+'|'+gstPct;
        const qty=parseFloat(it.qty)||0;
        const taxable=parseFloat(it.amount)||(qty*(parseFloat(it.rate)||0));
        if(!map[key]) map[key]={hsn,gstPct,qty:0,unit:it.unit||'Nos',taxable:0};
        map[key].qty+=qty;
        map[key].taxable+=taxable;
      });
    });
    const sorted=Object.values(map).sort((a,b)=>String(a.hsn).localeCompare(String(b.hsn))||a.gstPct-b.gstPct);
    const headers=['HSN/SAC','GST %','Qty','Unit','Taxable Value (₹)','Tax Amount (₹)'];
    const rows=sorted.map(v=>[v.hsn,v.gstPct,v.qty,v.unit,v.taxable.toFixed(2),(v.taxable*v.gstPct/100).toFixed(2)]);
    const gtQty=sorted.reduce((a,v)=>a+v.qty,0);
    const gtTaxable=sorted.reduce((a,v)=>a+v.taxable,0);
    const gtTaxAmt=sorted.reduce((a,v)=>a+v.taxable*v.gstPct/100,0);
    rows.push(['TOTAL','',gtQty,'',gtTaxable.toFixed(2),gtTaxAmt.toFixed(2)]);
    currentReportData={title,headers,rows};

    if(!sorted.length){
      html='<div class="empty-state" style="padding:40px;"><h3>No HSN data yet</h3><p>Line items need an HSN/SAC code entered on the invoice.</p></div>';
    }else{
      html=`<table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>
        ${sorted.map(v=>`<tr>
          <td style="font-weight:600;font-family:monospace;">${escapeHtml(v.hsn)}</td>
          <td>${v.gstPct}%</td>
          <td style="text-align:center;">${v.qty}</td>
          <td>${escapeHtml(v.unit)}</td>
          <td>₹${v.taxable.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
          <td style="font-weight:600">₹${(v.taxable*v.gstPct/100).toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        </tr>`).join('')}
        <tr style="background:var(--accent-light);font-weight:700;">
          <td colspan="2">TOTAL</td>
          <td style="text-align:center;">${gtQty}</td>
          <td></td>
          <td>₹${gtTaxable.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
          <td style="color:var(--accent);">₹${gtTaxAmt.toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
        </tr>
      </tbody></table>`;
    }
  }

  document.getElementById('report-body').innerHTML=html;
  document.getElementById('report-output').scrollIntoView({behavior:'smooth',block:'nearest'});
}

// ── EXPORT EXCEL (CSV download) ───────────────────────────────────────────────
function exportReportExcel(){
  if(!currentReportData.headers.length){showToast('Please open a report first.','error');return;}
  const {title,headers,rows}=currentReportData;
  const escape=v=>`"${String(v).replace(/"/g,'""')}"`;
  const lines=[headers.map(escape).join(','),...rows.map(r=>r.map(escape).join(','))];
  const csv='\uFEFF'+lines.join('\r\n'); // BOM for Excel UTF-8
  const blob=new Blob([csv],{type:'text/csv;charset=utf-8;'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;
  a.download=`GME_${title.replace(/[^a-z0-9]/gi,'_')}_${new Date().toISOString().split('T')[0]}.csv`;
  document.body.appendChild(a);a.click();
  setTimeout(()=>{document.body.removeChild(a);URL.revokeObjectURL(url);},300);
  showToast('Excel file downloaded!','success');
}

// ── EXPORT PDF (print-quality A4 layout) ──────────────────────────────────────
function exportReportPDF(){
  if(!currentReportData.headers.length){showToast('Please open a report first.','error');return;}
  const {title,headers,rows}=currentReportData;
  const today=new Date().toLocaleDateString('en-IN',{day:'2-digit',month:'long',year:'numeric'});

  // Build table rows — last row is always the TOTAL row, style it differently
  const dataRows=rows.slice(0,-1);
  const totalRow=rows[rows.length-1];

  const thHtml=headers.map(h=>`<th>${h}</th>`).join('');
  const tdHtml=dataRows.map(r=>`<tr>${r.map((c,i)=>`<td style="${i===0?'font-weight:600;':''}">${c}</td>`).join('')}</tr>`).join('');
  const totHtml=`<tr class="total-row">${totalRow.map(c=>`<td><strong>${c}</strong></td>`).join('')}</tr>`;

  const htmlContent=`<!DOCTYPE html><html><head><meta charset="UTF-8">
<style>
@page{size:A4 landscape;margin:12mm 10mm;}
body{font-family:Arial,sans-serif;font-size:9px;color:#000;margin:0;}
h2{font-size:14px;margin:0 0 2px;text-transform:uppercase;letter-spacing:0.5px;}
.meta{font-size:9px;color:#555;margin-bottom:10px;}
table{width:100%;border-collapse:collapse;margin-top:8px;}
th{background:#2A2660;color:#fff;padding:6px 8px;font-size:8px;text-transform:uppercase;letter-spacing:0.4px;text-align:left;border:1px solid #444;}
td{padding:5px 8px;border:1px solid #ddd;font-size:9px;vertical-align:middle;}
tr:nth-child(even) td{background:#f5f5f8;}
.total-row td{background:#E8E6FF;font-weight:700;border-top:2px solid #7B72E9;color:#000;}
.footer{margin-top:10px;font-size:8px;color:#888;text-align:right;}
</style></head><body>
<h2>${COMPANY.name} — ${title}</h2>
<div class="meta">GSTIN: ${COMPANY.gstin} &nbsp;|&nbsp; ${COMPANY.address} &nbsp;|&nbsp; Generated: ${today}</div>
<table><thead><tr>${thHtml}</tr></thead><tbody>${tdHtml}${totHtml}</tbody></table>
<div class="footer">This is a computer-generated report. Subject to Maharashtra Jurisdiction.</div>
</body></html>`;

  const old=document.getElementById('_rpt_frame');if(old)old.parentNode.removeChild(old);
  const iframe=document.createElement('iframe');
  iframe.id='_rpt_frame';
  iframe.style.cssText='position:fixed;top:-9999px;left:-9999px;width:297mm;height:210mm;border:none;';
  iframe.onload=function(){setTimeout(()=>{iframe.contentWindow.focus();iframe.contentWindow.print();},350);};
  document.body.appendChild(iframe);
  const iDoc=iframe.contentDocument||iframe.contentWindow.document;
  iDoc.open();iDoc.write(htmlContent);iDoc.close();
}

// ── INVOICE NUMBER (GAS) ──────────────────────────────────────────────────────
function parseInvoiceNo(invNo){
  const match=String(invNo).trim().match(/^(.+?)\/(\d{2}-\d{2})\/(\d+)$/);
  if(!match)return null;
  return{prefix:match[1],year:match[2],serial:parseInt(match[3],10)};
}
function buildInvoiceNo(prefix,year,serial){return`${prefix}/${year}/${String(serial).padStart(3,'0')}`;}
function getCurrentFY(){const now=new Date();const y=now.getFullYear();const m=now.getMonth();const s=m>=3?y:y-1;return`${String(s).slice(-2)}-${String(s+1).slice(-2)}`;}

async function fetchNextInvoiceNo(){
  const spin=document.getElementById('inv-no-spin');
  const statusEl=document.getElementById('inv-no-status');
  const input=document.getElementById('inv-no');
  const token=sessionStorage.getItem('gme_token')||'';
  if(spin)spin.style.display='inline-block';
  if(statusEl)statusEl.textContent='Fetching from Sheets…';
  if(input)input.disabled=true;
  try{
    const res=await fetch(googleScriptUrl+'?action=getInvoiceNos&token='+encodeURIComponent(token));
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const fy=getCurrentFY();
    if(!data.invoiceNos||!data.invoiceNos.length){setInvoiceNo(buildInvoiceNo('INV',fy,1));if(statusEl)statusEl.textContent='✓ Sheet empty — starting at 001';return;}
    const parsed=data.invoiceNos.map(n=>parseInvoiceNo(n)).filter(p=>p&&p.year===fy);
    if(!parsed.length){setInvoiceNo(buildInvoiceNo('INV',fy,1));if(statusEl)statusEl.textContent=`✓ New FY ${fy} — starting at 001`;return;}
    const maxS=Math.max(...parsed.map(p=>p.serial));
    const last=parsed.find(p=>p.serial===maxS);
    setInvoiceNo(buildInvoiceNo(last.prefix,fy,maxS+1));
    if(statusEl)statusEl.textContent=`✓ Last was ${String(maxS).padStart(3,'0')} — auto-set next`;
  }catch(err){
    setInvoiceNo(buildInvoiceNo('INV',getCurrentFY(),1));
    if(statusEl)statusEl.textContent='⚠ Offline — defaulted to 001';
  }finally{
    if(spin)spin.style.display='none';if(input)input.disabled=false;
  }
}
function setInvoiceNo(val){invState.invoiceMeta.invoiceNo=val;invState.isSaved=false;const inp=document.getElementById('inv-no');if(inp)inp.value=val;}

// ── LINE ITEMS ────────────────────────────────────────────────────────────────
function addLineItem(){
  const id=Date.now()*1000+(++__gmeItemIdSeq%1000);
  invState.lineItems.push({id,desc:'',hsn:'',qty:1,unit:'Nos',rate:0,gstPct:18,amount:0});
  const tr=document.createElement('tr');
  tr.id='li-'+id;
  tr.innerHTML=`
    <td style="position:relative;">
      <div class="item-desc-wrap">
        <input type="text" value="" placeholder="Type to search or enter description…" style="width:100%;" autocomplete="off"
          oninput="updateLineItem(${id},'desc',this.value);onItemDescInput(${id},this.value,'inv');"
          onblur="setTimeout(()=>closeItemDropdown(${id},'inv'),180)"
          class="li-desc-${id}"/>
        <div class="item-dropdown" id="idrop-inv-${id}" style="display:none;"></div>
      </div>
    </td>
    <td><input type="text" value="" placeholder="HSN" style="width:100%;" oninput="updateLineItem(${id},'hsn',this.value)" class="li-hsn-${id}"/></td>
    <td><input type="number" value="1" min="0" style="width:100%;" oninput="updateLineItem(${id},'qty',this.value);recalcLine(${id});" class="li-qty-${id}"/></td>
    <td><select style="width:100%;" onchange="updateLineItem(${id},'unit',this.value)" class="li-unit-${id}"><option>Nos</option><option>Hrs</option><option>Pcs</option><option>Kg</option><option>Ltr</option><option>Box</option><option>Mtr</option></select></td>
    <td><input type="number" value="0" min="0" step="0.01" style="width:100%;" oninput="updateLineItem(${id},'rate',this.value);recalcLine(${id});" class="li-rate-${id}"/></td>
    <td><select style="width:100%;" onchange="updateLineItem(${id},'gstPct',this.value);recalc();" class="li-gst-${id}"><option>0</option><option>5</option><option>12</option><option selected>18</option><option>28</option></select></td>
    <td style="font-weight:600;text-align:right;padding-right:10px;" class="li-amt-${id}">₹0</td>
    <td><button class="remove-row" onclick="removeLineItem(${id})">✕</button></td>`;
  document.getElementById('line-items').appendChild(tr);
}
function updateLineItem(id,field,value){
  const item=invState.lineItems.find(i=>i.id===id);if(!item)return;
  item[field]=(field==='qty'||field==='rate'||field==='gstPct')?(parseFloat(value)||0):value;
  invState.isSaved=false;
}
function recalcLine(id){
  const item=invState.lineItems.find(i=>i.id===id);if(!item)return;
  item.amount=item.qty*item.rate;
  const el=document.querySelector('.li-amt-'+id);if(el)el.textContent='₹'+item.amount.toLocaleString('en-IN');
  recalc();
}
function removeLineItem(id){
  invState.lineItems=invState.lineItems.filter(i=>i.id!==id);
  const row=document.getElementById('li-'+id);if(row)row.remove();
  recalc();
}
function recalc(){
  invState.lineItems.forEach(item=>{item.amount=item.qty*item.rate;const el=document.querySelector('.li-amt-'+item.id);if(el)el.textContent='₹'+item.amount.toLocaleString('en-IN');});
  const sub=invState.lineItems.reduce((a,i)=>a+i.amount,0);
  const gstType=document.getElementById('inv-gst-type')?.value||'CGST_SGST';
  let cgstAmt=0,sgstAmt=0,igstAmt=0;
  if(gstType==='IGST'){igstAmt=sub*(invState.taxes.igst/100);}
  else if(gstType!=='NO_GST'){cgstAmt=sub*(invState.taxes.cgst/100);sgstAmt=sub*(invState.taxes.sgst/100);}
  const grand=Math.round(sub+cgstAmt+sgstAmt+igstAmt);
  document.getElementById('modal-subtotal').textContent='₹'+sub.toFixed(2);
  if(gstType==='NO_GST'){
    document.getElementById('modal-cgst-row').style.display='none';document.getElementById('modal-sgst-row').style.display='none';
    document.getElementById('modal-igst-row').style.display='none';
  }else if(gstType==='IGST'){
    document.getElementById('modal-cgst-row').style.display='none';document.getElementById('modal-sgst-row').style.display='none';
    document.getElementById('modal-igst-row').style.display='';
    document.getElementById('modal-igst-label').textContent=`IGST (${invState.taxes.igst}%)`;
    document.getElementById('modal-igst-amt').textContent='₹'+igstAmt.toFixed(2);
  }else{
    document.getElementById('modal-igst-row').style.display='none';
    document.getElementById('modal-cgst-row').style.display='';document.getElementById('modal-sgst-row').style.display='';
    document.getElementById('modal-cgst-label').textContent=`CGST (${invState.taxes.cgst}%)`;
    document.getElementById('modal-sgst-label').textContent=`SGST (${invState.taxes.sgst}%)`;
    document.getElementById('modal-cgst-amt').textContent='₹'+cgstAmt.toFixed(2);
    document.getElementById('modal-sgst-amt').textContent='₹'+sgstAmt.toFixed(2);
  }
  document.getElementById('modal-grand-total').textContent='₹'+grand.toLocaleString('en-IN');
  document.getElementById('modal-amount-words').textContent='INR '+numberToWords(grand);
  // Mirror to bottom action bar
  const bgEl=document.getElementById('bottom-grand-total');
  if(bgEl) bgEl.textContent='₹'+grand.toLocaleString('en-IN');
  const bwEl=document.getElementById('bottom-words');
  if(bwEl) bwEl.textContent=grand>0?'INR '+numberToWords(grand):'';
}
function getComputedTotals(){
  const sub=invState.lineItems.reduce((a,i)=>a+(parseFloat(i.qty)||0)*(parseFloat(i.rate)||0),0);
  const gstType=document.getElementById('inv-gst-type')?.value||'CGST_SGST';
  let cgstAmt=0,sgstAmt=0,igstAmt=0,cgstRate=0,sgstRate=0,igstRate=0;
  if(gstType==='NO_GST'){
    // Rates stay 0 (not invState.taxes.*) so a saved/printed No-GST bill
    // never shows a stale "@ 9%" label next to a ₹0.00 amount — switching
    // back to CGST+SGST/IGST later still has the originally-configured
    // rates, since invState.taxes itself is left untouched.
  }else if(gstType==='IGST'){igstAmt=sub*(invState.taxes.igst/100);igstRate=invState.taxes.igst;}
  else{cgstAmt=sub*(invState.taxes.cgst/100);sgstAmt=sub*(invState.taxes.sgst/100);cgstRate=invState.taxes.cgst;sgstRate=invState.taxes.sgst;}
  return{subTotal:sub,cgstAmt,sgstAmt,igstAmt,cgstRate,sgstRate,igstRate,grandTotal:Math.round(sub+cgstAmt+sgstAmt+igstAmt)};
}

// ── BUYER SEARCH (GAS) ────────────────────────────────────────────────────────
function updateBuyer(field,value){invState.buyer[field]=value;invState.isSaved=false;}
function closeBuyerDropdown(){document.getElementById('buyer-dropdown').style.display='none';document.getElementById('buyer-dropdown').innerHTML='';}
function renderBuyerDropdown(matches){
  const box=document.getElementById('buyer-dropdown');
  if(!matches.length){closeBuyerDropdown();return;}
  box.innerHTML=matches.map((b,i)=>`
    <div class="buyer-option" data-idx="${i}">
      <div class="buyer-option-name">${escapeHtml(b.name||b.Name||'')}</div>
      <div class="buyer-option-sub">${escapeHtml(b.address||b.Address||'')}${(b.gstin||b.GSTIN)?' · '+escapeHtml(b.gstin||b.GSTIN):''}</div>
    </div>`).join('');
  box.style.display='block';
  box.querySelectorAll('.buyer-option').forEach(el=>{
    el.addEventListener('mousedown',e=>{e.preventDefault();populateBuyerFields(matches[parseInt(el.dataset.idx)]);closeBuyerDropdown();showToast(`Buyer loaded`,'success');});
  });
}
function populateBuyerFields(b){
  invState.buyer={name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',stateCode:b.stateCode||b['State Code']||'27',phone:b.phone||b.Phone||'',email:b.email||b.Email||''};
  invState.isSaved=false;
  document.getElementById('buyer-name').value=invState.buyer.name;
  document.getElementById('buyer-address').value=invState.buyer.address;
  document.getElementById('buyer-gstin').value=invState.buyer.gstin;
  document.getElementById('buyer-state').value=invState.buyer.state;
  document.getElementById('buyer-phone').value=invState.buyer.phone;
  document.getElementById('buyer-email').value=invState.buyer.email;
}
async function onBuyerNameChange(val){
  invState.buyer.name=val;invState.isSaved=false;
  clearTimeout(invState.buyerSearchTimeout);closeBuyerDropdown();
  const query=val.trim();if(query.length<2)return;
  const local=invState.savedBuyers.filter(b=>(b.name||b.Name||'').toLowerCase().includes(query.toLowerCase()));
  if(local.length)renderBuyerDropdown(local);
  invState.buyerSearchTimeout=setTimeout(async()=>{
    const token=sessionStorage.getItem('gme_token')||'';
    try{
      const res=await fetch(`${googleScriptUrl}?action=searchBuyer&q=${encodeURIComponent(query)}&token=${encodeURIComponent(token)}`);
      const data=await res.json();
      if(data.sessionExpired){doLogout();return;}
      if(data.buyers&&data.buyers.length){
        const norm=data.buyers.map(b=>({name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',stateCode:b.stateCode||b['State Code']||'27',phone:b.phone||b.Phone||'',email:b.email||b.Email||''}));
        norm.forEach(b=>{const idx=invState.savedBuyers.findIndex(x=>(x.name||x.Name)===b.name);if(idx>=0)invState.savedBuyers[idx]=b;else invState.savedBuyers.push(b);});
        renderBuyerDropdown(norm);
      }else if(!local.length)closeBuyerDropdown();
    }catch(e){}
  },400);
}
document.addEventListener('click',e=>{if(!e.target.closest('#buyer-name')&&!e.target.closest('#buyer-dropdown'))closeBuyerDropdown();});

// ── SAVE BUYER (GAS) ──────────────────────────────────────────────────────────
async function handleSaveBuyer(){
  if(!invState.buyer.name.trim()){showToast('Please enter a buyer name','error');return;}
  const payload={action:'addBuyer',token:sessionStorage.getItem('gme_token')||'',username:sessionStorage.getItem('gme_username')||'Unknown',data:invState.buyer};
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.result==='success')showToast(`Buyer "${invState.buyer.name}" saved to Sheets!`,'success');
    else showToast('Saved. Sheet sync may have failed.','success');
  }catch(e){showToast('Could not reach Google Sheets.','error');}
}

// ── SAVE INVOICE (GAS) ────────────────────────────────────────────────────────
async function handleSaveToSheets(){
  if(invState.editMode){ return handleUpdateInvoiceToSheets(); }
  if(!invState.invoiceMeta.invoiceNo.trim()){showToast('Invoice No. is required.','error');return;}
  if(!invState.buyer.name.trim()){showToast('Buyer name is required.','error');return;}
  if(!invState.lineItems.length){showToast('Add at least one line item.','error');return;}
  invState.lineItems.forEach(item=>{item.amount=(parseFloat(item.qty)||0)*(parseFloat(item.rate)||0);});
  const totals=getComputedTotals();
  const btn=document.getElementById('page-save-btn');
  const hBtn=document.getElementById('header-save-btn');
  if(btn){btn.disabled=true;btn.textContent='Saving…';}
  if(hBtn){hBtn.disabled=true;hBtn.textContent='Saving…';}
  // No-GST: force every line's own gstPct to 0 too — otherwise the itemized
  // HSN-wise tax table would still show each item's originally-configured
  // rate (e.g. 18%) even though the doc-level totals show ₹0.00 tax.
  const _invNoGst=document.getElementById('inv-gst-type')?.value==='NO_GST';
  const cleanItems=invState.lineItems.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:parseFloat(item.qty)||0,rate:parseFloat(item.rate)||0,unit:item.unit||'Nos',gstPct:_invNoGst?0:(parseFloat(item.gstPct)||0),amount:parseFloat(item.amount)||0}));
  const payload={
    action:'addInvoice',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    data:{
      invoiceNo:invState.invoiceMeta.invoiceNo, date:invState.invoiceMeta.date, challanNo:invState.invoiceMeta.challanNo||'',
      companyName:COMPANY.name,
      buyerName:invState.buyer.name, buyerPhone:invState.buyer.phone||'', buyerEmail:invState.buyer.email||'',
      buyerAddress:invState.buyer.address||'', buyerGstin:invState.buyer.gstin||'',
      buyerState:invState.buyer.state||'Maharashtra', stateCode:invState.buyer.stateCode||'27',
      subTotal:totals.subTotal, cgstRate:totals.cgstRate, cgstAmount:totals.cgstAmt,
      sgstRate:totals.sgstRate, sgstAmount:totals.sgstAmt,
      igstRate:totals.igstRate, igstAmount:totals.igstAmt,
      taxAmount:totals.cgstAmt+totals.sgstAmt+totals.igstAmt, grandTotal:totals.grandTotal,
      items:cleanItems, printFormat:invState.invoiceMeta.printFormat||'default', showSignStamp:invState.invoiceMeta.showSignStamp!==false, showGstin:invState.invoiceMeta.showGstin!==false
    }
  };
  try{
    const response=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await response.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.result==='duplicate'){showToast(`Invoice "${invState.invoiceMeta.invoiceNo}" already exists!`,'error');}
    else if(result.result==='success'){
      invState.isSaved=true;
      const statusEl=document.getElementById('inv-save-status');
      if(statusEl){statusEl.textContent='✓ Saved';statusEl.style.color='var(--success)';}
      showToast(result.emailSent?'Invoice saved! 📧 PDF emailed.':'Invoice saved to Google Sheets.','success');
    }else{showToast('Error: '+(result.message||'Unknown response'),'error');}
  }catch(err){showToast('Database connection failed. Check internet.','error');}
  finally{
    if(btn){btn.disabled=false;btn.textContent='Save Invoice';}
    if(hBtn){hBtn.disabled=false;hBtn.textContent='Save';}
  }
}

// ── UPDATE EXISTING INVOICE (GAS) — overwrites the original Sheets row ───────
async function handleUpdateInvoiceToSheets(){
  if(!invState.invoiceMeta.invoiceNo.trim()){showToast('Invoice No. is required.','error');return;}
  if(!invState.buyer.name.trim()){showToast('Buyer name is required.','error');return;}
  if(!invState.lineItems.length){showToast('Add at least one line item.','error');return;}
  invState.lineItems.forEach(item=>{item.amount=(parseFloat(item.qty)||0)*(parseFloat(item.rate)||0);});
  const totals=getComputedTotals();
  const btn=document.getElementById('page-save-btn');
  const hBtn=document.getElementById('header-save-btn');
  const pLbl=document.getElementById('page-save-btn-label');
  const hLbl=document.getElementById('header-save-btn-label');
  if(btn)btn.disabled=true; if(hBtn)hBtn.disabled=true;
  if(pLbl)pLbl.textContent='Updating…'; if(hLbl)hLbl.textContent='Updating…';
  // No-GST: force every line's own gstPct to 0 too — otherwise the itemized
  // HSN-wise tax table would still show each item's originally-configured
  // rate (e.g. 18%) even though the doc-level totals show ₹0.00 tax.
  const _invNoGst=document.getElementById('inv-gst-type')?.value==='NO_GST';
  const cleanItems=invState.lineItems.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:parseFloat(item.qty)||0,rate:parseFloat(item.rate)||0,unit:item.unit||'Nos',gstPct:_invNoGst?0:(parseFloat(item.gstPct)||0),amount:parseFloat(item.amount)||0}));
  const payload={
    action:'updateInvoice',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    originalInvoiceNo:invState.originalInvoiceNo,
    data:{
      invoiceNo:invState.invoiceMeta.invoiceNo, date:invState.invoiceMeta.date, challanNo:invState.invoiceMeta.challanNo||'',
      companyName:COMPANY.name,
      buyerName:invState.buyer.name, buyerPhone:invState.buyer.phone||'', buyerEmail:invState.buyer.email||'',
      buyerAddress:invState.buyer.address||'', buyerGstin:invState.buyer.gstin||'',
      buyerState:invState.buyer.state||'Maharashtra', stateCode:invState.buyer.stateCode||'27',
      subTotal:totals.subTotal, cgstRate:totals.cgstRate, cgstAmount:totals.cgstAmt,
      sgstRate:totals.sgstRate, sgstAmount:totals.sgstAmt,
      igstRate:totals.igstRate, igstAmount:totals.igstAmt,
      taxAmount:totals.cgstAmt+totals.sgstAmt+totals.igstAmt, grandTotal:totals.grandTotal,
      items:cleanItems, printFormat:invState.invoiceMeta.printFormat||'default', showSignStamp:invState.invoiceMeta.showSignStamp!==false, showGstin:invState.invoiceMeta.showGstin!==false
    }
  };
  try{
    const response=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await response.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.result==='duplicate'){showToast(`Invoice "${invState.invoiceMeta.invoiceNo}" already exists.`,'error');}
    else if(result.result==='notfound'){showToast('Original invoice not found — it may have been deleted.','error');}
    else if(result.result==='success'){
      invState.isSaved=true;
      invState.originalInvoiceNo=invState.invoiceMeta.invoiceNo;
      const statusEl=document.getElementById('inv-save-status');
      if(statusEl){statusEl.textContent='✓ Updated';statusEl.style.color='var(--success)';}
      showToast('Invoice updated in Google Sheets.','success');
    }else{showToast('Error: '+(result.message||'Unknown response'),'error');}
  }catch(err){showToast('Database connection failed. Check internet.','error');}
  finally{
    if(btn)btn.disabled=false; if(hBtn)hBtn.disabled=false;
    if(pLbl)pLbl.textContent='Update Invoice'; if(hLbl)hLbl.textContent='Update';
  }
}

// ── PRINT — mirrors GAS buildInvoiceHtml exactly (Report-Reprint quality) ────
function handlePrint(){
  if(!invState.isSaved){showToast('Please save the invoice before printing!','error');return;}
  const t=getComputedTotals();
  printInvoiceHtml({
    invoiceNo:invState.invoiceMeta.invoiceNo, date:invState.invoiceMeta.date, challanNo:invState.invoiceMeta.challanNo||'',
    buyerName:invState.buyer.name, buyerAddress:invState.buyer.address, buyerGstin:invState.buyer.gstin,
    buyerState:invState.buyer.state, stateCode:invState.buyer.stateCode||'27',
    buyerPhone:invState.buyer.phone, buyerEmail:invState.buyer.email,
    subTotal:t.subTotal, cgstRate:t.cgstRate, sgstRate:t.sgstRate, igstRate:t.igstRate,
    cgstAmount:t.cgstAmt, sgstAmount:t.sgstAmt, igstAmount:t.igstAmt, grandTotal:t.grandTotal,
    items:invState.lineItems.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:item.qty,rate:item.rate,unit:item.unit||'Nos',amount:(parseFloat(item.qty)||0)*(parseFloat(item.rate)||0)})),
    printFormat:invState.invoiceMeta.printFormat||'default', showSignStamp:invState.invoiceMeta.showSignStamp!==false, showGstin:invState.invoiceMeta.showGstin!==false
  });
}

async function reprintInvoice(invoiceNo){
  showToast('Loading invoice for reprint…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getInvoiceByNo&invoiceNo=${encodeURIComponent(invoiceNo)}&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.invoice){showToast('Invoice not found.','error');return;}
    const inv=data.invoice;
    let items=[];try{items=JSON.parse(inv['Items (JSON)']||'[]');}catch(e){}
    printInvoiceHtml({
      invoiceNo:inv['Invoice No'], date:inv['Date'], challanNo:inv['Challan No']||'',
      buyerName:inv['Buyer Name'], buyerAddress:inv['Buyer Address'], buyerGstin:inv['Buyer GSTIN'],
      buyerState:inv['Buyer State']||'Maharashtra', stateCode:'27',
      buyerPhone:inv['Buyer Phone']||'', buyerEmail:inv['Buyer Email']||'',
      subTotal:inv['Sub Total'], cgstRate:inv['CGST Rate'], sgstRate:inv['SGST Rate'], igstRate:inv['IGST Rate'],
      cgstAmount:inv['CGST Amount'], sgstAmount:inv['SGST Amount'], igstAmount:inv['IGST Amount'],
      grandTotal:inv['Grand Total'], items, printFormat:inv['Print Format']||'default',
      showSignStamp:inv['Show Sign Stamp']!=='No', showGstin:inv['Show GSTIN']!=='No'
    });
  }catch(e){showToast('Failed to load invoice for print.','error');}
}

// Converts a date value coming back from Sheets (which may be a plain
// "YYYY-MM-DD" string or an ISO datetime string if the column auto-converted
// to a Date) into the format <input type="date"> expects.
function toDateInputValue(v){
  if(!v) return new Date().toISOString().split('T')[0];
  v=String(v);
  return v.includes('T') ? v.split('T')[0] : v;
}

// ── VIEW INVOICE (read-only) ─────────────────────────────────────────────────
let _viewedInvoiceData=null;
async function viewInvoice(invoiceNo){
  showToast('Loading invoice…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getInvoiceByNo&invoiceNo=${encodeURIComponent(invoiceNo)}&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.invoice){showToast('Invoice not found.','error');return;}
    const inv=data.invoice;
    let items=[];try{items=JSON.parse(inv['Items (JSON)']||'[]');}catch(e){}
    _viewedInvoiceData={
      invoiceNo:inv['Invoice No'], date:inv['Date'], challanNo:inv['Challan No']||'',
      buyerName:inv['Buyer Name'], buyerAddress:inv['Buyer Address'], buyerGstin:inv['Buyer GSTIN'],
      buyerState:inv['Buyer State']||'Maharashtra', stateCode:'27',
      buyerPhone:inv['Buyer Phone']||'', buyerEmail:inv['Buyer Email']||'',
      subTotal:inv['Sub Total'], cgstRate:inv['CGST Rate'], sgstRate:inv['SGST Rate'], igstRate:inv['IGST Rate'],
      cgstAmount:inv['CGST Amount'], sgstAmount:inv['SGST Amount'], igstAmount:inv['IGST Amount'],
      grandTotal:inv['Grand Total'], items
    };
    const cgstAmt=parseFloat(inv['CGST Amount']||0), sgstAmt=parseFloat(inv['SGST Amount']||0), igstAmt=parseFloat(inv['IGST Amount']||0);
    const itemsRowsHtml=items.map((it,i)=>`<tr><td>${i+1}</td><td>${escapeHtml(it.desc||'')}</td><td>${escapeHtml(it.hsn||'')}</td><td style="text-align:right;">${escapeHtml(it.qty)}</td><td style="text-align:right;">₹${parseFloat(it.rate||0).toFixed(2)}</td><td>${escapeHtml(it.unit||'Nos')}</td><td style="text-align:right;font-weight:600;">₹${parseFloat(it.amount||0).toLocaleString('en-IN')}</td></tr>`).join('');
    document.getElementById('invoice-view-body').innerHTML=`
      <div class="form-grid" style="margin-bottom:16px;">
        <div><div style="font-size:11px;color:var(--text3);">Invoice No.</div><div style="font-weight:600;">${escapeHtml(inv['Invoice No'])||'-'}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Date</div><div style="font-weight:600;">${fmtDate(inv['Date'])}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Challan No.</div><div style="font-weight:600;">${escapeHtml(inv['Challan No'])||'-'}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Saved By</div><div style="font-weight:600;">${escapeHtml(inv['Saved By'])||'-'}</div></div>
      </div>
      <div style="margin-bottom:16px;">
        <div style="font-size:11px;color:var(--text3);text-transform:uppercase;">Buyer (Bill To)</div>
        <div style="font-weight:600;">${escapeHtml(inv['Buyer Name'])||'-'}</div>
        <div style="font-size:13px;color:var(--text2);white-space:pre-line;">${escapeHtml(inv['Buyer Address'])||'-'}</div>
        <div style="font-size:12px;color:var(--text3);margin-top:2px;">GSTIN: ${escapeHtml(inv['Buyer GSTIN'])||'Unregistered'}${inv['Buyer Phone']?' · Ph: '+escapeHtml(inv['Buyer Phone']):''}${inv['Buyer Email']?' · '+escapeHtml(inv['Buyer Email']):''}</div>
      </div>
      <table class="items-table">
        <thead><tr><th>#</th><th>Description</th><th>HSN</th><th style="text-align:right;">Qty</th><th style="text-align:right;">Rate</th><th>Unit</th><th style="text-align:right;">Amount</th></tr></thead>
        <tbody>${itemsRowsHtml||'<tr><td colspan="7" style="text-align:center;color:var(--text3);">No items</td></tr>'}</tbody>
      </table>
      <div style="display:flex;justify-content:flex-end;margin-top:16px;">
        <div class="summary-box" style="min-width:280px;">
          <div class="summary-row"><span>Subtotal</span><span>₹${parseFloat(inv['Sub Total']||0).toLocaleString('en-IN')}</span></div>
          ${cgstAmt>0?`<div class="summary-row"><span>CGST (${escapeHtml(inv['CGST Rate'])}%)</span><span>₹${cgstAmt.toFixed(2)}</span></div><div class="summary-row"><span>SGST (${escapeHtml(inv['SGST Rate'])}%)</span><span>₹${sgstAmt.toFixed(2)}</span></div>`:''}
          ${igstAmt>0?`<div class="summary-row"><span>IGST (${escapeHtml(inv['IGST Rate'])}%)</span><span>₹${igstAmt.toFixed(2)}</span></div>`:''}
          <div class="summary-row total"><span>Grand Total</span><span>₹${parseFloat(inv['Grand Total']||0).toLocaleString('en-IN')}</span></div>
        </div>
      </div>`;
    openModal('invoice-view-modal');
  }catch(e){showToast('Failed to load invoice.','error');}
}
function printViewedInvoice(){ if(_viewedInvoiceData) printInvoiceHtml(_viewedInvoiceData); }

// ── BUYER-FACING SEND — WhatsApp click-to-chat + direct email ────────────────
// Both hit the backend to (re)build the invoice PDF; WhatsApp gets a Drive
// share-link baked into a pre-filled wa.me message, Email attaches the PDF
// straight to the buyer's inbox. Distinct from the automatic seller-copy
// email that already fires on every invoice save.

function sendInvoiceWhatsapp(invoiceNo, buyerPhone){
  // Sheet-backed fields can come back as numbers (e.g. a phone cell Sheets
  // auto-typed as numeric) — coerce to String() before any .replace()/.trim(),
  // which Numbers don't have.
  invoiceNo=String(invoiceNo||'').trim();
  buyerPhone=String(buyerPhone||'');
  if(!invoiceNo){ showToast('Invoice number missing.','error'); return; }
  const digits=buyerPhone.replace(/[^\d]/g,'');
  if(!digits){ showToast('No buyer phone on file for this invoice.','error'); return; }
  showToast('Preparing invoice PDF…');
  gasPostAMC('getInvoiceWhatsappLink',{invoiceNo}).then(d=>{
    if(!d.success){ showToast(d.message||'Could not prepare WhatsApp message.','error'); return; }
    const waDigits=String(d.phone||buyerPhone||'').replace(/[^\d]/g,'');
    const waPhone=waDigits.length===10?'91'+waDigits:waDigits;
    const text=`Hi ${d.buyerName||''}, please find your invoice ${invoiceNo} here: ${d.pdfUrl}`;
    window.open(`https://wa.me/${waPhone}?text=${encodeURIComponent(text)}`,'_blank');
  }).catch(()=>showToast('Failed to prepare WhatsApp message — check connection.','error'));
}

function sendInvoiceEmailToBuyer(invoiceNo, buyerEmail){
  invoiceNo=String(invoiceNo||'').trim();
  buyerEmail=String(buyerEmail||'').trim();
  if(!invoiceNo){ showToast('Invoice number missing.','error'); return; }
  if(!buyerEmail){ showToast('No buyer email on file for this invoice.','error'); return; }
  showToast('Sending invoice email…');
  gasPostAMC('sendInvoiceToBuyer',{invoiceNo}).then(d=>{
    showToast(d.message||(d.success?'Invoice emailed.':'Email failed.'), d.success?'success':'error');
  }).catch(()=>showToast('Failed to send email — check connection.','error'));
}

// ── DELETE — Admin-only on the backend; every deletion is logged (see the
// new Deletion Log page). No frontend role-hiding, same established
// pattern as deleteAMC/Company Settings — the backend rejects a non-Admin
// attempt with a clear message shown via the toast below.
function deleteInvoice(invoiceNo){
  invoiceNo=String(invoiceNo||'').trim();
  if(!invoiceNo){ showToast('Invoice number missing.','error'); return; }
  if(!confirm('Delete invoice '+invoiceNo+'? This cannot be undone.')) return;
  gasPostAMC('deleteInvoice',{invoiceNo}).then(d=>{
    if(d.success){
      showToast('Invoice deleted.','error');
      closeModal('invoice-view-modal');
      loadAndRenderInvoices();
      loadDashboard();
    } else {
      showToast(d.message||'Delete failed.','error');
    }
  }).catch(()=>showToast('Delete failed — check connection.','error'));
}

// ── EDIT INVOICE — loads a saved invoice into the New Invoice page for editing ─
async function editInvoice(invoiceNo){
  showToast('Loading invoice for edit…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getInvoiceByNo&invoiceNo=${encodeURIComponent(invoiceNo)}&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.invoice){showToast('Invoice not found.','error');return;}
    const inv=data.invoice;
    let items=[];try{items=JSON.parse(inv['Items (JSON)']||'[]');}catch(e){}

    // Hide regular topbar and all other pages — same as openNewInvoicePage
    document.getElementById('main-topbar').style.display='none';
    const chdr=document.getElementById('challan-page-header');if(chdr)chdr.style.display='none';
    const qhdr=document.getElementById('quotation-page-header');if(qhdr)qhdr.style.display='none';
    const cnhdr=document.getElementById('creditnote-page-header');if(cnhdr)cnhdr.style.display='none';
    document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

    // Populate state from the saved invoice
    invState.invoiceMeta={invoiceNo:inv['Invoice No']||'',date:toDateInputValue(inv['Date']),challanNo:inv['Challan No']||'',printFormat:inv['Print Format']||'default',showSignStamp:inv['Show Sign Stamp']!=='No',showGstin:inv['Show GSTIN']!=='No'};
    invState.buyer={name:inv['Buyer Name']||'',address:inv['Buyer Address']||'',gstin:inv['Buyer GSTIN']||'',state:inv['Buyer State']||'Maharashtra',stateCode:inv['State Code']||'27',phone:inv['Buyer Phone']||'',email:inv['Buyer Email']||''};
    const cgstRate=parseFloat(inv['CGST Rate']||0), sgstRate=parseFloat(inv['SGST Rate']||0), igstRate=parseFloat(inv['IGST Rate']||0);
    invState.taxes={cgst:cgstRate||9, sgst:sgstRate||9, igst:igstRate||0};
    invState.lineItems=[]; invState.isSaved=true;
    invState.editMode=true; invState.originalInvoiceNo=inv['Invoice No']||'';

    document.getElementById('inv-no').value=invState.invoiceMeta.invoiceNo;
    document.getElementById('inv-date').value=invState.invoiceMeta.date;
    document.getElementById('inv-challan').value=invState.invoiceMeta.challanNo;
    syncFmtPicker('inv-print-format',invState.invoiceMeta.printFormat);
    const invSsEl2=document.getElementById('inv-show-sign-stamp'); if(invSsEl2) invSsEl2.checked=invState.invoiceMeta.showSignStamp;
    const invGstEl2=document.getElementById('inv-show-gstin'); if(invGstEl2) invGstEl2.checked=invState.invoiceMeta.showGstin;
    document.getElementById('inv-gst-type').value=(!cgstRate&&!sgstRate&&!igstRate)?'NO_GST':(igstRate>0?'IGST':'CGST_SGST');
    document.getElementById('buyer-name').value=invState.buyer.name;
    document.getElementById('buyer-address').value=invState.buyer.address;
    document.getElementById('buyer-gstin').value=invState.buyer.gstin;
    document.getElementById('buyer-state').value=invState.buyer.state;
    document.getElementById('buyer-phone').value=invState.buyer.phone;
    document.getElementById('buyer-email').value=invState.buyer.email;
    document.getElementById('tax-cgst').value=invState.taxes.cgst;
    document.getElementById('tax-sgst').value=invState.taxes.sgst;
    document.getElementById('tax-igst').value=invState.taxes.igst;
    document.getElementById('buyer-dropdown').style.display='none';
    document.getElementById('line-items').innerHTML='';
    document.getElementById('inv-no-status').textContent='';

    items.forEach(it=>{
      addLineItem();
      const last=invState.lineItems[invState.lineItems.length-1];
      last.desc=it.desc||''; last.hsn=it.hsn||''; last.qty=parseFloat(it.qty)||0;
      last.unit=it.unit||'Nos'; last.rate=parseFloat(it.rate)||0; last.gstPct=parseFloat(it.gstPct)||18;
      const dEl=document.querySelector('.li-desc-'+last.id); if(dEl)dEl.value=last.desc;
      const hEl=document.querySelector('.li-hsn-'+last.id); if(hEl)hEl.value=last.hsn;
      const qEl=document.querySelector('.li-qty-'+last.id); if(qEl)qEl.value=last.qty;
      const uEl=document.querySelector('.li-unit-'+last.id); if(uEl)uEl.value=last.unit;
      const rEl=document.querySelector('.li-rate-'+last.id); if(rEl)rEl.value=last.rate;
      const gEl=document.querySelector('.li-gst-'+last.id); if(gEl)gEl.value=last.gstPct;
    });
    if(!items.length) addLineItem();

    const titleEl=document.getElementById('inv-page-title'); if(titleEl)titleEl.textContent='Edit Invoice — '+invState.invoiceMeta.invoiceNo;
    const hLbl=document.getElementById('header-save-btn-label'); if(hLbl)hLbl.textContent='Update';
    const pLbl=document.getElementById('page-save-btn-label'); if(pLbl)pLbl.textContent='Update Invoice';
    const ss=document.getElementById('inv-save-status'); if(ss){ss.textContent='✎ Editing saved invoice';ss.style.color='var(--text3)';}

    document.getElementById('inv-page-header').style.display='flex';
    document.getElementById('page-new-invoice').classList.remove('page-hidden');
    document.getElementById('inv-bottom-bar').style.display='flex';
    recalc();
    showToast('Invoice loaded — make changes and click Update.','success');
  }catch(e){showToast('Failed to load invoice for edit.','error');}
}

// Unified print engine — identical layout to GAS buildInvoiceHtml
// ═════════════════════════════════════════════════════════════════════════
// INVOICE PRINT — replaced 2026-08-12
// The previous printer measured a hidden iframe, then baked the measured
// pixel heights back into the markup. That is replaced below by a
// millimetre-based engine: no measurement pass, no measure frame, no popup
// mutation. Everything else in this application is untouched — handlePrint,
// reprintInvoice and printViewedInvoice still call printInvoiceHtml(data)
// with exactly the same object as before.
// ═════════════════════════════════════════════════════════════════════════
/* ============================================================================
   LEDGER PRINT ENGINE
   Drop-in replacement for printInvoiceHtml(data).

   Reads exactly the same `data` object the previous printer read, and the same
   COMPANY global. Nothing else in the application changes: handlePrint,
   reprintInvoice and printViewedInvoice keep calling printInvoiceHtml(data).

   What is different is how a page is laid out. There is no measurement pass
   and no hidden iframe. Every block height is a millimetre constant declared
   in GEO and written into the markup as an inline style, so the pagination
   arithmetic and the rendered sheet cannot drift apart. Line counts come from
   published Arial advance widths rather than from character counts or from
   offsetHeight, which does not predict print layout.

   Money is never recomputed. Sub total, CGST, SGST, IGST and grand total are
   printed exactly as supplied, so the paper always matches the saved record.
   ========================================================================== */
var LedgerPrint = (function () {
  'use strict';

  /* ---- print geometry, millimetres ------------------------------------- */
  /* A4 portrait 210x297 with an 8mm @page margin leaves 194x281mm. The page
     box is 279mm plus its 0.8mm outer rule, so 1.2mm is held back as a buffer
     against printer scaling. */
  var GEO = {
    pageW: 194, pageH: 279,
    titleH: 7, sellerH: 22, partiesH: 28, stripH: 6, contStripH: 12,
    tableHeadH: 6, rowH: 4.8, metaRowH: 3.2,
    taxHeadH: 5.2, taxRowH: 4.6, taxFootH: 5,
    totalsH: 24, wordsH: 9, bankH: 22, pageFootH: 5,
    pageBorder: 0.4, cellPadX: 1.2, descFontPt: 7.5, maxRowUnits: 3
  };

  /* ---- Arial / Helvetica advance widths, units per 1000 em -------------- */
  var AFM = (function () {
    var w = { 32:278,33:278,34:355,35:556,36:556,37:889,38:667,39:191,40:333,41:333,
      42:389,43:584,44:278,45:333,46:278,47:278,58:278,59:278,60:584,61:584,62:584,
      63:556,64:1015,91:278,92:278,93:278,94:469,95:556,96:333,123:334,124:260,125:334,126:584 };
    '0123456789'.split('').forEach(function (c) { w[c.charCodeAt(0)] = 556; });
    var up = { A:667,B:667,C:722,D:722,E:667,F:611,G:778,H:722,I:278,J:500,K:667,L:556,
      M:833,N:722,O:778,P:667,Q:778,R:722,S:667,T:611,U:722,V:667,W:944,X:667,Y:667,Z:611 };
    var lo = { a:556,b:556,c:500,d:556,e:556,f:278,g:556,h:556,i:222,j:222,k:500,l:222,
      m:833,n:556,o:556,p:556,q:556,r:333,s:500,t:278,u:556,v:500,w:722,x:500,y:500,z:500 };
    Object.keys(up).forEach(function (c) { w[c.charCodeAt(0)] = up[c]; });
    Object.keys(lo).forEach(function (c) { w[c.charCodeAt(0)] = lo[c]; });
    return w;
  })();
  var PT_TO_MM = 0.352778, DEFAULT_ADVANCE = 556;

  function textWidthMM(text, fontPt) {
    var s = String(text == null ? '' : text), u = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      u += (AFM[c] === undefined ? DEFAULT_ADVANCE : AFM[c]);
    }
    return u / 1000 * fontPt * PT_TO_MM;
  }

  /* Greedy word wrap, the rule a browser applies: break at spaces, and break
     inside a word only when the word alone is wider than the column. */
  function wrappedLineCount(text, widthMM, fontPt) {
    var words = String(text == null ? '' : text).trim().split(/\s+/).filter(Boolean);
    if (!words.length) return 1;
    var space = textWidthMM(' ', fontPt), lines = 1, used = 0;
    for (var i = 0; i < words.length; i++) {
      var w = textWidthMM(words[i], fontPt);
      if (w > widthMM) {
        if (used > 0) { lines++; used = 0; }
        var rows = Math.ceil(w / widthMM);
        lines += rows - 1;
        used = w - (rows - 1) * widthMM;
        continue;
      }
      var add = used === 0 ? w : space + w;
      if (used + add > widthMM) { lines++; used = w; } else { used += add; }
    }
    return lines;
  }

  /* ---- small utilities -------------------------------------------------- */
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c];
    });
  }
  function num(v) {
    var n = parseFloat(String(v == null ? '' : v).replace(/,/g, ''));
    return isFinite(n) ? n : 0;
  }
  function r2(n) { return Math.round((n + Number.EPSILON) * 100) / 100; }
  var nfIN = new Intl.NumberFormat('en-IN', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  function fmtNum(n) { return nfIN.format(r2(n)); }
  function fmtCur(n) { return '\u20B9' + nfIN.format(r2(n)); }

  var MON = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  function dmy(v) {
    if (!v) return '';
    var d = new Date(v);
    if (isNaN(d.getTime())) return String(v);
    return ('0' + d.getDate()).slice(-2) + '-' + MON[d.getMonth()] + '-' + d.getFullYear();
  }
  function fyOf(v) {
    var d = v ? new Date(v) : new Date();
    if (isNaN(d.getTime())) d = new Date();
    var y = d.getFullYear(), start = d.getMonth() >= 3 ? y : y - 1;
    return start + '-' + String(start + 1).slice(2);
  }

  /* ---- amount in Indian words ------------------------------------------ */
  var W_ONES = ['','One','Two','Three','Four','Five','Six','Seven','Eight','Nine','Ten',
    'Eleven','Twelve','Thirteen','Fourteen','Fifteen','Sixteen','Seventeen','Eighteen','Nineteen'];
  var W_TENS = ['','','Twenty','Thirty','Forty','Fifty','Sixty','Seventy','Eighty','Ninety'];
  function two(n) {
    if (n < 20) return W_ONES[n];
    var t = Math.floor(n / 10), o = n % 10;
    return W_TENS[t] + (o ? ' ' + W_ONES[o] : '');
  }
  function intWords(n) {
    if (n === 0) return 'Zero';
    var p = [];
    var crore = Math.floor(n / 1e7); n %= 1e7;
    var lakh = Math.floor(n / 1e5); n %= 1e5;
    var thousand = Math.floor(n / 1e3); n %= 1e3;
    var hundred = Math.floor(n / 100), rest = n % 100;
    if (crore) p.push(intWords(crore) + ' Crore');
    if (lakh) p.push(two(lakh) + ' Lakh');
    if (thousand) p.push(two(thousand) + ' Thousand');
    if (hundred) p.push(W_ONES[hundred] + ' Hundred');
    if (rest) p.push(two(rest));
    return p.join(' ');
  }
  function numberToIndianWords(amount) {
    var neg = amount < 0, abs = Math.abs(r2(amount));
    var rupees = Math.floor(abs + 1e-9), paise = Math.round((abs - rupees) * 100);
    var s = 'Rupees ' + intWords(rupees);
    if (paise) s += ' and ' + two(paise) + ' Paise';
    return (neg ? 'Minus ' : '') + s + ' Only';
  }

  /* ---- columns and document profiles ----------------------------------- */
  /* One renderer serves every document. A profile names the document, picks a
     column set, and says whether the document carries money and tax. Column
     widths inside a set must total 100. */
  var COLSETS = {
    money: [
      { k:'sn',   t:'S/N',                                 w:5,  cls:'c' },
      { k:'desc', t:'Description of goods and services',   w:43, cls:''  },
      { k:'hsn',  t:'HSN/SAC',                             w:8,  cls:'c' },
      { k:'unit', t:'Unit',                                w:6,  cls:'c' },
      { k:'qty',  t:'Qty',                                 w:8,  cls:'n' },
      { k:'rate', t:'Rate',                                w:11, cls:'n' },
      { k:'amt',  t:'Taxable value',                       w:19, cls:'n' }
    ],
    delivery: [
      { k:'sn',      t:'S/N',                  w:5,  cls:'c' },
      { k:'desc',    t:'Description of goods', w:45, cls:''  },
      { k:'hsn',     t:'HSN/SAC',              w:10, cls:'c' },
      { k:'unit',    t:'Unit',                 w:8,  cls:'c' },
      { k:'qty',     t:'Quantity',             w:10, cls:'n' },
      { k:'remarks', t:'Remarks',              w:22, cls:''  }
    ]
  };

  var DOCS = {
    invoice:    { title:'Tax invoice',      colset:'money',    money:true,  tax:true,
                  copy:'Original for Recipient', foot:'Computer generated tax invoice' },
    quotation:  { title:'Quotation',        colset:'money',    money:true,  tax:true,
                  copy:'Quotation',              foot:'Computer generated quotation' },
    creditnote: { title:'Credit note',      colset:'money',    money:true,  tax:true,
                  copy:'Original for Recipient', foot:'Computer generated credit note' },
    debitnote:  { title:'Debit note',       colset:'money',    money:true,  tax:true,
                  copy:'Original for Recipient', foot:'Computer generated debit note' },
    challan:    { title:'Delivery challan', colset:'delivery', money:false, tax:false,
                  copy:'Not a tax invoice',      foot:'Computer generated delivery challan' }
  };

  var DOC = DOCS.invoice;                    // profile in force while rendering
  function cols() {
    var set = COLSETS[DOC.colset];
    if (!DOC.hideHsn) return set;
    // Drop the HSN column and give its width to Description.
    var freed = set.filter(function (c) { return c.k === 'hsn'; })[0].w;
    return set.filter(function (c) { return c.k !== 'hsn'; }).map(function (c) {
      return c.k === 'desc' ? Object.assign({}, c, { w: c.w + freed }) : c;
    });
  }

  function descColumnWidthMM() {
    var tableW = GEO.pageW - 2 * GEO.pageBorder;
    var col = cols().filter(function (c) { return c.k === 'desc'; })[0];
    return tableW * (col ? col.w : 43) / 100 - 2 * GEO.cellPadX;
  }
  function rowUnitsFor(line) {
    return Math.min(GEO.maxRowUnits,
      Math.max(1, wrappedLineCount(line.description, descColumnWidthMM(), GEO.descFontPt)));
  }

  /* ---- model: map the caller's data onto what the renderer needs -------- */
  /* `kind` selects the profile. Field names differ between documents, so the
     document number and date are read from whichever key the caller used. */
  function showSignStampFor(data, company) {
    return typeof data.showSignStamp === 'boolean' ? data.showSignStamp : company.showSignStamp !== false;
  }

  // Show GSTIN — the tenant's own GSTIN on this document, per-document
  // only (no Company Settings default), defaults to shown.
  function showGstinFor(data) {
    return data.showGstin !== false;
  }

  function buildDoc(kind, data, company) {
    DOC = DOCS[kind] || DOCS.invoice;
    if (data.showHsn === false) DOC = Object.assign({}, DOC, { hideHsn: true });
    company = company || {};
    var cgstRate = num(data.cgstRate), sgstRate = num(data.sgstRate), igstRate = num(data.igstRate);
    var subTotal = num(data.subTotal);
    var cgst = data.cgstAmount != null ? num(data.cgstAmount) : r2(subTotal * cgstRate / 100);
    var sgst = data.sgstAmount != null ? num(data.sgstAmount) : r2(subTotal * sgstRate / 100);
    var igst = data.igstAmount != null ? num(data.igstAmount) : r2(subTotal * igstRate / 100);

    /* Which treatment applies is taken from the figures the caller already
       computed and saved, never re-derived here. */
    var intra = (cgst > 0 || sgst > 0) || (igst === 0 && cgstRate + sgstRate > 0);
    var invoiceRate = intra ? r2(cgstRate + sgstRate) : igstRate;

    /* A quotation supplies only a single tax total, so the CGST/SGST/IGST
       split has to be derived from the lines to be printable. Every other
       money document supplies the split and it is passed through untouched. */
    if (kind === 'quotation' && cgst === 0 && sgst === 0 && igst === 0 && num(data.taxTotal) > 0) {
      var qIntra = !(company.stateCode && data.stateCode) || String(company.stateCode) === String(data.stateCode);
      var qTax = r2(num(data.taxTotal));
      if (qIntra) { cgst = r2(qTax / 2); sgst = r2(qTax - cgst); }
      else { igst = qTax; }
      intra = qIntra;
      invoiceRate = 0;
    }

    // A genuinely tax-exempt invoice (GST Type = No GST) is a materially
    // different document from a "Tax Invoice" — swap the header title
    // rather than print one titled "Tax Invoice" that charges no tax.
    // DOC is reassigned to a fresh copy here (not mutated in place), so
    // this can't leak into DOCS.invoice itself for a later document built
    // in the same page session.
    if (kind === 'invoice' && cgst === 0 && sgst === 0 && igst === 0) {
      DOC = Object.assign({}, DOC, { title: 'Non-tax invoice' });
    }

    var raw = data.items || [];
    var lines = raw.map(function (it, i) {
      var qty = num(it.qty), rate = num(it.rate);
      var taxable = it.amount != null ? num(it.amount) : r2(qty * rate);
      var gstPct = it.gstPct != null ? num(it.gstPct) : invoiceRate;
      return {
        sn: i + 1,
        description: it.desc || it.description || '',
        hsn: it.hsn || '',
        unit: it.unit || 'Nos',
        qty: qty, rate: rate, taxable: taxable, gstRate: gstPct,
        remarks: it.remarks || ''
      };
    });

    var linesTotal = r2(lines.reduce(function (a, l) { return a + l.taxable; }, 0));

    /* The rate-wise summary is built from the lines while the totals band
       prints the caller's figures. If those two disagree the document would
       contradict itself on the page, with nothing to warn the reader, so
       refuse to build it instead. */
    if (DOC.money && lines.length && subTotal > 0 && Math.abs(linesTotal - subTotal) > 0.05) {
      throw new Error('Line items total ' + linesTotal.toFixed(2) +
        ' but the document states ' + subTotal.toFixed(2) +
        '. Re-save the document before printing.');
    }
    var totalTax = r2(cgst + sgst + igst);
    var grandTotal = data.grandTotal != null ? num(data.grandTotal) : Math.round(subTotal + totalTax);
    var roundOff = r2(grandTotal - (subTotal + totalTax));

    return {
      seller: {
        name: company.name || '', address: company.address || '',
        gstin: showGstinFor(data) ? (company.gstin || '') : '', state: company.state || '',
        stateCode: company.stateCode || '', phone: company.phone || '',
        email: company.email || '', website: company.website || '',
        pan: company.pan || '', logo: company.logo || '',
        signature: showSignStampFor(data, company) ? (company.signature || '') : '',
        stamp: showSignStampFor(data, company) ? (company.stamp || '') : '',
        watermark: company.watermark || ''
      },
      bank: {
        accountName: company.acctName || company.name || '',
        accountNumber: company.acctNo || '', ifsc: company.ifsc || '',
        bankName: company.bank || '', upi: company.upi || ''
      },
      customer: {
        name: data.buyerName || '', address: data.buyerAddress || '',
        gstin: data.buyerGstin || '', state: data.buyerState || '',
        stateCode: data.stateCode || '', phone: data.buyerPhone || '',
        email: data.buyerEmail || ''
      },
      kind: kind,
      doc: DOC,
      meta: {
        invoiceNo: data.invoiceNo || data.quotNo || data.noteNo || data.challanNo || '',
        date: data.date || '',
        challanNo: data.challanNo || '', challanDate: data.challanDate || '',
        refNo: data.refNo || data.refInvoiceNo || data.againstInvoiceNo || '',
        refDate: data.againstInvoiceDate || '',
        validUntil: data.validUntil || '',
        transport: data.transport || '',
        reason: data.reason || '',
        notes: data.notes || '',
        totalQty: r2((data.items || []).reduce(function (a, it) { return a + num(it.qty); }, 0)),
        placeOfSupply: data.placeOfSupply || data.buyerState || '',
        placeOfSupplyCode: data.stateCode || '',
        paymentTerms: data.paymentTerms || '', dueDate: data.dueDate || '',
        reverseCharge: !!data.reverseCharge
      },
      lines: lines,
      intra: intra, invoiceRate: invoiceRate,
      cgstRate: cgstRate, sgstRate: sgstRate, igstRate: igstRate,
      subTotal: subTotal, linesTotal: linesTotal,
      cgst: cgst, sgst: sgst, igst: igst, totalTax: totalTax,
      roundOff: roundOff, grandTotal: grandTotal,
      words: numberToIndianWords(grandTotal),
      groups: DOC.tax ? taxGroups(lines, intra, invoiceRate) : { rows: [], intra: intra }
    };
  }
  function buildInvoice(data, company) { return buildDoc('invoice', data, company); }

  /* Rate-wise summary keyed on HSN, which is what a GSTR-1 is reconciled
     against. Falls back to rate-only grouping when an invoice touches more
     HSN codes than the footer band can print. */
  function taxGroups(lines, intra, invoiceRate) {
    function build(keyFn) {
      var map = {}, order = [];
      lines.forEach(function (l) {
        var k = keyFn(l);
        if (!map[k]) { map[k] = { hsn: l.hsn || '-', gstRate: l.gstRate, taxable: 0 }; order.push(k); }
        map[k].taxable = r2(map[k].taxable + l.taxable);
      });
      return order.map(function (k) { return map[k]; });
    }
    var g = build(function (l) { return DOC.hideHsn ? String(l.gstRate) : l.hsn + '|' + l.gstRate; });
    if (g.length > 8) {
      g = build(function (l) { return String(l.gstRate); });
      g.forEach(function (x) { x.hsn = 'Various'; });
    }
    g.forEach(function (x) {
      var rate = x.gstRate == null ? invoiceRate : x.gstRate;
      x.cgst = intra ? r2(x.taxable * rate / 200) : 0;
      x.sgst = intra ? r2(x.taxable * rate / 200) : 0;
      x.igst = intra ? 0 : r2(x.taxable * rate / 100);
      x.tax = r2(x.cgst + x.sgst + x.igst);
    });
    g.sort(function (a, b) { return a.gstRate - b.gstRate || String(a.hsn).localeCompare(String(b.hsn)); });
    return { rows: g, intra: intra };
  }

  /* ---- pagination ------------------------------------------------------- */
  function headerHeight(first) {
    return first ? GEO.titleH + GEO.sellerH + GEO.partiesH + GEO.stripH
                 : GEO.titleH + GEO.contStripH;
  }
  function taxBlockHeight(g) { return GEO.taxHeadH + g * GEO.taxRowH + GEO.taxFootH; }
  function footerHeight(g) {
    return (DOC.tax ? taxBlockHeight(g) : 0) +
      GEO.totalsH + GEO.wordsH + GEO.bankH + GEO.pageFootH;
  }
  /* Every page reserves the same footer band, last page or not. On the final
     page it carries the tax summary, totals, amount in words, bank details and
     signature. On earlier pages it carries the page subtotals, bank details and
     a pointer to the final page. Because the reservation is identical, a page
     holds exactly as many lines as it would if the invoice ended on it, so the
     line count does not jump at a page break and no page is left with a band
     of ruled empty rows where the footer would have been. */
  function tableAreaHeight(first, g) {
    return r2(GEO.pageH - headerHeight(first) - footerHeight(g));
  }

  /* Capacity is deliberately NOT taken from the grid a page actually gets.
     Every page is allowed the number of lines it could carry if the totals
     band were on it, so a page break never changes the line count: page 1
     takes 28 and line 29 starts page 2, whether the invoice runs to one page
     or six. Space an earlier page saves by not printing the totals band goes
     to the grid as ruled empty rows, never as extra lines. */
  function bodyHeight(first, g) {
    return r2(GEO.pageH - headerHeight(first) - footerHeight(g) - GEO.tableHeadH);
  }
  function calculatePageCapacity(first, g) {
    return Math.max(1, Math.floor(bodyHeight(first, g) / GEO.rowH));
  }

  function paginateItems(lines, g) {
    var units = lines.map(rowUnitsFor), pages = [], i = 0;
    while (i < lines.length) {
      var first = pages.length === 0;
      var cap = calculatePageCapacity(first, g);
      var rest = 0;
      for (var k = i; k < lines.length; k++) rest += units[k];
      if (rest <= cap) {
        pages.push({ from: i, items: lines.slice(i), first: first, last: true, used: rest });
        i = lines.length;
      } else {
        var used = 0, j = i;
        while (j < lines.length && used + units[j] <= cap) { used += units[j]; j++; }
        if (j === i) { used = units[i]; j = i + 1; }
        pages.push({ from: i, items: lines.slice(i, j), first: first, last: false, used: used });
        i = j;
      }
    }
    if (!pages.length) pages.push({ from: 0, items: [], first: true, last: true, used: 0 });
    pages.forEach(function (p, idx) {
      p.number = idx + 1;
      p.capacity = calculatePageCapacity(p.first, g);
      p.tableH = tableAreaHeight(p.first, g);
      p.bodyH = r2(p.tableH - GEO.tableHeadH);
      p.filler = r2(p.bodyH - p.used * GEO.rowH);
    });
    return pages;
  }

  /* ---- document renderer ------------------------------------------------ */
  function colgroup() {
    return '<colgroup>' + cols().map(function (c) {
      return '<col style="width:' + c.w + '%">';
    }).join('') + '</colgroup>';
  }

  function itemRow(l) {
    var u = rowUnitsFor(l), h = 'height:' + r2(u * GEO.rowH) + 'mm';
    var map = {
      sn: l.sn,
      desc: '<div class="desc" style="-webkit-line-clamp:' + u + '">' + esc(l.description) + '</div>',
      hsn: esc(l.hsn), unit: esc(l.unit),
      qty: fmtNum(l.qty), rate: fmtNum(l.rate), amt: fmtNum(l.taxable),
      remarks: esc(l.remarks || '')
    };
    return '<tr>' + cols().map(function (c) {
      return '<td class="' + c.cls + '" style="' + h + '">' + map[c.k] + '</td>';
    }).join('') + '</tr>';
  }

  function fillerRow(h) {
    if (h <= 0.05) return '';
    return '<tr class="filler">' + cols().map(function (c) {
      return '<td class="' + c.cls + '" style="height:' + h + 'mm"></td>';
    }).join('') + '</tr>';
  }

  function sellerBlock(s) {
    function id(k, v) {
      return v ? '<div><span class="lbl">' + k + '</span><span class="bold">' + esc(v) + '</span></div>' : '';
    }
    var addr = String(s.address || '').split(/\r?\n/).map(esc).join('<br>');
    return '<div class="inv-seller" style="height:' + GEO.sellerH + 'mm">' +
      (s.logo ? '<div class="logo"><img src="' + s.logo + '"></div>' : '') +
      '<div class="who"><h2>' + esc(s.name) + '</h2><p>' + addr + '</p></div>' +
      '<div class="ids">' + id('GSTIN', s.gstin) + id('PAN', s.pan) + id('Phone', s.phone) +
      id('Email', s.email) + id('Web', s.website) + '</div></div>';
  }

  function partyLines(p) {
    var out = [];
    String(p.address || '').split(/\r?\n/).forEach(function (t) { if (t.trim()) out.push(t.trim()); });
    if (p.gstin) out.push('GSTIN: ' + p.gstin);
    if (p.state) out.push('State: ' + p.state + (p.stateCode ? ' (code ' + p.stateCode + ')' : ''));
    if (p.phone) out.push('Phone: ' + p.phone);
    return out.map(esc).join('<br>');
  }

  function metaRows(inv) {
    var m = inv.meta, k = inv.kind, out = [];
    function row(label, v) {
      return '<tr style="height:' + GEO.metaRowH + 'mm"><td>' + esc(label) + '</td>' +
        '<td class="bold">' + esc(v || '-') + '</td></tr>';
    }
    var noun = { invoice:'Invoice', quotation:'Quotation', creditnote:'Credit note',
                 debitnote:'Debit note', challan:'Challan' }[k] || 'Document';
    out.push(row(noun + ' no.', m.invoiceNo));
    out.push(row(noun + ' date', dmy(m.date)));
    if (k === 'invoice') {
      out.push(row('Challan no.', m.challanNo));
      if (m.challanDate) out.push(row('Challan date', dmy(m.challanDate)));
    }
    if (k === 'quotation') {
      out.push(row('Reference', m.refNo));
      out.push(row('Valid until', m.validUntil ? dmy(m.validUntil) : ''));
    }
    if (k === 'creditnote' || k === 'debitnote') {
      out.push(row('Against invoice', m.refNo));
      out.push(row('Invoice date', m.refDate ? dmy(m.refDate) : ''));
    }
    if (k === 'challan') {
      out.push(row('Against invoice', m.refNo));
      out.push(row('Transport', m.transport));
    }
    var pos = m.placeOfSupply
      ? m.placeOfSupply + (m.placeOfSupplyCode ? ' (' + m.placeOfSupplyCode + ')' : '') : '';
    out.push(row('Place of supply', pos));
    if (k !== 'challan') out.push(row('Destination', inv.customer.state));
    if (m.dueDate) out.push(row('Due date', dmy(m.dueDate)));
    if (m.reverseCharge) out.push(row('Reverse charge', 'Yes, section 9(3)/9(4)'));
    return out.join('');
  }

  function partiesBlock(inv) {
    // Invoices don't show a Ship To column at all — Bill To's flex-grow
    // absorbs the freed width automatically (see .inv-parties .bill in
    // PAGE_STYLE). Challan/Credit-Debit Note are unaffected. Quotations
    // show neither Ship To (nothing's shipped yet) nor "Bill to" wording
    // (nothing's being billed yet either) — just "To". Must stay in sync
    // with backend/src/lib/ledgerPrint.js's identical port.
    var showShip = inv.kind !== 'invoice' && inv.kind !== 'quotation';
    var billLabel = inv.kind === 'quotation' ? 'To' : 'Bill to';
    var sh = inv.shipTo && inv.shipTo.name ? inv.shipTo : inv.customer;
    return '<div class="inv-parties" style="height:' + GEO.partiesH + 'mm">' +
      '<div class="bill"><span class="lbl">' + billLabel + '</span>' +
        '<div class="party-name">' + esc(inv.customer.name) + '</div>' +
        '<div class="party-lines">' + partyLines(inv.customer) + '</div></div>' +
      (showShip
        ? '<div class="ship"><span class="lbl">Ship to</span>' +
          '<div class="party-name">' + esc(sh.name || inv.customer.name) + '</div>' +
          '<div class="party-lines">' + partyLines(sh) + '</div></div>'
        : '') +
      '<div class="meta"><table>' + metaRows(inv) + '</table></div></div>';
  }

  function stripBlock(inv) {
    var bits = [];
    if (inv.doc.tax) {
      bits.push(inv.intra ? 'Intra-state supply, CGST and SGST applicable'
                          : 'Inter-state supply, IGST applicable');
    } else {
      bits.push('Delivery challan, not a tax invoice');
    }
    if (inv.kind === 'quotation' && inv.meta.validUntil)
      bits.push('Valid until: ' + dmy(inv.meta.validUntil));
    if (inv.meta.paymentTerms) bits.push('Payment terms: ' + inv.meta.paymentTerms);
    if (inv.meta.dueDate) bits.push('Due date: ' + dmy(inv.meta.dueDate));
    if (inv.doc.money) bits.push('Currency: INR');
    bits.push('FY ' + fyOf(inv.meta.date));
    return '<div class="inv-strip" style="height:' + GEO.stripH + 'mm">' +
      bits.map(function (b) { return '<span>' + esc(b) + '</span>'; }).join('') + '</div>';
  }

  function taxTable(inv) {
    var g = inv.groups.rows, intra = inv.intra;
    var head = intra
      ? '<th style="width:22%">HSN/SAC</th><th style="width:22%">Taxable value</th>' +
        '<th style="width:8%">CGST %</th><th style="width:16%">CGST amount</th>' +
        '<th style="width:8%">SGST %</th><th style="width:16%">SGST amount</th><th style="width:8%">Total tax</th>'
      : '<th style="width:26%">HSN/SAC</th><th style="width:28%">Taxable value</th>' +
        '<th style="width:10%">IGST %</th><th style="width:22%">IGST amount</th><th style="width:14%">Total tax</th>';
    if (DOC.hideHsn) head = head.replace('HSN/SAC', 'Tax rate');
    var body = g.map(function (x) {
      if (DOC.hideHsn) x = Object.assign({}, x, { hsn: 'GST ' + fmtNum(x.gstRate) + '%' });
      return intra
        ? '<tr style="height:' + GEO.taxRowH + 'mm"><td>' + esc(x.hsn) + '</td><td class="n">' + fmtNum(x.taxable) + '</td>' +
          '<td class="c">' + fmtNum(x.gstRate / 2) + '</td><td class="n">' + fmtNum(x.cgst) + '</td>' +
          '<td class="c">' + fmtNum(x.gstRate / 2) + '</td><td class="n">' + fmtNum(x.sgst) + '</td>' +
          '<td class="n">' + fmtNum(x.tax) + '</td></tr>'
        : '<tr style="height:' + GEO.taxRowH + 'mm"><td>' + esc(x.hsn) + '</td><td class="n">' + fmtNum(x.taxable) + '</td>' +
          '<td class="c">' + fmtNum(x.gstRate) + '</td><td class="n">' + fmtNum(x.igst) + '</td>' +
          '<td class="n">' + fmtNum(x.tax) + '</td></tr>';
    }).join('');
    /* Totals row shows the figures supplied by the caller, so the summary can
       never disagree with the invoice record. */
    var foot = intra
      ? '<td class="bold">Total</td><td class="n">' + fmtNum(inv.subTotal) + '</td><td></td>' +
        '<td class="n">' + fmtNum(inv.cgst) + '</td><td></td><td class="n">' + fmtNum(inv.sgst) + '</td>' +
        '<td class="n">' + fmtNum(inv.totalTax) + '</td>'
      : '<td class="bold">Total</td><td class="n">' + fmtNum(inv.subTotal) + '</td><td></td>' +
        '<td class="n">' + fmtNum(inv.igst) + '</td><td class="n">' + fmtNum(inv.totalTax) + '</td>';
    return '<div class="inv-tax" style="height:' + taxBlockHeight(g.length) + 'mm"><table>' +
      '<thead><tr style="height:' + GEO.taxHeadH + 'mm">' + head + '</tr></thead>' +
      '<tbody>' + body + '</tbody>' +
      '<tfoot><tr style="height:' + GEO.taxFootH + 'mm">' + foot + '</tr></tfoot></table></div>';
  }

  /* A challan carries no value, so the band that would hold the tax totals
     carries the quantity total and the reason for the movement instead. Same
     height, so page capacity is unchanged. */
  function challanTotalsBlock(inv) {
    function row(k, v, cls) {
      return '<tr class="' + (cls || '') + '"><td>' + esc(k) + '</td><td>' + v + '</td></tr>';
    }
    return '<div class="inv-totals" style="height:' + GEO.totalsH + 'mm">' +
      '<div class="note"><span class="lbl">Declaration</span><br>' +
        esc('This delivery challan is issued for movement of goods and is not a tax invoice. ' +
            'No amount is payable against this document.') +
        (inv.meta.transport ? '<br><b>Transport: ' + esc(inv.meta.transport) + '</b>' : '') + '</div>' +
      '<div class="sums"><table>' +
        row('Line items', String(inv.lines.length)) +
        row('Total quantity', fmtNum(inv.meta.totalQty), 'grand') +
      '</table></div></div>';
  }

  function totalsBlock(inv) {
    if (!inv.doc.money) return challanTotalsBlock(inv);
    function row(k, v, cls) {
      return '<tr class="' + (cls || '') + '"><td>' + esc(k) + '</td><td>' + v + '</td></tr>';
    }
    // No-GST bills (cgst/sgst/igst all zero) skip the tax row entirely
    // instead of printing a misleading "IGST: ₹0.00" line.
    var taxRows = (!inv.cgst && !inv.sgst && !inv.igst) ? '' : inv.intra
      ? row('CGST' + (inv.cgstRate ? ' @ ' + fmtNum(inv.cgstRate) + '%' : ''), fmtCur(inv.cgst)) +
        row('SGST' + (inv.sgstRate ? ' @ ' + fmtNum(inv.sgstRate) + '%' : ''), fmtCur(inv.sgst))
      : row('IGST' + (inv.igstRate ? ' @ ' + fmtNum(inv.igstRate) + '%' : ''), fmtCur(inv.igst));
    var rcm = inv.meta.reverseCharge
      ? '<br><b>Tax payable by the recipient under reverse charge, section 9(3)/9(4) CGST Act.</b>' : '';
    return '<div class="inv-totals" style="height:' + GEO.totalsH + 'mm">' +
      '<div class="note"><span class="lbl">Declaration</span><br>' + esc(DECLARATION) + rcm + '</div>' +
      '<div class="sums"><table>' +
        row('Taxable value', fmtCur(inv.subTotal)) + taxRows +
        row('Round off', fmtCur(inv.roundOff)) +
        row('Grand total', fmtCur(inv.grandTotal), 'grand') +
      '</table></div></div>';
  }

  function challanRefTable(inv) {
    function row(k, v) {
      return v ? '<tr><td>' + esc(k) + '</td><td class="bold">' + esc(v) + '</td></tr>' : '';
    }
    return '<span class="lbl">Despatch details</span><table>' +
      row('Against invoice', inv.meta.refNo) + row('Transport', inv.meta.transport) +
      row('Total quantity', fmtNum(inv.meta.totalQty)) + '</table>';
  }

  function bankTable(b) {
    function row(k, v) {
      return v ? '<tr><td>' + esc(k) + '</td><td class="bold">' + esc(v) + '</td></tr>' : '';
    }
    var rows = row('Account name', b.accountName) + row('Account no.', b.accountNumber) +
      row('IFSC', b.ifsc) + row('Bank', b.bankName) + row('UPI', b.upi);
    // UPI scan-to-pay QR — must stay in sync with backend/src/lib/ledgerPrint.js's
    // identical addition (see that file's comment for why a public QR-image
    // API instead of a bundled library).
    var qr = b.upi
      ? '<div class="qr"><img src="https://api.qrserver.com/v1/create-qr-code/?size=120x120&data=' +
        encodeURIComponent('upi://pay?pa=' + b.upi + (b.accountName ? '&pn=' + b.accountName : '') + '&cu=INR') +
        '"><div class="qr-lbl">Scan to pay</div></div>'
      : '';
    return '<span class="lbl">Bank details</span><div class="bank-row"><table>' + rows + '</table>' + qr + '</div>';
  }

  function bankBlock(inv) {
    var wordsBand = inv.doc.money
      ? '<div class="inv-words" style="height:' + GEO.wordsH + 'mm">' +
          '<span class="lbl">Total amount in words</span><br><b>' + esc(inv.words) + '</b></div>'
      : '<div class="inv-words" style="height:' + GEO.wordsH + 'mm">' +
          '<span class="lbl">Notes</span><br><b>' + esc(inv.meta.notes || '-') + '</b></div>';
    // Signature layered directly over the stamp (both centered on the same
    // point via absolute positioning — safe here since this is rendered by
    // a real browser, not Drive's HTML-to-PDF converter), so they blend
    // into one mark the way a real signature crossing a stamp would.
    // Sizes capped to fit the "sign" column's real budget (bankH 22mm minus
    // padding and the "For X"/"Authorised signatory" text lines above and
    // below) — the old 16mm wrapper overran that, and with .inv-page/
    // .inv-bank both overflow:hidden, "Authorised signatory" got clipped.
    var sigStampHtml = '';
    if (inv.seller.stamp && inv.seller.signature) {
      // max-width widened from 11mm to 20mm — matches the backend
      // ledgerPrint.js port exactly (must stay in sync, see that file's
      // comment for why only width changed, never max-height).
      sigStampHtml = '<div style="position:relative;width:26mm;height:11mm;">' +
        '<img src="' + inv.seller.stamp + '" style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);max-height:11mm;max-width:20mm;z-index:1;">' +
        '<img src="' + inv.seller.signature + '" style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);max-height:9mm;max-width:26mm;z-index:2;">' +
        '</div>';
    } else if (inv.seller.stamp || inv.seller.signature) {
      sigStampHtml = '<img src="' + (inv.seller.stamp || inv.seller.signature) + '" style="max-height:12mm;max-width:30mm;">';
    }
    // The receiver-signs case (challan) deliberately gets no stamp/signature
    // — that blank box is for the person receiving goods to sign, not a
    // pre-filled company seal.
    var signCell = inv.doc.money
      ? '<div class="sign"><div>For ' + esc(inv.seller.name) + '</div>' +
          '<div class="img">' + sigStampHtml + '</div><div>Authorised signatory</div></div>'
      : '<div class="sign"><div>Received in good condition</div>' +
          '<div class="img"></div><div>Receiver signature with date</div></div>';
    // Quotations don't show bank details — nothing's being paid yet. Must
    // stay in sync with backend/src/lib/ledgerPrint.js's identical port.
    var bankCell = inv.kind === 'quotation' ? '' : (inv.doc.money ? bankTable(inv.bank) : challanRefTable(inv));
    // For quotations, merge bank and terms columns into one full-width terms section
    if (inv.kind === 'quotation') {
      return wordsBand +
        '<div class="inv-bank" style="height:' + GEO.bankH + 'mm">' +
          '<div class="terms terms-full"><span class="lbl">Notes / Terms</span><br>' + esc(TERMS(inv)) + '</div>' +
          signCell + '</div>';
    }
    return wordsBand +
      '<div class="inv-bank" style="height:' + GEO.bankH + 'mm">' +
        '<div class="bank">' + bankCell + '</div>' +
        '<div class="terms"><span class="lbl">Terms</span><br>' + esc(TERMS(inv)) + '</div>' +
        signCell + '</div>';
  }

  /* Footer band for a page that is not the last. Same height as the final
     page's band, so the line capacity of the two is identical. */
  function continuationFooter(inv, page, totalPages) {
    var g = inv.groups.rows.length;
    var before = r2(inv.lines.slice(0, page.from)
      .reduce(function (a, l) { return a + l.taxable; }, 0));
    var here = r2(page.items.reduce(function (a, l) { return a + l.taxable; }, 0));
    var beforeQty = r2(inv.lines.slice(0, page.from).reduce(function (a, l) { return a + l.qty; }, 0));
    var hereQty = r2(page.items.reduce(function (a, l) { return a + l.qty; }, 0));
    function row(k, v, cls) {
      return '<tr class="' + (cls || '') + '"><td>' + esc(k) + '</td><td>' + v + '</td></tr>';
    }
    return '<div class="inv-totals" style="height:' +
        r2((inv.doc.tax ? taxBlockHeight(g) : 0) + GEO.totalsH) + 'mm">' +
        '<div class="note"><span class="lbl">Continuation</span><br>' +
          'Lines ' + (page.from + 1) + ' to ' + (page.from + page.items.length) +
          ' of ' + inv.lines.length + ' appear on this page. ' +
          (inv.doc.money
            ? 'The tax summary, grand total, amount in words and authorised signature appear on page '
            : 'The quantity total and receiver signature appear on page ') +
          totalPages + ' of ' + totalPages + '.</div>' +
        '<div class="sums"><table>' +
          (inv.doc.money
          ? row('Brought forward', fmtCur(before)) +
            row('Taxable value this page', fmtCur(here)) +
            row('Carried forward', fmtCur(r2(before + here)), 'grand')
          : row('Quantity brought forward', fmtNum(beforeQty)) +
            row('Quantity this page', fmtNum(hereQty)) +
            row('Quantity carried forward', fmtNum(r2(beforeQty + hereQty)), 'grand')) +
        '</table></div></div>' +
      '<div class="inv-bank" style="height:' + r2(GEO.wordsH + GEO.bankH) + 'mm">' +
        '<div class="bank">' + (inv.doc.money ? bankTable(inv.bank) : challanRefTable(inv)) + '</div>' +
        '<div class="terms"><span class="lbl">Terms</span><br>' + esc(TERMS(inv)) + '</div>' +
        '<div class="sign"><div></div>' +
          '<div class="img bold">Continued on page ' + (page.number + 1) + ' of ' + totalPages + '</div>' +
          '<div>This page is not the final page of this ' +
            esc(inv.doc.title.toLowerCase()) + '</div>' +
        '</div></div>';
  }

  function renderPage(inv, page, totalPages) {
    var head = '<div class="inv-title" style="height:' + GEO.titleH + 'mm">' +
        '<h1>' + esc(DOC.title) + '</h1><span class="copy">' +
        esc(inv.kind === 'invoice' ? COPY_LABEL : DOC.copy) + '</span></div>' +
      (page.first
        ? sellerBlock(inv.seller) + partiesBlock(inv) + stripBlock(inv)
        : '<div class="inv-strip" style="height:' + GEO.contStripH + 'mm">' +
            '<span><b>' + esc(inv.seller.name) + '</b><br>Invoice ' + esc(inv.meta.invoiceNo) +
            ' dated ' + esc(dmy(inv.meta.date)) + '</span>' +
            '<span>' + esc(inv.customer.name) + '<br>Continued from page ' + (page.number - 1) + '</span></div>');

    var body = page.items.map(itemRow).join('') + fillerRow(page.filler);
    var table = '<div class="inv-items" style="height:' + page.tableH + 'mm"><table>' + colgroup() +
      '<thead><tr>' + cols().map(function (c) {
        return '<th class="' + c.cls + '" style="height:' + GEO.tableHeadH + 'mm">' + esc(c.t) + '</th>';
      }).join('') + '</tr></thead><tbody>' + body + '</tbody></table></div>';

    var foot = '<div class="inv-foot">' +
      (page.last ? (inv.doc.tax ? taxTable(inv) : '') + totalsBlock(inv) + bankBlock(inv)
                 : continuationFooter(inv, page, totalPages)) + '</div>' +
      '<div class="inv-pagefoot" style="height:' + GEO.pageFootH + 'mm">' +
        '<span>' + esc(inv.meta.invoiceNo) + ' &middot; ' + esc(inv.customer.name) + '</span>' +
        '<span>Page ' + page.number + ' of ' + totalPages + '</span>' +
        '<span>' + esc(DOC.foot) + '</span></div>';

    // Baked-in-pixels watermark (see makeWatermarkImage above) — a plain
    // background-image, no live CSS transform/opacity, so the same markup
    // renders identically whether a real browser or Google Drive's
    // HTML-to-PDF converter is doing the rendering.
    var wmStyle = inv.seller.watermark
      ? ';background-image:url(\'' + inv.seller.watermark + '\');background-repeat:no-repeat;' +
        'background-position:center center;background-size:65% auto;'
      : '';
    return '<section class="inv-page" style="height:' + GEO.pageH + 'mm;--row-h:' + GEO.rowH + 'mm' + wmStyle + '">' +
      head + table + foot + '</section>';
  }

  var COPY_LABEL = 'Original for Recipient';
  var DECLARATION = 'We declare that this invoice shows the actual price of the goods or services ' +
    'described and that all particulars are true and correct.';
  function TERMS(inv) {
    var j = inv.seller.state ? ' Subject to ' + inv.seller.state + ' jurisdiction.' : '';
    if (inv.kind === 'challan')
      return 'Goods described above are despatched for delivery. Please verify quantity and ' +
        'condition on receipt and sign below.' + j;
    if (inv.kind === 'quotation')
      // The "Notes / Terms (printed on quotation)" field was being saved
      // but never rendered anywhere — this always printed the generic
      // sentence below regardless of what the tenant typed. Bug: use the
      // tenant's own text when they entered any, fall back to the generic
      // sentence only when they didn't. Must stay in sync with the backend
      // ledgerPrint.js copy of this function.
      return (inv.meta.notes ||
        'Prices are exclusive of taxes shown separately and are valid for the period ' +
        'stated. Delivery and payment terms to be confirmed on order.') + j;
    if (inv.kind === 'creditnote' || inv.kind === 'debitnote')
      return 'Issued against the invoice referenced above.' +
        (inv.meta.reason ? ' Reason: ' + inv.meta.reason + '.' : '') + j;
    return 'Interest is chargeable on overdue amounts. Goods once sold are not taken back ' +
      'unless agreed in writing.' + j;
  }

  var PAGE_STYLE = "@page{size:A4 portrait;margin:8mm}\nhtml,body{margin:0;padding:0;background:#fff}\n*{box-sizing:border-box}\n.inv-page{margin:0 auto;break-after:page;page-break-after:always}\n.inv-page:last-child{break-after:auto;page-break-after:auto}\n.inv-page,.inv-page *{-webkit-print-color-adjust:exact;print-color-adjust:exact}\ntr,td,th,.inv-items,.inv-foot{break-inside:avoid;page-break-inside:avoid}\n\n.inv-page{\n  width:194mm;background:#fff;color:#000;box-sizing:border-box;\n  position:relative;display:flex;flex-direction:column;overflow:hidden;\n  font-family:Arial,Helvetica,\"Liberation Sans\",sans-serif;\n  font-size:8pt;line-height:1.22;\n  border:.4mm solid #000;\n}\n.inv-page *{box-sizing:border-box}\n.inv-page .r{text-align:right}\n.inv-page .c{text-align:center}\n.inv-page .n{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}\n.inv-page .lbl{font-size:6.4pt;letter-spacing:.05em;text-transform:uppercase;color:#333}\n.inv-page .bold{font-weight:700}\n\n.inv-title{\n  display:flex;align-items:center;justify-content:space-between;gap:4mm;\n  padding:0 2mm;border-bottom:.35mm solid #000;flex:0 0 auto;\n}\n.inv-title h1{font-size:11pt;letter-spacing:.16em;text-transform:uppercase;font-weight:700}\n.inv-title .copy{font-size:6.6pt;text-transform:uppercase;letter-spacing:.08em}\n\n.inv-seller{display:flex;gap:3mm;padding:1.6mm 2mm;border-bottom:.35mm solid #000;flex:0 0 auto;overflow:hidden}\n.inv-seller .logo{width:22mm;flex:0 0 22mm;display:flex;align-items:center;justify-content:center}\n.inv-seller .logo img{max-width:22mm;max-height:16mm;object-fit:contain}\n.inv-seller .who{flex:1;min-width:0}\n.inv-seller .who h2{font-size:12pt;font-weight:700;letter-spacing:.01em;line-height:1.1}\n.inv-seller .who p{margin:.6mm 0 0;font-size:7.4pt;line-height:1.3}\n.inv-seller .ids{flex:0 0 62mm;font-size:7.2pt}\n.inv-seller .ids div{display:flex;justify-content:space-between;gap:2mm;border-bottom:.2mm dotted #999;padding:.35mm 0}\n\n.inv-parties{display:flex;border-bottom:.35mm solid #000;flex:0 0 auto;overflow:hidden}\n.inv-parties > div{padding:1.4mm 2mm;overflow:hidden}\n.inv-parties .bill{flex:1 1 34%;border-right:.35mm solid #000}\n.inv-parties .ship{flex:1 1 30%;border-right:.35mm solid #000}\n.inv-parties .meta{flex:0 0 62mm;padding:0}\n.inv-parties .party-name{font-size:8.6pt;font-weight:700;margin:.6mm 0}\n.inv-parties .party-lines{font-size:7.3pt;line-height:1.32}\n.inv-parties .meta table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:6.9pt}\n.inv-parties .meta td{\n  padding:0 2mm;border-bottom:.2mm solid #bbb;line-height:3mm;\n  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;\n}\n.inv-parties .meta td:first-child{color:#333;width:42%}\n.inv-parties .meta tr:last-child td{border-bottom:0}\n\n.inv-strip{display:flex;justify-content:space-between;gap:3mm;padding:0 2mm;\n  border-bottom:.35mm solid #000;font-size:7.2pt;align-items:center;flex:0 0 auto}\n.inv-strip span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n\n.inv-carry{\n  display:flex;align-items:center;justify-content:space-between;gap:3mm;padding:0 2mm;\n  border-bottom:.35mm solid #000;font-size:7.4pt;flex:0 0 auto;overflow:hidden;\n}\n.inv-carry .bold{font-size:8.4pt}\n\n.inv-empty{\n  display:flex;align-items:center;justify-content:center;flex:0 0 auto;\n  border-bottom:.35mm solid #000;font-size:7.4pt;color:#444;overflow:hidden;\n}\n\n.inv-items{flex:0 0 auto;display:flex;flex-direction:column;overflow:hidden;\n  border-bottom:.35mm solid #000}\n.inv-items table{width:100%;border-collapse:collapse;table-layout:fixed}\n.inv-items th{\n  border-bottom:.35mm solid #000;border-right:.2mm solid #000;\n  font-size:6.8pt;text-transform:uppercase;letter-spacing:.03em;font-weight:700;\n  padding:0 1.2mm;overflow:hidden;\n}\n.inv-items td{\n  border-right:.2mm solid #000;padding:0 1.2mm;\n  font-size:7.5pt;vertical-align:top;overflow:hidden;\n  line-height:var(--row-h,4.8mm);\n}\n.inv-items th:last-child,.inv-items td:last-child{border-right:0}\n.inv-items .desc{overflow:hidden;display:-webkit-box;-webkit-box-orient:vertical;\n  overflow-wrap:break-word;word-break:normal;hyphens:none}\n.inv-items tr.filler td{border-bottom:0}\n.inv-items tr.carry td{border-top:.3mm solid #000;font-weight:700;font-size:7.4pt}\n\n.inv-foot{flex:0 0 auto;display:flex;flex-direction:column;overflow:hidden}\n.inv-tax{border-bottom:.35mm solid #000;overflow:hidden;flex:0 0 auto}\n.inv-tax table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:7pt}\n.inv-tax th,.inv-tax td{border-right:.2mm solid #000;border-bottom:.2mm solid #999;padding:0 1.2mm;overflow:hidden}\n.inv-tax th{font-size:6.5pt;text-transform:uppercase;font-weight:700;border-bottom:.3mm solid #000}\n.inv-tax th:last-child,.inv-tax td:last-child{border-right:0}\n.inv-tax tfoot td{font-weight:700;border-top:.3mm solid #000;border-bottom:0}\n\n.inv-totals{display:flex;border-bottom:.35mm solid #000;flex:0 0 auto;overflow:hidden}\n.inv-totals .note{flex:1;padding:1.2mm 2mm;font-size:7pt;line-height:1.35;border-right:.35mm solid #000}\n.inv-totals .sums{flex:0 0 76mm}\n.inv-totals table{width:100%;border-collapse:collapse;font-size:7.6pt}\n.inv-totals td{padding:.5mm 2mm;border-bottom:.2mm solid #bbb}\n.inv-totals td:last-child{text-align:right;font-variant-numeric:tabular-nums;width:38mm}\n.inv-totals tr.grand td{font-size:9.4pt;font-weight:700;border-top:.35mm solid #000;border-bottom:0}\n\n.inv-words{padding:1.1mm 2mm;border-bottom:.35mm solid #000;font-size:7.6pt;flex:0 0 auto;overflow:hidden}\n.inv-words b{font-size:8pt}\n\n.inv-bank{display:flex;flex:0 0 auto;overflow:hidden}\n.inv-bank .bank{flex:1;padding:1.2mm 2mm;border-right:.35mm solid #000;font-size:7.2pt}\n.inv-bank .bank table{border-collapse:collapse;width:100%;max-width:80mm;table-layout:fixed}\n.inv-bank .bank td{padding:.3mm 0;font-size:7.2pt;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.inv-bank .bank td:first-child{color:#333;width:20mm}\n.inv-bank .bank-row{display:flex;align-items:center;gap:2mm}\n.inv-bank .qr{flex:0 0 auto;text-align:center}\n.inv-bank .qr img{width:12mm;height:12mm;display:block}\n.inv-bank .qr-lbl{font-size:5.6pt;color:#555;margin-top:.4mm}\n.inv-bank .terms{flex:1;padding:1.2mm 2mm;border-right:.35mm solid #000;font-size:6.8pt;line-height:1.3}\n.inv-bank .terms-full{flex:1;padding:1.2mm 2mm;border-right:.35mm solid #000;font-size:6.8pt;line-height:1.3}\n.inv-bank .sign{flex:0 0 58mm;padding:1.2mm 2mm;display:flex;flex-direction:column;\n  justify-content:space-between;text-align:center;font-size:7.4pt}\n.inv-bank .sign .img{flex:1;display:flex;align-items:center;justify-content:center;padding:.6mm 0}\n.inv-bank .sign .img img{max-height:12mm;max-width:30mm;object-fit:contain}\n\n.inv-pagefoot{display:flex;justify-content:space-between;padding:0 2mm;\n  border-top:.35mm solid #000;font-size:6.6pt;align-items:center;flex:0 0 auto}\n";

  /* ---- public API ------------------------------------------------------- */
  function buildPagesHtml(data, company, kind) {
    var inv = buildDoc(kind || 'invoice', data, company);
    var pages = paginateItems(inv.lines, inv.groups.rows.length);
    return {
      invoice: inv,
      pages: pages,
      html: pages.map(function (p) { return renderPage(inv, p, pages.length); }).join('')
    };
  }

  // "Modern" print format — pure CSS reskin, same class names as PAGE_STYLE,
  // dispatched by data.printFormat. Must stay byte-for-byte in sync with
  // backend/src/lib/ledgerPrint.js's identical block — see that file's
  // header comments for the full design rationale (left color sidebar,
  // solid-accent item-table header, zebra rows, solid-accent total bar).
  var ACCENT = '#4338CA', ACCENT_TINT = '#EEF2FF', LINE = '#E5E7EB', ROW_LINE = '#F3F4F6',
    TEXT = '#1F2937', MUTED = '#6B7280', DARK = '#1F2937', ON_DARK_MUTED = '#9CA3AF';
  var SIDEBAR_W = 62, SIDEBAR_H = 57;
  var PAGE_STYLE_MODERN = "@page{size:A4 portrait;margin:8mm}\nhtml,body{margin:0;padding:0;background:#fff}\n*{box-sizing:border-box}\n.inv-page{margin:0 auto;break-after:page;page-break-after:always}\n.inv-page:last-child{break-after:auto;page-break-after:auto}\n.inv-page,.inv-page *{-webkit-print-color-adjust:exact;print-color-adjust:exact}\ntr,td,th,.inv-items,.inv-foot{break-inside:avoid;page-break-inside:avoid}\n\n.inv-page{\n  width:194mm;background:#fff;color:" + TEXT + ";box-sizing:border-box;\n  position:relative;display:flex;flex-direction:column;overflow:hidden;\n  font-family:'Inter',Arial,Helvetica,sans-serif;\n  font-size:8pt;line-height:1.22;\n  border:.2mm solid " + LINE + ";\n}\n.inv-page::before{content:'';position:absolute;left:0;top:0;width:" + SIDEBAR_W + "mm;height:" + SIDEBAR_H + "mm;background:" + ACCENT + ";}\n.inv-page *{box-sizing:border-box}\n.inv-page .r{text-align:right}\n.inv-page .c{text-align:center}\n.inv-page .n{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}\n.inv-page .lbl{font-size:6.4pt;letter-spacing:.05em;text-transform:uppercase;color:" + MUTED + "}\n.inv-page .bold{font-weight:700}\n\n.inv-title{\n  display:flex;align-items:center;justify-content:flex-end;gap:2mm;\n  margin-left:" + SIDEBAR_W + "mm;padding:0 3mm;border-bottom:none;flex:0 0 auto;background:transparent;\n}\n.inv-title h1{font-size:11pt;letter-spacing:.1em;text-transform:uppercase;font-weight:700;color:" + ACCENT + "}\n.inv-title .copy{font-size:6.6pt;text-transform:uppercase;letter-spacing:.08em;color:" + MUTED + "}\n\n.inv-seller{\n  position:absolute;left:0;top:0;width:" + SIDEBAR_W + "mm;height:" + (GEO.titleH + GEO.sellerH) + "mm !important;\n  display:flex;flex-direction:column;align-items:center;text-align:center;justify-content:center;gap:1mm;\n  padding:2mm;overflow:hidden;background:transparent;\n}\n.inv-seller .logo{width:auto;flex:none;background:#fff;border-radius:1.6mm;padding:1.2mm;}\n.inv-seller .logo img{max-width:16mm;max-height:12mm;object-fit:contain;display:block;}\n.inv-seller .who{min-width:0}\n.inv-seller .who h2{font-size:11pt;font-weight:700;letter-spacing:0;line-height:1.15;color:#fff}\n.inv-seller .who p{margin:.6mm 0 0;font-size:6.8pt;line-height:1.3;color:rgba(255,255,255,.8)}\n.inv-seller .ids{font-size:6pt;color:rgba(255,255,255,.9);margin-top:1mm;width:100%}\n.inv-seller .ids div{display:block;line-height:1.5;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.inv-seller .ids .lbl{color:rgba(255,255,255,.55);margin-right:.8mm}\n\n.inv-parties{display:flex;margin-left:" + SIDEBAR_W + "mm;border-bottom:.15mm solid " + LINE + ";flex:0 0 auto;overflow:hidden}\n.inv-parties > div{padding:2mm 3mm;overflow:hidden}\n.inv-parties .bill{\n  position:absolute;left:0;top:" + (GEO.titleH + GEO.sellerH) + "mm;width:" + SIDEBAR_W + "mm;height:" + GEO.partiesH + "mm;\n  padding:3mm;border-right:none;color:#fff;overflow:hidden;\n}\n.inv-parties .bill .lbl{color:rgba(255,255,255,.7)}\n.inv-parties .ship{flex:1 1 55%;border-right:.15mm solid " + LINE + "}\n.inv-parties .meta{flex:0 0 60mm;padding:1.6mm 2.4mm;background:" + ACCENT_TINT + ";border-radius:1.6mm;margin:1.4mm 1.4mm 1.4mm 0}\n.inv-parties .party-name{font-size:8.6pt;font-weight:700;margin:.6mm 0;color:" + TEXT + "}\n.inv-parties .party-lines{font-size:7.3pt;line-height:1.32;color:" + MUTED + "}\n.inv-parties .bill .party-name{color:#fff}\n.inv-parties .bill .party-lines{color:rgba(255,255,255,.85)}\n.inv-parties .meta table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:6.9pt}\n.inv-parties .meta td{\n  padding:0 1mm;border-bottom:none;line-height:3mm;\n  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;\n}\n.inv-parties .meta td:first-child{color:" + ACCENT + ";width:42%}\n.inv-parties .meta tr:last-child td{border-bottom:0}\n\n.inv-strip{display:flex;justify-content:space-between;gap:3mm;padding:0 3mm;\n  border-bottom:.15mm solid " + LINE + ";font-size:7.2pt;align-items:center;flex:0 0 auto;color:" + MUTED + "}\n.inv-strip span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n\n.inv-carry{\n  display:flex;align-items:center;justify-content:space-between;gap:3mm;padding:0 3mm;\n  border-bottom:.15mm solid " + LINE + ";font-size:7.4pt;flex:0 0 auto;overflow:hidden;\n}\n.inv-carry .bold{font-size:8.4pt}\n\n.inv-empty{\n  display:flex;align-items:center;justify-content:center;flex:0 0 auto;\n  border-bottom:.15mm solid " + LINE + ";font-size:7.4pt;color:" + MUTED + ";overflow:hidden;\n}\n\n.inv-items{flex:0 0 auto;display:flex;flex-direction:column;overflow:hidden;\n  border-bottom:.15mm solid " + LINE + "}\n.inv-items table{width:100%;border-collapse:collapse;table-layout:fixed}\n.inv-items th{\n  border-bottom:none;border-right:none;background:" + ACCENT + ";\n  font-size:6.8pt;text-transform:uppercase;letter-spacing:.03em;font-weight:700;\n  padding:0 1.2mm;overflow:hidden;color:#fff;\n}\n.inv-items td{\n  border-right:none;border-bottom:.15mm solid " + ROW_LINE + ";padding:0 1.2mm;\n  font-size:7.5pt;vertical-align:top;overflow:hidden;\n  line-height:var(--row-h,4.8mm);color:" + TEXT + ";\n}\n.inv-items th:last-child,.inv-items td:last-child{border-right:0}\n.inv-items tbody tr:nth-child(even) td{background:" + ROW_LINE + "}\n.inv-items .desc{overflow:hidden;display:-webkit-box;-webkit-box-orient:vertical;\n  overflow-wrap:break-word;word-break:normal;hyphens:none}\n.inv-items tr.filler td{background:none;border-bottom:0}\n.inv-items tr.carry td{border-top:.3mm solid " + ACCENT + ";font-weight:700;font-size:7.4pt;background:none}\n\n.inv-foot{flex:0 0 auto;display:flex;flex-direction:column;overflow:hidden}\n.inv-tax{border-bottom:.15mm solid " + LINE + ";overflow:hidden;flex:0 0 auto}\n.inv-tax table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:7pt}\n.inv-tax th,.inv-tax td{border-right:none;border-bottom:.15mm solid " + ROW_LINE + ";padding:0 1.2mm;overflow:hidden}\n.inv-tax th{font-size:6.5pt;text-transform:uppercase;font-weight:700;border-bottom:none;background:" + ACCENT + ";color:#fff}\n.inv-tax th:last-child,.inv-tax td:last-child{border-right:0}\n.inv-tax tfoot td{font-weight:700;border-top:.3mm solid " + ACCENT + ";border-bottom:0}\n\n.inv-totals{display:flex;border-bottom:.15mm solid " + LINE + ";flex:0 0 auto;overflow:hidden}\n.inv-totals .note{flex:1;padding:2mm 3mm;font-size:7pt;line-height:1.35;border-right:.15mm solid " + LINE + ";color:" + MUTED + "}\n.inv-totals .sums{flex:0 0 76mm;background:" + ACCENT_TINT + ";border-radius:1.6mm;margin:1.6mm 1.6mm 1.6mm 0;overflow:hidden}\n.inv-totals table{width:100%;border-collapse:collapse;font-size:7.6pt}\n.inv-totals td{padding:.6mm 2.6mm;border-bottom:.15mm solid #E0E7FF;color:" + TEXT + "}\n.inv-totals td:last-child{text-align:right;font-variant-numeric:tabular-nums;width:38mm}\n.inv-totals tr.grand td{font-size:9.8pt;font-weight:700;border-top:none;border-bottom:0;background:" + ACCENT + ";color:#fff;padding:1.4mm 2.6mm}\n\n.inv-words{padding:1.4mm 3mm;border-bottom:.15mm solid " + LINE + ";font-size:7.6pt;flex:0 0 auto;overflow:hidden;color:" + MUTED + "}\n.inv-words b{font-size:8pt;color:" + TEXT + "}\n\n.inv-bank{display:flex;flex:0 0 auto;overflow:hidden}\n.inv-bank .bank{flex:1;padding:1.6mm 3mm;border-right:.15mm solid " + LINE + ";font-size:7.2pt}\n.inv-bank .bank table{border-collapse:collapse;width:100%;max-width:80mm;table-layout:fixed}\n.inv-bank .bank td{padding:.3mm 0;font-size:7.2pt;color:" + MUTED + ";white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.inv-bank .bank td:first-child{color:" + ACCENT + ";width:20mm}\n.inv-bank .bank-row{display:flex;align-items:center;gap:2mm}\n.inv-bank .qr{flex:0 0 auto;text-align:center}\n.inv-bank .qr img{width:12mm;height:12mm;display:block}\n.inv-bank .qr-lbl{font-size:5.6pt;color:" + MUTED + ";margin-top:.4mm}\n.inv-bank .terms{flex:1;padding:1.6mm 3mm;border-right:.15mm solid " + LINE + ";font-size:6.8pt;line-height:1.3;color:" + MUTED + "}\n.inv-bank .terms-full{flex:1;padding:1.6mm 3mm;border-right:.15mm solid " + LINE + ";font-size:6.8pt;line-height:1.3;color:" + MUTED + "}\n.inv-bank .sign{flex:0 0 58mm;padding:1.6mm 3mm;display:flex;flex-direction:column;\n  justify-content:space-between;text-align:center;font-size:7.4pt;color:" + TEXT + "}\n.inv-bank .sign .img{flex:1;display:flex;align-items:center;justify-content:center;padding:.6mm 0}\n.inv-bank .sign .img img{max-height:12mm;max-width:30mm;object-fit:contain}\n\n.inv-pagefoot{display:flex;justify-content:space-between;padding:1.2mm 3mm;\n  border-top:none;font-size:6.6pt;align-items:center;flex:0 0 auto;background:" + DARK + ";color:" + ON_DARK_MUTED + "}\n";
  var MODERN_FONT_LINKS = '<link rel="preconnect" href="https://fonts.googleapis.com">' +
    '<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">';

  function buildDocument(data, company, kind) {
    var built = buildPagesHtml(data, company, kind);
    var title = String(built.invoice.meta.invoiceNo || built.invoice.doc.title).replace(/\//g, '-') +
      ' - ' + String(data.buyerName || 'Buyer').replace(/[^a-zA-Z0-9 ]/g, '').trim();
    var modern = data.printFormat === 'modern';
    built.document = '<!DOCTYPE html><html><head><meta charset="utf-8">' +
      (modern ? MODERN_FONT_LINKS : '') + '<title>' +
      esc(title) + '</title><style>' + (modern ? PAGE_STYLE_MODERN : PAGE_STYLE) + '</style></head><body>' +
      built.html + '</body></html>';
    return built;
  }

  function print(data, company, kind) {
    var built;
    try {
      built = buildDocument(data, company || (typeof COMPANY !== 'undefined' ? COMPANY : {}), kind);
    } catch (err) {
      console.error('[print] could not build the document:', err);
      if (typeof showToast === 'function') showToast('Could not build the document for printing.', 'error');
      return Promise.reject(err);
    }
    return new Promise(function (resolve, reject) {
      var win = window.open('', 'gme_doc_print_' + (kind || 'invoice'), 'width=850,height=1000');
      if (!win) {
        if (typeof showToast === 'function')
          showToast('Could not open the print window — please allow popups for this page and try again.', 'error');
        reject(new Error('popup blocked'));
        return;
      }
      win.document.open();
      win.document.write(built.document);
      win.document.close();
      var go = function () {
        // Logo/Signature/Stamp are now Drive-hosted URLs, not inline data —
        // they need an actual network fetch, unlike everything else in this
        // self-contained document. A fixed short delay isn't enough on a
        // slower connection: print() would fire before they arrive, so the
        // first attempt comes out missing them (a retry then "works"
        // because the browser has since cached them). Wait for every image
        // to actually finish loading instead of guessing a delay.
        waitForImagesToLoad(win.document, 4000).then(function () {
          win.focus(); win.print(); resolve(built);
        });
      };
      if (win.document.readyState === 'complete') go();
      else win.addEventListener('load', go);
    });
  }

  // Resolves once every <img> in `doc` has finished loading (or errored —
  // a broken image link must never hang the print flow forever), capped at
  // maxWaitMs as a safety net in case something never settles.
  function waitForImagesToLoad(doc, maxWaitMs) {
    return new Promise(function (resolve) {
      var imgs = Array.prototype.slice.call(doc.images || []);
      if (!imgs.length) { resolve(); return; }
      var pending = imgs.length, settled = false;
      function settle() { if (!settled) { settled = true; resolve(); } }
      function onOne() { pending--; if (pending <= 0) settle(); }
      imgs.forEach(function (img) {
        if (img.complete) { onOne(); return; }
        img.addEventListener('load', onOne, { once: true });
        img.addEventListener('error', onOne, { once: true });
      });
      setTimeout(settle, maxWaitMs);
    });
  }

  return {
    GEO: GEO, DOCS: DOCS,
    print: print, buildDocument: buildDocument, buildPagesHtml: buildPagesHtml,
    printDocument: function (kind, data, company) { return print(data, company, kind); },
    buildInvoice: buildInvoice, buildDoc: buildDoc, paginateItems: paginateItems,
    calculatePageCapacity: calculatePageCapacity, numberToIndianWords: numberToIndianWords,
    textWidthMM: textWidthMM, wrappedLineCount: wrappedLineCount, rowUnitsFor: rowUnitsFor,
    waitForImagesToLoad: waitForImagesToLoad
  };
})();

/* Same name, same signature, same call sites. */
// HSN show/hide: front-end only print option, ticked by default.
var invShowHsn = true;
function setInvShowHsn(on) {
  invShowHsn = !!on;
  document.querySelectorAll('.inv-show-hsn').forEach(function (el) { el.checked = invShowHsn; });
}
function printInvoiceHtml(data) {
  return LedgerPrint.print(Object.assign({}, data, { showHsn: invShowHsn }));
}


// ── HELPERS ───────────────────────────────────────────────────────────────────
function fmtDate(d){
  if(!d)return'—';
  const dt=new Date(d);if(isNaN(dt))return String(d);
  return dt.toLocaleDateString('en-IN',{day:'2-digit',month:'short',year:'numeric'});
}
// Robust DD-MM-YYYY formatter used by the print templates (Invoice/Challan/
// Quotation). Handles both a plain "YYYY-MM-DD" string (from <input
// type="date">) and an ISO datetime string like "YYYY-MM-DDTHH:mm:ss.sssZ"
// that Sheets can return when a date cell auto-converts to a Date object.
function fmtDMY(d){
  if(!d)return'-';
  const s=String(d).includes('T')?String(d).split('T')[0]:String(d);
  const p=s.split('-');
  return p.length===3?(p[2]+'-'+p[1]+'-'+p[0]):'-';
}

function numberToWords(price){
  const sgl=["Zero","One","Two","Three","Four","Five","Six","Seven","Eight","Nine"];
  const dbl=["Ten","Eleven","Twelve","Thirteen","Fourteen","Fifteen","Sixteen","Seventeen","Eighteen","Nineteen"];
  const tens=["","Ten","Twenty","Thirty","Forty","Fifty","Sixty","Seventy","Eighty","Ninety"];
  if(price===0)return"Zero Only";
  if(price.toString().length>9)return"Amount too large";
  const n=Math.round(price).toString().padStart(9,'0');
  const cr=parseInt(n.substring(0,2)),lk=parseInt(n.substring(2,4)),th=parseInt(n.substring(4,6)),hu=parseInt(n.substring(6,7)),t=parseInt(n.substring(7,9));
  let w='';
  const proc=(num,suf)=>{if(num>0){if(num<10)w+=sgl[num]+' '+suf+' ';else if(num<20)w+=dbl[num-10]+' '+suf+' ';else{w+=tens[Math.floor(num/10)]+' ';if(num%10>0)w+=sgl[num%10]+' ';w+=suf+' ';}}};
  proc(cr,'Crore');proc(lk,'Lakh');proc(th,'Thousand');
  if(hu>0)w+=sgl[hu]+' Hundred ';
  if(t>0){if(w!=='')w+='and ';if(t<10)w+=sgl[t]+' ';else if(t<20)w+=dbl[t-10]+' ';else{w+=tens[Math.floor(t/10)]+' ';if(t%10>0)w+=sgl[t%10]+' ';}}
  return w.trim()+' Only';
}

// ── CHALLAN STATE ────────────────────────────────────────────────────────────
let challanState = {
  challanNo:'', date:new Date().toISOString().split('T')[0],
  refInvoiceNo:'', transport:'', notes:'', printFormat:'default', showGstin:true,
  buyer:{name:'',address:'',gstin:'',state:'Maharashtra',phone:'',email:''},
  items:[], isSaved:false,
  buyerSearchTimeout:null, editMode:false, originalChallanNo:''
};
let liveChallans=[];

// ── OPEN / CLOSE CHALLAN PAGE ─────────────────────────────────────────────────
function openNewChallanPage(){
  document.getElementById('main-topbar').style.display='none';
  const nhdr=document.getElementById('inv-page-header');if(nhdr)nhdr.style.display='none';
  const qhdr=document.getElementById('quotation-page-header');if(qhdr)qhdr.style.display='none';
  const cnhdr3=document.getElementById('creditnote-page-header');if(cnhdr3)cnhdr3.style.display='none';
  const certhdr3=document.getElementById('certificate-page-header');if(certhdr3)certhdr3.style.display='none';
  document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

  // Reset state
  challanState={
    challanNo:'', date:new Date().toISOString().split('T')[0],
    refInvoiceNo:'', transport:'', notes:'', printFormat:COMPANY.defaultPrintFormat||'default', showGstin:true,
    buyer:{name:'',address:'',gstin:'',state:'Maharashtra',phone:'',email:''},
    items:[], isSaved:false, buyerSearchTimeout:null, editMode:false, originalChallanNo:''
  };
  syncFmtPicker('ch-print-format',challanState.printFormat);
  const chGstEl=document.getElementById('ch-show-gstin'); if(chGstEl) chGstEl.checked=challanState.showGstin;
  const ctitle=document.getElementById('challan-page-title');if(ctitle)ctitle.textContent='New Delivery Challan';
  const clbl=document.getElementById('challan-save-btn-label');if(clbl)clbl.textContent='Save Challan';
  const ss=document.getElementById('challan-save-status');if(ss){ss.textContent='● Unsaved';ss.style.color='var(--text3)';}

  // Reset fields
  ['ch-no','ch-ref-inv','ch-transport','ch-buyer-name','ch-buyer-address','ch-buyer-gstin','ch-buyer-phone','ch-buyer-email','ch-notes'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});
  document.getElementById('ch-date').value=challanState.date;
  document.getElementById('ch-buyer-state').value='Maharashtra';
  document.getElementById('ch-buyer-dropdown').style.display='none';
  document.getElementById('challan-items').innerHTML='';
  document.getElementById('ch-no-status').textContent='';

  document.getElementById('challan-page-header').style.display='flex';
  document.getElementById('page-new-challan').classList.remove('page-hidden');
  addChallanItem();
  fetchNextChallanNo();
}

function closeNewChallanPage(){
  document.getElementById('challan-page-header').style.display='none';
  document.getElementById('page-new-challan').classList.add('page-hidden');
  document.getElementById('main-topbar').style.display='';
  navigate('challans');
}

// ── FETCH NEXT CHALLAN NO ─────────────────────────────────────────────────────
async function fetchNextChallanNo(){
  const spin=document.getElementById('ch-no-spin');
  const statusEl=document.getElementById('ch-no-status');
  const input=document.getElementById('ch-no');
  const token=sessionStorage.getItem('gme_token')||'';
  if(spin)spin.style.display='inline-block';
  if(statusEl)statusEl.textContent='Fetching from Sheets…';
  if(input)input.disabled=true;
  try{
    const res=await fetch(googleScriptUrl+'?action=getNextChallanNo&token='+encodeURIComponent(token));
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(data.challanNo){
      challanState.challanNo=data.challanNo;
      input.value=data.challanNo;
      if(statusEl)statusEl.textContent='✓ Auto-set from Sheets';
    }
  }catch(err){
    if(statusEl)statusEl.textContent='⚠ Offline — enter manually';
  }finally{
    if(spin)spin.style.display='none';if(input)input.disabled=false;
  }
}

// ── CHALLAN LINE ITEMS ────────────────────────────────────────────────────────
function addChallanItem(){
  const id=Date.now()*1000+(++__gmeItemIdSeq%1000);
  challanState.items.push({id,desc:'',hsn:'',qty:1,unit:'Nos',remarks:''});
  const tr=document.createElement('tr');
  tr.id='chi-'+id;
  tr.innerHTML=`
    <td style="position:relative;">
      <div class="item-desc-wrap">
        <input type="text" value="" placeholder="Type to search or enter description…" style="width:100%;" autocomplete="off"
          oninput="updateChallanItem(${id},'desc',this.value);onItemDescInput(${id},this.value,'ch');"
          onblur="setTimeout(()=>closeItemDropdown(${id},'ch'),180)"
          class="chi-desc-${id}"/>
        <div class="item-dropdown" id="idrop-ch-${id}" style="display:none;"></div>
      </div>
    </td>
    <td><input type="text" value="" placeholder="HSN" style="width:100%;" oninput="updateChallanItem(${id},'hsn',this.value)" class="chi-hsn-${id}"/></td>
    <td><input type="number" value="1" min="0" style="width:100%;" oninput="updateChallanItem(${id},'qty',this.value);" class="chi-qty-${id}"/></td>
    <td><select style="width:100%;" onchange="updateChallanItem(${id},'unit',this.value)" class="chi-unit-${id}"><option>Nos</option><option>Hrs</option><option>Pcs</option><option>Kg</option><option>Ltr</option><option>Box</option><option>Mtr</option><option>Set</option></select></td>
    <td><input type="text" value="" placeholder="Remarks…" style="width:100%;" oninput="updateChallanItem(${id},'remarks',this.value)"/></td>
    <td><button class="remove-row" onclick="removeChallanItem(${id})">✕</button></td>`;
  document.getElementById('challan-items').appendChild(tr);
}

function updateChallanItem(id,field,value){
  const item=challanState.items.find(i=>i.id===id);if(!item)return;
  item[field]=(field==='qty')?(parseFloat(value)||0):value;
  challanState.isSaved=false;
}

function removeChallanItem(id){
  challanState.items=challanState.items.filter(i=>i.id!==id);
  const row=document.getElementById('chi-'+id);if(row)row.remove();
}

// ── CHALLAN BUYER SEARCH ──────────────────────────────────────────────────────
function closeChallanBuyerDropdown(){
  document.getElementById('ch-buyer-dropdown').style.display='none';
  document.getElementById('ch-buyer-dropdown').innerHTML='';
}

function populateChallanBuyerFields(b){
  challanState.buyer={name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',phone:b.phone||b.Phone||'',email:b.email||b.Email||''};
  challanState.isSaved=false;
  document.getElementById('ch-buyer-name').value=challanState.buyer.name;
  document.getElementById('ch-buyer-address').value=challanState.buyer.address;
  document.getElementById('ch-buyer-gstin').value=challanState.buyer.gstin;
  document.getElementById('ch-buyer-state').value=challanState.buyer.state;
  document.getElementById('ch-buyer-phone').value=challanState.buyer.phone;
  document.getElementById('ch-buyer-email').value=challanState.buyer.email;
}

async function onChallanBuyerChange(val){
  challanState.buyer.name=val;challanState.isSaved=false;
  clearTimeout(challanState.buyerSearchTimeout);closeChallanBuyerDropdown();
  const query=val.trim();if(query.length<2)return;
  const local=invState.savedBuyers.filter(b=>(b.name||b.Name||'').toLowerCase().includes(query.toLowerCase()));
  if(local.length){
    const box=document.getElementById('ch-buyer-dropdown');
    box.innerHTML=local.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name||b.Name||'')}</div><div class="buyer-option-sub">${escapeHtml(b.address||b.Address||'')}</div></div>`).join('');
    box.style.display='block';
    box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateChallanBuyerFields(local[parseInt(el.dataset.idx)]);closeChallanBuyerDropdown();showToast('Buyer loaded','success');});});
  }
  challanState.buyerSearchTimeout=setTimeout(async()=>{
    const token=sessionStorage.getItem('gme_token')||'';
    try{
      const res=await fetch(`${googleScriptUrl}?action=searchBuyer&q=${encodeURIComponent(query)}&token=${encodeURIComponent(token)}`);
      const data=await res.json();
      if(data.sessionExpired){doLogout();return;}
      if(data.buyers&&data.buyers.length){
        const norm=data.buyers.map(b=>({name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',phone:b.phone||b.Phone||'',email:b.email||b.Email||''}));
        norm.forEach(b=>{const idx=invState.savedBuyers.findIndex(x=>(x.name||x.Name)===b.name);if(idx>=0)invState.savedBuyers[idx]=b;else invState.savedBuyers.push(b);});
        const box=document.getElementById('ch-buyer-dropdown');
        box.innerHTML=norm.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name)}</div><div class="buyer-option-sub">${escapeHtml(b.address)}${b.gstin?' · '+escapeHtml(b.gstin):''}</div></div>`).join('');
        box.style.display='block';
        box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateChallanBuyerFields(norm[parseInt(el.dataset.idx)]);closeChallanBuyerDropdown();showToast('Buyer loaded','success');});});
      }
    }catch(e){}
  },400);
}

document.addEventListener('click',e=>{
  if(!e.target.closest('#ch-buyer-name')&&!e.target.closest('#ch-buyer-dropdown'))closeChallanBuyerDropdown();
});

async function handleSaveChallanBuyer(){
  if(!challanState.buyer.name.trim()){showToast('Please enter a buyer name','error');return;}
  const payload={action:'addBuyer',token:sessionStorage.getItem('gme_token')||'',username:sessionStorage.getItem('gme_username')||'Unknown',data:challanState.buyer};
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.result==='success')showToast(`Buyer "${challanState.buyer.name}" saved to Sheets!`,'success');
    else showToast('Saved.','success');
  }catch(e){showToast('Could not reach Google Sheets.','error');}
}

// ── SAVE CHALLAN → GAS ───────────────────────────────────────────────────────
async function handleSaveChallan(){
  if(challanState.editMode){ return handleUpdateChallanToSheets(); }
  const challanNo=document.getElementById('ch-no').value.trim();
  if(!challanNo){showToast('Challan No. is required.','error');return;}
  if(!challanState.buyer.name.trim()){showToast('Consignee name is required.','error');return;}
  if(!challanState.items.length){showToast('Add at least one item.','error');return;}

  const btn=document.getElementById('challan-save-btn');
  if(btn){btn.disabled=true;btn.textContent='Saving…';}

  const cleanItems=challanState.items.map(item=>({
    desc:item.desc||'', hsn:item.hsn||'',
    qty:parseFloat(item.qty)||0, unit:item.unit||'Nos', remarks:item.remarks||''
  }));

  const payload={
    action:'saveChallan',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    challanNo,
    date:document.getElementById('ch-date').value||'',
    refInvoiceNo:document.getElementById('ch-ref-inv').value.trim()||'',
    transport:document.getElementById('ch-transport').value.trim()||'',
    notes:document.getElementById('ch-notes').value.trim()||'',
    buyerName:challanState.buyer.name,
    buyerPhone:challanState.buyer.phone||'',
    buyerEmail:challanState.buyer.email||'',
    buyerAddress:challanState.buyer.address||'',
    buyerGstin:challanState.buyer.gstin||'',
    buyerState:challanState.buyer.state||'Maharashtra',
    itemsJson:JSON.stringify(cleanItems),
    printFormat:challanState.printFormat||'default', showGstin:challanState.showGstin!==false
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false&&result.message&&result.message.toLowerCase().includes('duplicate')){
      showToast(`Challan "${challanNo}" already exists!`,'error');
    }else if(result.success!==false){
      challanState.isSaved=true;
      const ss=document.getElementById('challan-save-status');
      if(ss){ss.textContent='✓ Saved';ss.style.color='var(--success)';}
      showToast(result.emailSent?'Challan saved! 📧 Email sent.':'Challan saved to Google Sheets.','success');
    }else{
      showToast('Error: '+(result.message||'Unknown response'),'error');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn){btn.disabled=false;btn.textContent='Save Challan';}}
}

// ── UPDATE EXISTING CHALLAN (GAS) — overwrites the original Sheets row ───────
async function handleUpdateChallanToSheets(){
  const challanNo=document.getElementById('ch-no').value.trim();
  if(!challanNo){showToast('Challan No. is required.','error');return;}
  if(!challanState.buyer.name.trim()){showToast('Consignee name is required.','error');return;}
  if(!challanState.items.length){showToast('Add at least one item.','error');return;}

  const btn=document.getElementById('challan-save-btn');
  const lbl=document.getElementById('challan-save-btn-label');
  if(btn)btn.disabled=true; if(lbl)lbl.textContent='Updating…';

  const cleanItems=challanState.items.map(item=>({
    desc:item.desc||'', hsn:item.hsn||'',
    qty:parseFloat(item.qty)||0, unit:item.unit||'Nos', remarks:item.remarks||''
  }));

  const payload={
    action:'updateChallan',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    originalChallanNo:challanState.originalChallanNo,
    challanNo,
    date:document.getElementById('ch-date').value||'',
    refInvoiceNo:document.getElementById('ch-ref-inv').value.trim()||'',
    transport:document.getElementById('ch-transport').value.trim()||'',
    notes:document.getElementById('ch-notes').value.trim()||'',
    buyerName:challanState.buyer.name,
    buyerPhone:challanState.buyer.phone||'',
    buyerEmail:challanState.buyer.email||'',
    buyerAddress:challanState.buyer.address||'',
    buyerGstin:challanState.buyer.gstin||'',
    buyerState:challanState.buyer.state||'Maharashtra',
    itemsJson:JSON.stringify(cleanItems),
    printFormat:challanState.printFormat||'default', showGstin:challanState.showGstin!==false
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false){
      showToast(result.message||'Could not update challan.','error');
    }else{
      challanState.isSaved=true;
      challanState.originalChallanNo=challanNo;
      const ss=document.getElementById('challan-save-status');
      if(ss){ss.textContent='✓ Updated';ss.style.color='var(--success)';}
      showToast('Challan updated in Google Sheets.','success');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn)btn.disabled=false; if(lbl)lbl.textContent='Update Challan';}
}

// ── LOAD CHALLANS LIST ────────────────────────────────────────────────────────
async function loadAndRenderChallans(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('challans-body').innerHTML='<tr><td colspan="6" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getChallansData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveChallans=data.challans||[];
    renderChallansTable(liveChallans);
  }catch(e){
    document.getElementById('challans-body').innerHTML='<tr><td colspan="6" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderChallansTable(challans){
  if(!challans.length){
    document.getElementById('challans-body').innerHTML='<tr><td colspan="6"><div class="empty-state" style="padding:30px;"><h3>No challans yet</h3><p>Create your first delivery challan.</p></div></td></tr>';
    return;
  }
  document.getElementById('challans-body').innerHTML=[...challans].reverse().map(ch=>{
    let items=[];try{items=JSON.parse(ch['Items (JSON)']||'[]');}catch(e){}
    const no=escapeForInlineHandler(ch['Challan No']);
    const phone=escapeForInlineHandler(ch['Buyer Phone']);
    const email=escapeForInlineHandler(ch['Buyer Email']);
    return`<tr>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(ch['Challan No'])||'-'}</td>
      <td>${escapeHtml(ch['Buyer Name'])||'-'}</td>
      <td class="hide-mobile">${fmtDate(ch['Date'])}</td>
      <td class="hide-mobile" style="font-size:12px;color:var(--text3);">${escapeHtml(ch['Ref Invoice No'])||'-'}</td>
      <td class="hide-mobile" style="font-size:12px;">${items.length} item(s)</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:4px 10px;font-size:12px;" onclick="viewChallan('${no}')">View</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="editChallan('${no}')">Edit</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="reprintChallan('${no}')">Reprint</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendChallanWhatsapp('${no}','${phone}')">WhatsApp</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendChallanEmailToBuyer('${no}','${email}')">Email</button>
        <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="deleteChallan('${no}')">Delete</button>
      </td>
    </tr>`;
  }).join('');
}

function filterChallans(val){
  const q=val.toLowerCase();
  renderChallansTable(liveChallans.filter(c=>(c['Challan No']||'').toLowerCase().includes(q)||(c['Buyer Name']||'').toLowerCase().includes(q)));
}

// ── BUYER-FACING SEND — WhatsApp click-to-chat + direct email ────────────────
// Mirrors sendInvoiceWhatsapp/sendInvoiceEmailToBuyer exactly — see those
// for the fuller comment. Manual-trigger only, same as Invoice/Certificate;
// never fires automatically on save.
function sendChallanWhatsapp(challanNo, buyerPhone){
  challanNo=String(challanNo||'').trim();
  buyerPhone=String(buyerPhone||'');
  if(!challanNo){ showToast('Challan number missing.','error'); return; }
  const digits=buyerPhone.replace(/[^\d]/g,'');
  if(!digits){ showToast('No buyer phone on file for this challan.','error'); return; }
  showToast('Preparing challan PDF…');
  gasPostAMC('getChallanWhatsappLink',{challanNo}).then(d=>{
    if(!d.success){ showToast(d.message||'Could not prepare WhatsApp message.','error'); return; }
    const waDigits=String(d.phone||buyerPhone||'').replace(/[^\d]/g,'');
    const waPhone=waDigits.length===10?'91'+waDigits:waDigits;
    const text=`Hi ${d.buyerName||''}, please find your delivery challan ${challanNo} here: ${d.pdfUrl}`;
    window.open(`https://wa.me/${waPhone}?text=${encodeURIComponent(text)}`,'_blank');
  }).catch(()=>showToast('Failed to prepare WhatsApp message — check connection.','error'));
}

function sendChallanEmailToBuyer(challanNo, buyerEmail){
  challanNo=String(challanNo||'').trim();
  buyerEmail=String(buyerEmail||'').trim();
  if(!challanNo){ showToast('Challan number missing.','error'); return; }
  if(!buyerEmail){ showToast('No buyer email on file for this challan.','error'); return; }
  showToast('Sending challan email…');
  gasPostAMC('sendChallanToBuyer',{challanNo}).then(d=>{
    showToast(d.message||(d.success?'Challan emailed.':'Email failed.'), d.success?'success':'error');
  }).catch(()=>showToast('Failed to send email — check connection.','error'));
}

// Admin-only on the backend, logged — see the comment above deleteInvoice.
function deleteChallan(challanNo){
  challanNo=String(challanNo||'').trim();
  if(!challanNo){ showToast('Challan number missing.','error'); return; }
  if(!confirm('Delete challan '+challanNo+'? This cannot be undone.')) return;
  gasPostAMC('deleteChallan',{challanNo}).then(d=>{
    if(d.success){
      showToast('Challan deleted.','error');
      closeModal('challan-view-modal');
      loadAndRenderChallans();
    } else {
      showToast(d.message||'Delete failed.','error');
    }
  }).catch(()=>showToast('Delete failed — check connection.','error'));
}

// ── PRINT CHALLAN ─────────────────────────────────────────────────────────────
function handlePrintChallan(){
  if(!challanState.isSaved){showToast('Please save the challan before printing!','error');return;}
  const cleanItems=challanState.items.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:item.qty,unit:item.unit||'Nos',remarks:item.remarks||''}));
  printChallanHtml({
    challanNo:document.getElementById('ch-no').value.trim(),
    date:document.getElementById('ch-date').value,
    refInvoiceNo:document.getElementById('ch-ref-inv').value.trim(),
    transport:document.getElementById('ch-transport').value.trim(),
    notes:document.getElementById('ch-notes').value.trim(),
    buyerName:challanState.buyer.name,
    buyerAddress:challanState.buyer.address,
    buyerGstin:challanState.buyer.gstin,
    buyerState:challanState.buyer.state,
    buyerPhone:challanState.buyer.phone,
    buyerEmail:challanState.buyer.email,
    items:cleanItems, printFormat:challanState.printFormat||'default', showGstin:challanState.showGstin!==false
  });
}

async function reprintChallan(challanNo){
  showToast('Loading challan…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getChallansData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const ch=(data.challans||[]).find(c=>(c['Challan No']||'').toString().trim()===challanNo.trim());
    if(!ch){showToast('Challan not found.','error');return;}
    let items=[];try{items=JSON.parse(ch['Items (JSON)']||'[]');}catch(e){}
    printChallanHtml({
      challanNo:ch['Challan No'],date:ch['Date'],refInvoiceNo:ch['Ref Invoice No']||'',
      transport:ch['Transport']||'',notes:ch['Notes']||'',
      buyerName:ch['Buyer Name'],buyerAddress:ch['Buyer Address'],
      buyerGstin:ch['Buyer GSTIN'],buyerState:ch['Buyer State']||'Maharashtra',
      buyerPhone:ch['Buyer Phone']||'',buyerEmail:ch['Buyer Email']||'',items,
      printFormat:ch['Print Format']||'default', showGstin:ch['Show GSTIN']!=='No'
    });
  }catch(e){showToast('Failed to load challan for print.','error');}
}

// ── VIEW CHALLAN (read-only) ──────────────────────────────────────────────────
let _viewedChallanData=null;
async function viewChallan(challanNo){
  showToast('Loading challan…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getChallansData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const ch=(data.challans||[]).find(c=>(c['Challan No']||'').toString().trim()===challanNo.trim());
    if(!ch){showToast('Challan not found.','error');return;}
    let items=[];try{items=JSON.parse(ch['Items (JSON)']||'[]');}catch(e){}
    _viewedChallanData={
      challanNo:ch['Challan No'],date:ch['Date'],refInvoiceNo:ch['Ref Invoice No']||'',
      transport:ch['Transport']||'',notes:ch['Notes']||'',
      buyerName:ch['Buyer Name'],buyerAddress:ch['Buyer Address'],
      buyerGstin:ch['Buyer GSTIN'],buyerState:ch['Buyer State']||'Maharashtra',
      buyerPhone:ch['Buyer Phone']||'',buyerEmail:ch['Buyer Email']||'',items
    };
    const itemsRowsHtml=items.map((it,i)=>`<tr><td>${i+1}</td><td>${escapeHtml(it.desc||'')}</td><td>${escapeHtml(it.hsn||'')}</td><td style="text-align:right;">${escapeHtml(it.qty)}</td><td>${escapeHtml(it.unit||'Nos')}</td><td>${escapeHtml(it.remarks||'')}</td></tr>`).join('');
    document.getElementById('challan-view-body').innerHTML=`
      <div class="form-grid" style="margin-bottom:16px;">
        <div><div style="font-size:11px;color:var(--text3);">Challan No.</div><div style="font-weight:600;">${escapeHtml(ch['Challan No'])||'-'}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Date</div><div style="font-weight:600;">${fmtDate(ch['Date'])}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Ref. Invoice No.</div><div style="font-weight:600;">${escapeHtml(ch['Ref Invoice No'])||'-'}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Transport</div><div style="font-weight:600;">${escapeHtml(ch['Transport'])||'-'}</div></div>
      </div>
      <div style="margin-bottom:16px;">
        <div style="font-size:11px;color:var(--text3);text-transform:uppercase;">Consignee (Ship To)</div>
        <div style="font-weight:600;">${escapeHtml(ch['Buyer Name'])||'-'}</div>
        <div style="font-size:13px;color:var(--text2);white-space:pre-line;">${escapeHtml(ch['Buyer Address'])||'-'}</div>
        <div style="font-size:12px;color:var(--text3);margin-top:2px;">GSTIN: ${escapeHtml(ch['Buyer GSTIN'])||'Unregistered'}${ch['Buyer Phone']?' · Ph: '+escapeHtml(ch['Buyer Phone']):''}${ch['Buyer Email']?' · '+escapeHtml(ch['Buyer Email']):''}</div>
      </div>
      <table class="items-table">
        <thead><tr><th>#</th><th>Description</th><th>HSN</th><th style="text-align:right;">Qty</th><th>Unit</th><th>Remarks</th></tr></thead>
        <tbody>${itemsRowsHtml||'<tr><td colspan="6" style="text-align:center;color:var(--text3);">No items</td></tr>'}</tbody>
      </table>
      ${ch['Notes']?`<div style="margin-top:14px;font-size:12px;color:var(--text2);"><strong>Notes:</strong> ${escapeHtml(ch['Notes'])}</div>`:''}`;
    openModal('challan-view-modal');
  }catch(e){showToast('Failed to load challan.','error');}
}
function printViewedChallan(){ if(_viewedChallanData) printChallanHtml(_viewedChallanData); }

// ── EDIT CHALLAN — loads a saved challan into the New Challan page for editing ─
async function editChallan(challanNo){
  showToast('Loading challan for edit…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getChallansData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const ch=(data.challans||[]).find(c=>(c['Challan No']||'').toString().trim()===challanNo.trim());
    if(!ch){showToast('Challan not found.','error');return;}
    let items=[];try{items=JSON.parse(ch['Items (JSON)']||'[]');}catch(e){}

    document.getElementById('main-topbar').style.display='none';
    const nhdr=document.getElementById('inv-page-header');if(nhdr)nhdr.style.display='none';
    const qhdr=document.getElementById('quotation-page-header');if(qhdr)qhdr.style.display='none';
    const cnhdr4=document.getElementById('creditnote-page-header');if(cnhdr4)cnhdr4.style.display='none';
    document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

    challanState={
      challanNo:ch['Challan No']||'', date:toDateInputValue(ch['Date']),
      refInvoiceNo:ch['Ref Invoice No']||'', transport:ch['Transport']||'', notes:ch['Notes']||'',
      printFormat:ch['Print Format']||'default', showGstin:ch['Show GSTIN']!=='No',
      buyer:{name:ch['Buyer Name']||'',address:ch['Buyer Address']||'',gstin:ch['Buyer GSTIN']||'',state:ch['Buyer State']||'Maharashtra',phone:ch['Buyer Phone']||'',email:ch['Buyer Email']||''},
      items:[], isSaved:true, buyerSearchTimeout:null,
      editMode:true, originalChallanNo:ch['Challan No']||''
    };

    document.getElementById('ch-no').value=challanState.challanNo;
    document.getElementById('ch-date').value=challanState.date;
    document.getElementById('ch-ref-inv').value=challanState.refInvoiceNo;
    document.getElementById('ch-transport').value=challanState.transport;
    syncFmtPicker('ch-print-format',challanState.printFormat);
    const chGstEl2=document.getElementById('ch-show-gstin'); if(chGstEl2) chGstEl2.checked=challanState.showGstin;
    document.getElementById('ch-buyer-name').value=challanState.buyer.name;
    document.getElementById('ch-buyer-address').value=challanState.buyer.address;
    document.getElementById('ch-buyer-gstin').value=challanState.buyer.gstin;
    document.getElementById('ch-buyer-state').value=challanState.buyer.state;
    document.getElementById('ch-buyer-phone').value=challanState.buyer.phone;
    document.getElementById('ch-buyer-email').value=challanState.buyer.email;
    document.getElementById('ch-notes').value=challanState.notes;
    document.getElementById('ch-buyer-dropdown').style.display='none';
    document.getElementById('challan-items').innerHTML='';
    document.getElementById('ch-no-status').textContent='';

    items.forEach(it=>{
      addChallanItem();
      const last=challanState.items[challanState.items.length-1];
      last.desc=it.desc||''; last.hsn=it.hsn||''; last.qty=parseFloat(it.qty)||0;
      last.unit=it.unit||'Nos'; last.remarks=it.remarks||'';
      const dEl=document.querySelector('.chi-desc-'+last.id); if(dEl)dEl.value=last.desc;
      const hEl=document.querySelector('.chi-hsn-'+last.id); if(hEl)hEl.value=last.hsn;
      const qEl=document.querySelector('.chi-qty-'+last.id); if(qEl)qEl.value=last.qty;
      const uEl=document.querySelector('.chi-unit-'+last.id); if(uEl)uEl.value=last.unit;
      const row=document.getElementById('chi-'+last.id);
      const rmEl=row?row.querySelector('td:nth-child(5) input'):null; if(rmEl)rmEl.value=last.remarks;
    });
    if(!items.length) addChallanItem();

    const titleEl=document.getElementById('challan-page-title'); if(titleEl)titleEl.textContent='Edit Challan — '+challanState.challanNo;
    const lbl=document.getElementById('challan-save-btn-label'); if(lbl)lbl.textContent='Update Challan';
    const ss=document.getElementById('challan-save-status'); if(ss){ss.textContent='✎ Editing saved challan';ss.style.color='var(--text3)';}

    document.getElementById('challan-page-header').style.display='flex';
    document.getElementById('page-new-challan').classList.remove('page-hidden');
    showToast('Challan loaded — make changes and click Update.','success');
  }catch(e){showToast('Failed to load challan for edit.','error');}
}

// ── CHALLAN PRINT ENGINE (no GST / Amount columns) ───────────────────────────
// Delivery challan now prints through the shared document engine: same
// geometry, same pagination, same escaping as the tax invoice. The previous
// version padded to 21 rows on a single fixed page with overflow:hidden, so a
// challan with 22 or more lines silently dropped the rest off the sheet.
function printChallanHtml(data){
  return LedgerPrint.printDocument('challan', data);
}

// ── PREVIEW (print without save guard) ───────────────────────────────────────
function handlePreviewInvoice(){
  const t=getComputedTotals();
  printInvoiceHtml({
    invoiceNo:invState.invoiceMeta.invoiceNo||'PREVIEW', date:invState.invoiceMeta.date, challanNo:invState.invoiceMeta.challanNo||'',
    buyerName:invState.buyer.name||'-', buyerAddress:invState.buyer.address, buyerGstin:invState.buyer.gstin,
    buyerState:invState.buyer.state, stateCode:invState.buyer.stateCode||'27',
    buyerPhone:invState.buyer.phone, buyerEmail:invState.buyer.email,
    subTotal:t.subTotal, cgstRate:t.cgstRate, sgstRate:t.sgstRate, igstRate:t.igstRate,
    cgstAmount:t.cgstAmt, sgstAmount:t.sgstAmt, igstAmount:t.igstAmt, grandTotal:t.grandTotal,
    items:invState.lineItems.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:item.qty,rate:item.rate,unit:item.unit||'Nos',amount:(parseFloat(item.qty)||0)*(parseFloat(item.rate)||0)})),
    printFormat:invState.invoiceMeta.printFormat||'default', showSignStamp:invState.invoiceMeta.showSignStamp!==false, showGstin:invState.invoiceMeta.showGstin!==false
  });
}

function handlePreviewChallan(){
  const cleanItems=challanState.items.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:item.qty,unit:item.unit||'Nos',remarks:item.remarks||''}));
  printChallanHtml({
    challanNo:document.getElementById('ch-no').value.trim()||'PREVIEW',
    date:document.getElementById('ch-date').value,
    refInvoiceNo:document.getElementById('ch-ref-inv').value.trim(),
    transport:document.getElementById('ch-transport').value.trim(),
    notes:document.getElementById('ch-notes').value.trim(),
    buyerName:challanState.buyer.name||'-',
    buyerAddress:challanState.buyer.address,
    buyerGstin:challanState.buyer.gstin,
    buyerState:challanState.buyer.state,
    buyerPhone:challanState.buyer.phone,
    buyerEmail:challanState.buyer.email,
    items:cleanItems, printFormat:challanState.printFormat||'default', showGstin:challanState.showGstin!==false
  });
}

// ── QUOTATION STATE & HELPERS ─────────────────────────────────────────────────
let quotState = {
  quotNo:'', date:new Date().toISOString().split('T')[0],
  validUntil:'', refNo:'', notes:'', printFormat:'default', showSignStamp:true, showGstin:true,
  buyer:{name:'',address:'',gstin:'',state:'Maharashtra',phone:'',email:''},
  lineItems:[], isSaved:false, buyerSearchTimeout:null, editMode:false, originalQuotNo:''
};
let liveQuotations=[];

function openNewQuotationPage(){
  document.getElementById('main-topbar').style.display='none';
  const nhdr=document.getElementById('inv-page-header');if(nhdr)nhdr.style.display='none';
  const chdr=document.getElementById('challan-page-header');if(chdr)chdr.style.display='none';
  document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

  quotState={
    quotNo:'', date:new Date().toISOString().split('T')[0],
    validUntil:'', refNo:'', notes:'', printFormat:COMPANY.defaultPrintFormat||'default',
    showSignStamp:COMPANY.showSignStamp!==false, showGstin:true,
    buyer:{name:'',address:'',gstin:'',state:'Maharashtra',phone:'',email:''},
    lineItems:[], isSaved:false, buyerSearchTimeout:null, editMode:false, originalQuotNo:''
  };
  syncFmtPicker('qt-print-format',quotState.printFormat);
  const qtSsEl=document.getElementById('qt-show-sign-stamp'); if(qtSsEl) qtSsEl.checked=quotState.showSignStamp;
  const qtGstEl=document.getElementById('qt-show-gstin'); if(qtGstEl) qtGstEl.checked=quotState.showGstin;
  const ss=document.getElementById('quot-save-status');if(ss){ss.textContent='● Unsaved';ss.style.color='var(--text3)';}
  const qtitle=document.getElementById('quotation-page-title');if(qtitle)qtitle.textContent='New Quotation';
  const qlbl=document.getElementById('quot-save-btn-label');if(qlbl)qlbl.textContent='Save Quotation';

  ['qt-no','qt-ref-no','qt-buyer-name','qt-buyer-address','qt-buyer-gstin','qt-buyer-phone','qt-buyer-email','qt-notes'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});
  document.getElementById('qt-date').value=quotState.date;
  document.getElementById('qt-valid-until').value='';
  document.getElementById('qt-buyer-state').value='Maharashtra';
  document.getElementById('qt-buyer-dropdown').style.display='none';
  document.getElementById('quot-items').innerHTML='';
  document.getElementById('qt-no-status').textContent='';
  recalcQuot();

  document.getElementById('quotation-page-header').style.display='flex';
  document.getElementById('page-new-quotation').classList.remove('page-hidden');
  addQuotItem();
  fetchNextQuotationNo();
}

function closeNewQuotationPage(){
  document.getElementById('quotation-page-header').style.display='none';
  document.getElementById('page-new-quotation').classList.add('page-hidden');
  document.getElementById('main-topbar').style.display='';
  navigate('quotations');
}

// ── FETCH NEXT QUOTATION NO ───────────────────────────────────────────────────
async function fetchNextQuotationNo(){
  const spin=document.getElementById('qt-no-spin');
  const statusEl=document.getElementById('qt-no-status');
  const input=document.getElementById('qt-no');
  const token=sessionStorage.getItem('gme_token')||'';
  if(spin)spin.style.display='inline-block';
  if(statusEl)statusEl.textContent='Fetching from Sheets…';
  if(input)input.disabled=true;
  try{
    const res=await fetch(googleScriptUrl+'?action=getNextQuotationNo&token='+encodeURIComponent(token));
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(data.quotNo){
      quotState.quotNo=data.quotNo;
      input.value=data.quotNo;
      if(statusEl)statusEl.textContent='✓ Auto-set from Sheets';
    }
  }catch(err){
    if(statusEl)statusEl.textContent='⚠ Offline — enter manually';
  }finally{
    if(spin)spin.style.display='none';if(input)input.disabled=false;
  }
}

// ── QUOTATION LINE ITEMS ──────────────────────────────────────────────────────
function addQuotItem(){
  const id=Date.now();
  quotState.lineItems.push({id,desc:'',hsn:'',qty:1,unit:'Nos',rate:0,gstPct:18,amount:0});
  const tr=document.createElement('tr');
  tr.id='qi-'+id;
  tr.innerHTML=`
    <td style="position:relative;">
      <div class="item-desc-wrap">
        <input type="text" value="" placeholder="Type to search or enter description…" style="width:100%;" autocomplete="off"
          oninput="updateQuotItem(${id},'desc',this.value);onItemDescInput(${id},this.value,'qt');"
          onblur="setTimeout(()=>closeItemDropdown(${id},'qt'),180)"
          class="qi-desc-${id}"/>
        <div class="item-dropdown" id="idrop-qt-${id}" style="display:none;"></div>
      </div>
    </td>
    <td><input type="text" value="" placeholder="HSN" style="width:100%;" oninput="updateQuotItem(${id},'hsn',this.value)" class="qi-hsn-${id}"/></td>
    <td><input type="number" value="1" min="0" style="width:100%;" oninput="updateQuotItem(${id},'qty',this.value);recalcQtLine(${id});" class="qi-qty-${id}"/></td>
    <td><select style="width:100%;" onchange="updateQuotItem(${id},'unit',this.value)" class="qi-unit-${id}"><option>Nos</option><option>Hrs</option><option>Pcs</option><option>Kg</option><option>Ltr</option><option>Box</option><option>Mtr</option></select></td>
    <td><input type="number" value="0" min="0" step="0.01" style="width:100%;" oninput="updateQuotItem(${id},'rate',this.value);recalcQtLine(${id});" class="qi-rate-${id}"/></td>
    <td><select style="width:100%;" onchange="updateQuotItem(${id},'gstPct',this.value);recalcQuot();" class="qi-gst-${id}"><option>0</option><option>5</option><option>12</option><option selected>18</option><option>28</option></select></td>
    <td style="font-weight:600;text-align:right;padding-right:10px;" class="qi-amt-${id}">₹0</td>
    <td><button class="remove-row" onclick="removeQuotItem(${id})">✕</button></td>`;
  document.getElementById('quot-items').appendChild(tr);
}

function updateQuotItem(id,field,value){
  const item=quotState.lineItems.find(i=>i.id===id);if(!item)return;
  if(field==='qty'||field==='rate'||field==='gstPct') item[field]=parseFloat(value)||0;
  else item[field]=value;
  quotState.isSaved=false;
}

function removeQuotItem(id){
  quotState.lineItems=quotState.lineItems.filter(i=>i.id!==id);
  const row=document.getElementById('qi-'+id);if(row)row.remove();
  recalcQuot();
}

function recalcQtLine(id){
  const item=quotState.lineItems.find(i=>i.id===id);if(!item)return;
  item.qty=parseFloat(document.querySelector('.qi-qty-'+id)?.value)||0;
  item.rate=parseFloat(document.querySelector('.qi-rate-'+id)?.value)||0;
  item.amount=parseFloat((item.qty*item.rate).toFixed(2));
  const amtEl=document.querySelector('.qi-amt-'+id);
  if(amtEl)amtEl.textContent='₹'+item.amount.toFixed(2);
  recalcQuot();
}

function recalcQuot(){
  const subTotal=quotState.lineItems.reduce((s,i)=>s+(i.amount||0),0);
  // Use weighted average GST for summary
  let taxTotal=0;
  quotState.lineItems.forEach(i=>{
    const gstPct=parseFloat(i.gstPct)||0;
    const base=i.amount||0;
    taxTotal+=base*gstPct/100;
  });
  const grand=subTotal+taxTotal;
  const el=id=>document.getElementById(id);
  if(el('qs-subtotal'))el('qs-subtotal').textContent='₹'+subTotal.toFixed(2);
  if(el('qs-tax'))el('qs-tax').textContent='₹'+taxTotal.toFixed(2);
  if(el('qs-grand'))el('qs-grand').textContent='₹'+grand.toFixed(2);
}

// ── QUOTATION — POPULATE ITEM FIELDS (called by onItemDescInput) ─────────────
function populateQtItemFields(id, name, hsn, rate, gst, unit){
  const item=quotState.lineItems.find(i=>i.id===id);
  if(item){item.desc=name;item.hsn=hsn;item.rate=rate;item.gstPct=parseFloat(gst)||18;item.unit=unit;}
  const descEl=document.querySelector('.qi-desc-'+id); if(descEl)descEl.value=name;
  const hsnEl=document.querySelector('.qi-hsn-'+id);   if(hsnEl)hsnEl.value=hsn;
  const rateEl=document.querySelector('.qi-rate-'+id); if(rateEl)rateEl.value=rate;
  const unitEl=document.querySelector('.qi-unit-'+id);
  if(unitEl){for(let o of unitEl.options){if(o.value===unit){o.selected=true;break;}}}
  const gstEl=document.querySelector('.qi-gst-'+id);
  if(gstEl){for(let o of gstEl.options){if(o.value===String(gst)){o.selected=true;break;}}}
  recalcQtLine(id);
}

// ── QUOTATION BUYER SEARCH ────────────────────────────────────────────────────
function closeQuotBuyerDropdown(){
  const d=document.getElementById('qt-buyer-dropdown');if(d){d.style.display='none';d.innerHTML='';}
}

function populateQuotBuyerFields(b){
  quotState.buyer={name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',phone:b.phone||b.Phone||'',email:b.email||b.Email||''};
  quotState.isSaved=false;
  document.getElementById('qt-buyer-name').value=quotState.buyer.name;
  document.getElementById('qt-buyer-address').value=quotState.buyer.address;
  document.getElementById('qt-buyer-gstin').value=quotState.buyer.gstin;
  document.getElementById('qt-buyer-state').value=quotState.buyer.state;
  document.getElementById('qt-buyer-phone').value=quotState.buyer.phone;
  document.getElementById('qt-buyer-email').value=quotState.buyer.email;
}

async function onQuotBuyerChange(val){
  quotState.buyer.name=val;quotState.isSaved=false;
  clearTimeout(quotState.buyerSearchTimeout);closeQuotBuyerDropdown();
  const query=val.trim();if(query.length<2)return;
  const local=invState.savedBuyers.filter(b=>(b.name||b.Name||'').toLowerCase().includes(query.toLowerCase()));
  if(local.length){
    const box=document.getElementById('qt-buyer-dropdown');
    box.innerHTML=local.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name||b.Name||'')}</div><div class="buyer-option-sub">${escapeHtml(b.address||b.Address||'')}</div></div>`).join('');
    box.style.display='block';
    box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateQuotBuyerFields(local[parseInt(el.dataset.idx)]);closeQuotBuyerDropdown();showToast('Buyer loaded','success');});});
  }
  quotState.buyerSearchTimeout=setTimeout(async()=>{
    const token=sessionStorage.getItem('gme_token')||'';
    try{
      const res=await fetch(`${googleScriptUrl}?action=searchBuyer&q=${encodeURIComponent(query)}&token=${encodeURIComponent(token)}`);
      const data=await res.json();
      if(data.sessionExpired){doLogout();return;}
      if(data.buyers&&data.buyers.length){
        const norm=data.buyers.map(b=>({name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',phone:b.phone||b.Phone||'',email:b.email||b.Email||''}));
        norm.forEach(b=>{const idx=invState.savedBuyers.findIndex(x=>(x.name||x.Name)===b.name);if(idx>=0)invState.savedBuyers[idx]=b;else invState.savedBuyers.push(b);});
        const box=document.getElementById('qt-buyer-dropdown');
        box.innerHTML=norm.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name)}</div><div class="buyer-option-sub">${escapeHtml(b.address)}${b.gstin?' · '+escapeHtml(b.gstin):''}</div></div>`).join('');
        box.style.display='block';
        box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateQuotBuyerFields(norm[parseInt(el.dataset.idx)]);closeQuotBuyerDropdown();showToast('Buyer loaded','success');});});
      }
    }catch(e){}
  },400);
}

document.addEventListener('click',e=>{
  if(!e.target.closest('#qt-buyer-name')&&!e.target.closest('#qt-buyer-dropdown'))closeQuotBuyerDropdown();
});

async function handleSaveQuotBuyer(){
  if(!quotState.buyer.name.trim()){showToast('Please enter a customer name','error');return;}
  const payload={action:'addBuyer',token:sessionStorage.getItem('gme_token')||'',username:sessionStorage.getItem('gme_username')||'Unknown',data:quotState.buyer};
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.result==='success')showToast(`Buyer "${quotState.buyer.name}" saved!`,'success');
    else showToast('Saved.','success');
  }catch(e){showToast('Could not reach Google Sheets.','error');}
}

// ── SAVE QUOTATION → GAS ──────────────────────────────────────────────────────
async function handleSaveQuotation(){
  if(quotState.editMode){ return handleUpdateQuotationToSheets(); }
  const quotNo=document.getElementById('qt-no').value.trim();
  if(!quotNo){showToast('Quotation No. is required.','error');return;}
  if(!quotState.buyer.name.trim()){showToast('Customer name is required.','error');return;}
  if(!quotState.lineItems.length){showToast('Add at least one item.','error');return;}

  const btn=document.getElementById('quot-save-btn');
  const lbl=document.getElementById('quot-save-btn-label');
  if(btn)btn.disabled=true; if(lbl)lbl.textContent='Saving…';

  const subTotal=quotState.lineItems.reduce((s,i)=>s+(i.amount||0),0);
  let taxTotal=0;
  quotState.lineItems.forEach(i=>{taxTotal+=(i.amount||0)*(parseFloat(i.gstPct)||0)/100;});
  const grandTotal=subTotal+taxTotal;

  const cleanItems=quotState.lineItems.map(item=>({
    desc:item.desc||'', hsn:item.hsn||'',
    qty:parseFloat(item.qty)||0, unit:item.unit||'Nos',
    rate:parseFloat(item.rate)||0, gstPct:parseFloat(item.gstPct)||0,
    amount:parseFloat(item.amount)||0
  }));

  const payload={
    action:'saveQuotation',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    quotNo,
    date:document.getElementById('qt-date').value||'',
    validUntil:document.getElementById('qt-valid-until').value||'',
    refNo:document.getElementById('qt-ref-no').value.trim()||'',
    notes:document.getElementById('qt-notes').value.trim()||'',
    buyerName:quotState.buyer.name,
    buyerPhone:quotState.buyer.phone||'',
    buyerEmail:quotState.buyer.email||'',
    buyerAddress:quotState.buyer.address||'',
    buyerGstin:quotState.buyer.gstin||'',
    buyerState:quotState.buyer.state||'Maharashtra',
    subTotal:subTotal.toFixed(2),
    taxTotal:taxTotal.toFixed(2),
    grandTotal:grandTotal.toFixed(2),
    itemsJson:JSON.stringify(cleanItems),
    printFormat:quotState.printFormat||'default', showSignStamp:quotState.showSignStamp!==false, showGstin:quotState.showGstin!==false
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false&&result.message&&result.message.toLowerCase().includes('duplicate')){
      showToast(`Quotation "${quotNo}" already exists!`,'error');
    }else if(result.success!==false){
      quotState.isSaved=true;
      const ss=document.getElementById('quot-save-status');
      if(ss){ss.textContent='✓ Saved';ss.style.color='var(--success)';}
      showToast(result.emailSent?'Quotation saved! 📧 Email sent.':'Quotation saved to Google Sheets.','success');
    }else{
      showToast('Error: '+(result.message||'Unknown response'),'error');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn)btn.disabled=false; if(lbl)lbl.textContent='Save Quotation';}
}

// ── UPDATE EXISTING QUOTATION (GAS) — overwrites the original Sheets row ─────
// Admin-only on the backend (see updateQuotation in ADMIN_ONLY_ACTIONS,
// backend/src/index.js) — a post-migration addition, quotations were
// reprint-only in Gscript.txt. Mirrors handleUpdateChallanToSheets exactly.
async function handleUpdateQuotationToSheets(){
  const quotNo=document.getElementById('qt-no').value.trim();
  if(!quotNo){showToast('Quotation No. is required.','error');return;}
  if(!quotState.buyer.name.trim()){showToast('Customer name is required.','error');return;}
  if(!quotState.lineItems.length){showToast('Add at least one item.','error');return;}

  const btn=document.getElementById('quot-save-btn');
  const lbl=document.getElementById('quot-save-btn-label');
  if(btn)btn.disabled=true; if(lbl)lbl.textContent='Updating…';

  const subTotal=quotState.lineItems.reduce((s,i)=>s+(i.amount||0),0);
  let taxTotal=0;
  quotState.lineItems.forEach(i=>{taxTotal+=(i.amount||0)*(parseFloat(i.gstPct)||0)/100;});
  const grandTotal=subTotal+taxTotal;

  const cleanItems=quotState.lineItems.map(item=>({
    desc:item.desc||'', hsn:item.hsn||'',
    qty:parseFloat(item.qty)||0, unit:item.unit||'Nos',
    rate:parseFloat(item.rate)||0, gstPct:parseFloat(item.gstPct)||0,
    amount:parseFloat(item.amount)||0
  }));

  const payload={
    action:'updateQuotation',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    originalQuotNo:quotState.originalQuotNo,
    quotNo,
    date:document.getElementById('qt-date').value||'',
    validUntil:document.getElementById('qt-valid-until').value||'',
    refNo:document.getElementById('qt-ref-no').value.trim()||'',
    notes:document.getElementById('qt-notes').value.trim()||'',
    buyerName:quotState.buyer.name,
    buyerPhone:quotState.buyer.phone||'',
    buyerEmail:quotState.buyer.email||'',
    buyerAddress:quotState.buyer.address||'',
    buyerGstin:quotState.buyer.gstin||'',
    buyerState:quotState.buyer.state||'Maharashtra',
    subTotal:subTotal.toFixed(2),
    taxTotal:taxTotal.toFixed(2),
    grandTotal:grandTotal.toFixed(2),
    itemsJson:JSON.stringify(cleanItems),
    printFormat:quotState.printFormat||'default', showSignStamp:quotState.showSignStamp!==false, showGstin:quotState.showGstin!==false
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false){
      showToast(result.message||'Could not update quotation.','error');
    }else{
      quotState.isSaved=true;
      quotState.originalQuotNo=quotNo;
      const ss=document.getElementById('quot-save-status');
      if(ss){ss.textContent='✓ Updated';ss.style.color='var(--success)';}
      showToast('Quotation updated in Google Sheets.','success');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn)btn.disabled=false; if(lbl)lbl.textContent='Update Quotation';}
}

// Admin-only on the backend — see updateQuotation's comment above. Loads
// an already-saved quotation into the New Quotation page for editing,
// mirroring editChallan exactly.
async function editQuotation(quotNo){
  showToast('Loading quotation for edit…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getQuotationsData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const qt=(data.quotations||[]).find(q=>(q['Quotation No']||'').toString().trim()===quotNo.trim());
    if(!qt){showToast('Quotation not found.','error');return;}
    let items=[];try{items=JSON.parse(qt['Items (JSON)']||'[]');}catch(e){}

    document.getElementById('main-topbar').style.display='none';
    const nhdr=document.getElementById('inv-page-header');if(nhdr)nhdr.style.display='none';
    const chdr=document.getElementById('challan-page-header');if(chdr)chdr.style.display='none';
    const cnhdr5=document.getElementById('creditnote-page-header');if(cnhdr5)cnhdr5.style.display='none';
    const certhdr5=document.getElementById('certificate-page-header');if(certhdr5)certhdr5.style.display='none';
    document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

    quotState={
      quotNo:qt['Quotation No']||'', date:toDateInputValue(qt['Date']),
      validUntil:qt['Valid Until']?toDateInputValue(qt['Valid Until']):'',
      refNo:qt['Ref No']||'', notes:qt['Notes']||'', printFormat:qt['Print Format']||'default',
      showSignStamp:qt['Show Sign Stamp']!=='No', showGstin:qt['Show GSTIN']!=='No',
      buyer:{name:qt['Buyer Name']||'',address:qt['Buyer Address']||'',gstin:qt['Buyer GSTIN']||'',state:qt['Buyer State']||'Maharashtra',phone:qt['Buyer Phone']||'',email:qt['Buyer Email']||''},
      lineItems:[], isSaved:true, buyerSearchTimeout:null,
      editMode:true, originalQuotNo:qt['Quotation No']||''
    };

    document.getElementById('qt-no').value=quotState.quotNo;
    document.getElementById('qt-date').value=quotState.date;
    document.getElementById('qt-valid-until').value=quotState.validUntil;
    document.getElementById('qt-ref-no').value=quotState.refNo;
    syncFmtPicker('qt-print-format',quotState.printFormat);
    const qtSsEl2=document.getElementById('qt-show-sign-stamp'); if(qtSsEl2) qtSsEl2.checked=quotState.showSignStamp;
    const qtGstEl2=document.getElementById('qt-show-gstin'); if(qtGstEl2) qtGstEl2.checked=quotState.showGstin;
    document.getElementById('qt-buyer-name').value=quotState.buyer.name;
    document.getElementById('qt-buyer-address').value=quotState.buyer.address;
    document.getElementById('qt-buyer-gstin').value=quotState.buyer.gstin;
    document.getElementById('qt-buyer-state').value=quotState.buyer.state;
    document.getElementById('qt-buyer-phone').value=quotState.buyer.phone;
    document.getElementById('qt-buyer-email').value=quotState.buyer.email;
    document.getElementById('qt-notes').value=quotState.notes;
    document.getElementById('qt-buyer-dropdown').style.display='none';
    document.getElementById('quot-items').innerHTML='';
    document.getElementById('qt-no-status').textContent='';

    items.forEach(it=>{
      addQuotItem();
      const last=quotState.lineItems[quotState.lineItems.length-1];
      last.desc=it.desc||''; last.hsn=it.hsn||''; last.qty=parseFloat(it.qty)||0;
      last.unit=it.unit||'Nos'; last.rate=parseFloat(it.rate)||0; last.gstPct=parseFloat(it.gstPct)||0;
      const dEl=document.querySelector('.qi-desc-'+last.id); if(dEl)dEl.value=last.desc;
      const hEl=document.querySelector('.qi-hsn-'+last.id); if(hEl)hEl.value=last.hsn;
      const qEl=document.querySelector('.qi-qty-'+last.id); if(qEl)qEl.value=last.qty;
      const uEl=document.querySelector('.qi-unit-'+last.id); if(uEl)uEl.value=last.unit;
      const rEl=document.querySelector('.qi-rate-'+last.id); if(rEl)rEl.value=last.rate;
      const gEl=document.querySelector('.qi-gst-'+last.id); if(gEl)gEl.value=last.gstPct;
      recalcQtLine(last.id);
    });
    if(!items.length) addQuotItem();
    recalcQuot();

    const titleEl=document.getElementById('quotation-page-title'); if(titleEl)titleEl.textContent='Edit Quotation — '+quotState.quotNo;
    const lbl2=document.getElementById('quot-save-btn-label'); if(lbl2)lbl2.textContent='Update Quotation';
    const ss2=document.getElementById('quot-save-status'); if(ss2){ss2.textContent='✎ Editing saved quotation';ss2.style.color='var(--text3)';}

    document.getElementById('quotation-page-header').style.display='flex';
    document.getElementById('page-new-quotation').classList.remove('page-hidden');
    showToast('Quotation loaded — make changes and click Update.','success');
  }catch(e){showToast('Failed to load quotation for edit.','error');}
}

// ── PREVIEW QUOTATION (no save required) ─────────────────────────────────────
function handlePreviewQuotation(){
  const subTotal=quotState.lineItems.reduce((s,i)=>s+(i.amount||0),0);
  let taxTotal=0;quotState.lineItems.forEach(i=>{taxTotal+=(i.amount||0)*(parseFloat(i.gstPct)||0)/100;});
  const grandTotal=subTotal+taxTotal;
  const cleanItems=quotState.lineItems.map(i=>({desc:i.desc||'',hsn:i.hsn||'',qty:i.qty,unit:i.unit||'Nos',rate:i.rate||0,gstPct:i.gstPct||0,amount:i.amount||0}));
  const printData={
    quotNo:document.getElementById('qt-no').value.trim()||'PREVIEW',
    date:document.getElementById('qt-date').value,
    validUntil:document.getElementById('qt-valid-until').value,
    refNo:document.getElementById('qt-ref-no').value.trim(),
    notes:document.getElementById('qt-notes').value.trim(),
    buyerName:quotState.buyer.name||'-',
    buyerAddress:quotState.buyer.address,
    buyerGstin:quotState.buyer.gstin,
    buyerState:quotState.buyer.state,
    buyerPhone:quotState.buyer.phone,
    buyerEmail:quotState.buyer.email,
    subTotal,taxTotal,grandTotal,items:cleanItems, printFormat:quotState.printFormat||'default', showSignStamp:quotState.showSignStamp!==false, showGstin:quotState.showGstin!==false
  };
  const htmlContent=buildQuotationHtml(printData);
  const old=document.getElementById('_print_frame_quot');if(old)old.parentNode.removeChild(old);
  const iframe=document.createElement('iframe');
  iframe.id='_print_frame_quot';
  iframe.style.cssText='position:fixed;top:-9999px;left:-9999px;width:210mm;height:297mm;border:none;';
  document.body.appendChild(iframe);
  const iDoc=iframe.contentDocument||iframe.contentWindow.document;
  // document.write()/close() run synchronously — the DOM (incl. every <img>
  // tag) already exists the instant close() returns, so there's no need to
  // wait for an onload event at all. That's deliberate: appendChild() fires
  // its OWN "load" for the initial blank frame, and depending on timing
  // the write can fire a second one — an onload handler here runs twice,
  // printing once too early (blank/no stamp-signature) and once correctly,
  // which is exactly the double-print-dialog bug this replaces.
  iDoc.open();iDoc.write(htmlContent);iDoc.close();
  const iWin=iframe.contentWindow;
  LedgerPrint.waitForImagesToLoad(iWin.document, 4000).then(()=>{ iWin.focus(); iWin.print(); });
}

// ── PRINT QUOTATION ───────────────────────────────────────────────────────────
function handlePrintQuotation(){
  if(!quotState.isSaved){showToast('Please save the quotation before printing!','error');return;}
  const subTotal=quotState.lineItems.reduce((s,i)=>s+(i.amount||0),0);
  let taxTotal=0;quotState.lineItems.forEach(i=>{taxTotal+=(i.amount||0)*(parseFloat(i.gstPct)||0)/100;});
  const grandTotal=subTotal+taxTotal;
  const cleanItems=quotState.lineItems.map(i=>({desc:i.desc||'',hsn:i.hsn||'',qty:i.qty,unit:i.unit||'Nos',rate:i.rate||0,gstPct:i.gstPct||0,amount:i.amount||0}));
  const printData={
    quotNo:quotState.quotNo,date:quotState.date,validUntil:quotState.validUntil,refNo:quotState.refNo,notes:quotState.notes,
    buyerName:quotState.buyer.name,buyerAddress:quotState.buyer.address,buyerGstin:quotState.buyer.gstin,
    buyerState:quotState.buyer.state,buyerPhone:quotState.buyer.phone,buyerEmail:quotState.buyer.email,
    subTotal,taxTotal,grandTotal,items:cleanItems, printFormat:quotState.printFormat||'default', showSignStamp:quotState.showSignStamp!==false, showGstin:quotState.showGstin!==false
  };
  const htmlContent=buildQuotationHtml(printData);
  const old=document.getElementById('_print_frame_quot');if(old)old.parentNode.removeChild(old);
  const iframe=document.createElement('iframe');
  iframe.id='_print_frame_quot';
  iframe.style.cssText='position:fixed;top:-9999px;left:-9999px;width:210mm;height:297mm;border:none;';
  document.body.appendChild(iframe);
  const iDoc=iframe.contentDocument||iframe.contentWindow.document;
  // document.write()/close() run synchronously — the DOM (incl. every <img>
  // tag) already exists the instant close() returns, so there's no need to
  // wait for an onload event at all. That's deliberate: appendChild() fires
  // its OWN "load" for the initial blank frame, and depending on timing
  // the write can fire a second one — an onload handler here runs twice,
  // printing once too early (blank/no stamp-signature) and once correctly,
  // which is exactly the double-print-dialog bug this replaces.
  iDoc.open();iDoc.write(htmlContent);iDoc.close();
  const iWin=iframe.contentWindow;
  LedgerPrint.waitForImagesToLoad(iWin.document, 4000).then(()=>{ iWin.focus(); iWin.print(); });
}

// Returns the full print document as a string, unchanged contract: the caller
// still writes it into its own iframe. Previously capped at 22 rows on one
// page with overflow:hidden, which clipped longer quotations.
function buildQuotationHtml(data){
  return LedgerPrint.buildDocument(data, COMPANY, 'quotation').document;
}

// ── LOAD QUOTATIONS LIST ──────────────────────────────────────────────────────
async function loadAndRenderQuotations(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('quotations-body').innerHTML='<tr><td colspan="7" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getQuotationsData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveQuotations=data.quotations||[];
    renderQuotationsTable(liveQuotations);
  }catch(e){
    document.getElementById('quotations-body').innerHTML='<tr><td colspan="7" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderQuotationsTable(quotations){
  if(!quotations.length){
    document.getElementById('quotations-body').innerHTML='<tr><td colspan="7"><div class="empty-state" style="padding:30px;"><h3>No quotations yet</h3><p>Create your first quotation.</p></div></td></tr>';
    return;
  }
  document.getElementById('quotations-body').innerHTML=[...quotations].reverse().map(qt=>{
    let items=[];try{items=JSON.parse(qt['Items (JSON)']||'[]');}catch(e){}
    const no=escapeForInlineHandler(qt['Quotation No']);
    const phone=escapeForInlineHandler(qt['Buyer Phone']);
    const email=escapeForInlineHandler(qt['Buyer Email']);
    return`<tr>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(qt['Quotation No'])||'-'}</td>
      <td>${escapeHtml(qt['Buyer Name'])||'-'}</td>
      <td class="hide-mobile">${fmtDate(qt['Date'])}</td>
      <td class="hide-mobile">${fmtDate(qt['Valid Until'])}</td>
      <td style="font-weight:600;">₹${parseFloat(qt['Grand Total']||0).toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      <td class="hide-mobile" style="font-size:12px;">${items.length} item(s)</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:4px 10px;font-size:12px;" onclick="editQuotation('${no}')">Edit</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="reprintQuotation('${no}')">Reprint</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendQuotationWhatsapp('${no}','${phone}')">WhatsApp</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendQuotationEmailToBuyer('${no}','${email}')">Email</button>
        <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="deleteQuotation('${no}')">Delete</button>
      </td>
    </tr>`;
  }).join('');
}

function filterQuotations(val){
  const q=val.toLowerCase();
  renderQuotationsTable(liveQuotations.filter(qt=>(qt['Quotation No']||'').toLowerCase().includes(q)||(qt['Buyer Name']||'').toLowerCase().includes(q)));
}

// ── BUYER-FACING SEND — WhatsApp click-to-chat + direct email ────────────────
// Mirrors sendInvoiceWhatsapp/sendInvoiceEmailToBuyer exactly. Manual-
// trigger only; never fires automatically on save.
function sendQuotationWhatsapp(quotNo, buyerPhone){
  quotNo=String(quotNo||'').trim();
  buyerPhone=String(buyerPhone||'');
  if(!quotNo){ showToast('Quotation number missing.','error'); return; }
  const digits=buyerPhone.replace(/[^\d]/g,'');
  if(!digits){ showToast('No buyer phone on file for this quotation.','error'); return; }
  showToast('Preparing quotation PDF…');
  gasPostAMC('getQuotationWhatsappLink',{quotNo}).then(d=>{
    if(!d.success){ showToast(d.message||'Could not prepare WhatsApp message.','error'); return; }
    const waDigits=String(d.phone||buyerPhone||'').replace(/[^\d]/g,'');
    const waPhone=waDigits.length===10?'91'+waDigits:waDigits;
    const text=`Hi ${d.buyerName||''}, please find your quotation ${quotNo} here: ${d.pdfUrl}`;
    window.open(`https://wa.me/${waPhone}?text=${encodeURIComponent(text)}`,'_blank');
  }).catch(()=>showToast('Failed to prepare WhatsApp message — check connection.','error'));
}

function sendQuotationEmailToBuyer(quotNo, buyerEmail){
  quotNo=String(quotNo||'').trim();
  buyerEmail=String(buyerEmail||'').trim();
  if(!quotNo){ showToast('Quotation number missing.','error'); return; }
  if(!buyerEmail){ showToast('No buyer email on file for this quotation.','error'); return; }
  showToast('Sending quotation email…');
  gasPostAMC('sendQuotationToBuyer',{quotNo}).then(d=>{
    showToast(d.message||(d.success?'Quotation emailed.':'Email failed.'), d.success?'success':'error');
  }).catch(()=>showToast('Failed to send email — check connection.','error'));
}

// Admin-only on the backend, logged — see the comment above deleteInvoice.
function deleteQuotation(quotNo){
  quotNo=String(quotNo||'').trim();
  if(!quotNo){ showToast('Quotation number missing.','error'); return; }
  if(!confirm('Delete quotation '+quotNo+'? This cannot be undone.')) return;
  gasPostAMC('deleteQuotation',{quotNo}).then(d=>{
    if(d.success){
      showToast('Quotation deleted.','error');
      loadAndRenderQuotations();
    } else {
      showToast(d.message||'Delete failed.','error');
    }
  }).catch(()=>showToast('Delete failed — check connection.','error'));
}

async function reprintQuotation(quotNo){
  const token=sessionStorage.getItem('gme_token')||'';
  showToast('Fetching quotation…','success');
  try{
    const res=await fetch(`${googleScriptUrl}?action=getQuotationByNo&quotNo=${encodeURIComponent(quotNo)}&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.quotation){showToast('Quotation not found.','error');return;}
    const qt=data.quotation;
    let items=[];try{items=JSON.parse(qt['Items (JSON)']||'[]');}catch(e){}
    const printData={
      quotNo:qt['Quotation No']||quotNo, date:qt['Date']||'',
      validUntil:qt['Valid Until']||'', refNo:qt['Ref No']||'',
      notes:qt['Notes']||'',
      buyerName:qt['Buyer Name']||'', buyerAddress:qt['Buyer Address']||'',
      buyerGstin:qt['Buyer GSTIN']||'', buyerState:qt['Buyer State']||'',
      buyerPhone:qt['Buyer Phone']||'', buyerEmail:qt['Buyer Email']||'',
      subTotal:parseFloat(qt['Sub Total']||0), taxTotal:parseFloat(qt['Tax Total']||0),
      grandTotal:parseFloat(qt['Grand Total']||0), items, printFormat:qt['Print Format']||'default',
      showSignStamp:qt['Show Sign Stamp']!=='No', showGstin:qt['Show GSTIN']!=='No'
    };
    const htmlContent=buildQuotationHtml(printData);
    const old=document.getElementById('_print_frame_quot');if(old)old.parentNode.removeChild(old);
    const iframe=document.createElement('iframe');
    iframe.id='_print_frame_quot';
    iframe.style.cssText='position:fixed;top:-9999px;left:-9999px;width:210mm;height:297mm;border:none;';
    document.body.appendChild(iframe);
    const iDoc=iframe.contentDocument||iframe.contentWindow.document;
    iDoc.open();iDoc.write(htmlContent);iDoc.close();
    const iWin=iframe.contentWindow;
    LedgerPrint.waitForImagesToLoad(iWin.document, 4000).then(()=>{ iWin.focus(); iWin.print(); });
  }catch(e){showToast('Could not load quotation.','error');}
}

// Wire up item-field population for quotation type
const _origOnItemDescInput=onItemDescInput;
async function onItemDescInput(id,val,type){
  const query=(val||'').trim();
  closeItemDropdown(id,type);
  if(query.length<2)return;
  await ensureItemsLoaded();
  const ql=query.toLowerCase();
  const matches=liveItems.filter(it=>(it['Name']||it.name||'').toLowerCase().includes(ql));
  if(!matches.length)return;
  const drop=document.getElementById('idrop-'+type+'-'+id);
  if(!drop)return;
  drop.innerHTML=matches.slice(0,8).map((it,i)=>{
    const name=it['Name']||it.name||'';
    const hsn=it['HSN']||it.hsn||'';
    const rate=parseFloat(it['Rate']||it.rate||0);
    const gst=it['GST']||it.gst||0;
    const unit=it['Unit']||it.unit||'Nos';
    return`<div class="item-option" data-idx="${i}" data-name="${escapeHtml(name)}" data-hsn="${escapeHtml(hsn)}" data-rate="${rate}" data-gst="${escapeHtml(gst)}" data-unit="${escapeHtml(unit)}">
      <div class="item-option-name">${escapeHtml(name)}</div>
      <div class="item-option-sub">HSN: ${escapeHtml(hsn)||'—'} &nbsp;·&nbsp; Rate: ₹${rate} &nbsp;·&nbsp; GST: ${escapeHtml(gst)}% &nbsp;·&nbsp; Unit: ${escapeHtml(unit)}</div>
    </div>`;
  }).join('');
  drop.style.display='block';
  drop.querySelectorAll('.item-option').forEach(el=>{
    el.addEventListener('mousedown',e=>{
      e.preventDefault();
      const name=el.dataset.name,hsn=el.dataset.hsn,rate=parseFloat(el.dataset.rate)||0,gst=el.dataset.gst,unit=el.dataset.unit;
      if(type==='inv')      populateInvItemFields(id,name,hsn,rate,gst,unit);
      else if(type==='ch')  populateChItemFields(id,name,hsn,unit);
      else if(type==='qt')  populateQtItemFields(id,name,hsn,rate,gst,unit);
      else if(type==='cn')  populateCNItemFields(id,name,hsn,rate,gst,unit);
      closeItemDropdown(id,type);
      showToast(`Item "${name}" loaded`,'success');
    });
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// CREDIT / DEBIT NOTE MODULE (mirrors Invoice logic + Invoice print format)
// ═══════════════════════════════════════════════════════════════════════════

let cnState = {
  noteType:'CREDIT', noteNo:'', date:new Date().toISOString().split('T')[0],
  againstInvoiceNo:'', againstInvoiceDate:'', reason:'', printFormat:'default', showSignStamp:true, showGstin:true,
  buyer:{name:'',address:'',gstin:'',state:'Maharashtra',stateCode:'27',phone:'',email:''},
  taxes:{cgst:9,sgst:9,igst:0},
  lineItems:[], isSaved:false, buyerSearchTimeout:null
};
let liveCreditNotes=[];

// ── OPEN / CLOSE CREDIT/DEBIT NOTE PAGE ───────────────────────────────────────
function openNewCreditNotePage(){
  document.getElementById('main-topbar').style.display='none';
  const nhdr=document.getElementById('inv-page-header');if(nhdr)nhdr.style.display='none';
  const chdr=document.getElementById('challan-page-header');if(chdr)chdr.style.display='none';
  const qhdr=document.getElementById('quotation-page-header');if(qhdr)qhdr.style.display='none';
  const certhdr=document.getElementById('certificate-page-header');if(certhdr)certhdr.style.display='none';
  document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

  cnState={
    noteType:'CREDIT', noteNo:'', date:new Date().toISOString().split('T')[0],
    againstInvoiceNo:'', againstInvoiceDate:'', reason:'', printFormat:COMPANY.defaultPrintFormat||'default',
    showSignStamp:COMPANY.showSignStamp!==false, showGstin:true,
    buyer:{name:'',address:'',gstin:'',state:'Maharashtra',stateCode:'27',phone:'',email:''},
    taxes:{cgst:9,sgst:9,igst:0},
    lineItems:[], isSaved:false, buyerSearchTimeout:null
  };
  syncFmtPicker('cn-print-format',cnState.printFormat);
  const cnSsEl=document.getElementById('cn-show-sign-stamp'); if(cnSsEl) cnSsEl.checked=cnState.showSignStamp;
  const cnGstEl=document.getElementById('cn-show-gstin'); if(cnGstEl) cnGstEl.checked=cnState.showGstin;
  const ss=document.getElementById('cn-save-status');if(ss){ss.textContent='● Unsaved';ss.style.color='var(--text3)';}

  document.getElementById('cn-note-type').value='CREDIT';
  const ptitle=document.getElementById('cn-page-title');if(ptitle)ptitle.textContent='New Credit Note';
  ['cn-no','cn-ref-invoice-no','cn-reason','cn-buyer-name','cn-buyer-address','cn-buyer-gstin','cn-buyer-phone','cn-buyer-email'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});
  document.getElementById('cn-date').value=cnState.date;
  document.getElementById('cn-ref-invoice-date').value='';
  document.getElementById('cn-buyer-state').value='Maharashtra';
  document.getElementById('cn-gst-type').value='CGST_SGST';
  document.getElementById('cn-tax-cgst').value=9;
  document.getElementById('cn-tax-sgst').value=9;
  document.getElementById('cn-tax-igst').value=0;
  document.getElementById('cn-buyer-dropdown').style.display='none';
  document.getElementById('cn-line-items').innerHTML='';
  document.getElementById('cn-no-status').textContent='';
  recalcCN();

  document.getElementById('creditnote-page-header').style.display='flex';
  document.getElementById('page-new-creditnote').classList.remove('page-hidden');
  document.getElementById('cn-bottom-bar').style.display='flex';
  addCNItem();
  fetchNextCreditNoteNo();
}

function closeNewCreditNotePage(){
  document.getElementById('creditnote-page-header').style.display='none';
  document.getElementById('page-new-creditnote').classList.add('page-hidden');
  document.getElementById('cn-bottom-bar').style.display='none';
  document.getElementById('main-topbar').style.display='';
  navigate('creditnotes');
}

function onCNNoteTypeChange(){
  cnState.noteType=document.getElementById('cn-note-type').value;
  cnState.isSaved=false;
  const ptitle=document.getElementById('cn-page-title');
  if(ptitle)ptitle.textContent=cnState.noteType==='DEBIT'?'New Debit Note':'New Credit Note';
  fetchNextCreditNoteNo();
}

// ── FETCH NEXT NOTE NO ─────────────────────────────────────────────────────────
async function fetchNextCreditNoteNo(){
  const spin=document.getElementById('cn-no-spin');
  const statusEl=document.getElementById('cn-no-status');
  const input=document.getElementById('cn-no');
  const token=sessionStorage.getItem('gme_token')||'';
  const noteType=cnState.noteType||'CREDIT';
  if(spin)spin.style.display='inline-block';
  if(statusEl)statusEl.textContent='Fetching from Sheets…';
  if(input)input.disabled=true;
  try{
    const res=await fetch(googleScriptUrl+'?action=getNextCreditDebitNoteNo&noteType='+encodeURIComponent(noteType)+'&token='+encodeURIComponent(token));
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(data.noteNo){
      cnState.noteNo=data.noteNo;
      input.value=data.noteNo;
      if(statusEl)statusEl.textContent='✓ Auto-set from Sheets';
    }
  }catch(err){
    if(statusEl)statusEl.textContent='⚠ Offline — enter manually';
  }finally{
    if(spin)spin.style.display='none';if(input)input.disabled=false;
  }
}

// ── CREDIT/DEBIT NOTE LINE ITEMS ────────────────────────────────────────────────
function addCNItem(){
  const id=Date.now()*1000+(++__gmeItemIdSeq%1000);
  cnState.lineItems.push({id,desc:'',hsn:'',qty:1,unit:'Nos',rate:0,gstPct:18,amount:0});
  const tr=document.createElement('tr');
  tr.id='cni-'+id;
  tr.innerHTML=`
    <td style="position:relative;">
      <div class="item-desc-wrap">
        <input type="text" value="" placeholder="Type to search or enter description…" style="width:100%;" autocomplete="off"
          oninput="updateCNItem(${id},'desc',this.value);onItemDescInput(${id},this.value,'cn');"
          onblur="setTimeout(()=>closeItemDropdown(${id},'cn'),180)"
          class="cni-desc-${id}"/>
        <div class="item-dropdown" id="idrop-cn-${id}" style="display:none;"></div>
      </div>
    </td>
    <td><input type="text" value="" placeholder="HSN" style="width:100%;" oninput="updateCNItem(${id},'hsn',this.value)" class="cni-hsn-${id}"/></td>
    <td><input type="number" value="1" min="0" style="width:100%;" oninput="updateCNItem(${id},'qty',this.value);recalcCNLine(${id});" class="cni-qty-${id}"/></td>
    <td><select style="width:100%;" onchange="updateCNItem(${id},'unit',this.value)" class="cni-unit-${id}"><option>Nos</option><option>Hrs</option><option>Pcs</option><option>Kg</option><option>Ltr</option><option>Box</option><option>Mtr</option></select></td>
    <td><input type="number" value="0" min="0" step="0.01" style="width:100%;" oninput="updateCNItem(${id},'rate',this.value);recalcCNLine(${id});" class="cni-rate-${id}"/></td>
    <td><select style="width:100%;" onchange="updateCNItem(${id},'gstPct',this.value);recalcCN();" class="cni-gst-${id}"><option>0</option><option>5</option><option>12</option><option selected>18</option><option>28</option></select></td>
    <td style="font-weight:600;text-align:right;padding-right:10px;" class="cni-amt-${id}">₹0</td>
    <td><button class="remove-row" onclick="removeCNItem(${id})">✕</button></td>`;
  document.getElementById('cn-line-items').appendChild(tr);
}

function updateCNItem(id,field,value){
  const item=cnState.lineItems.find(i=>i.id===id);if(!item)return;
  if(field==='qty'||field==='rate'||field==='gstPct') item[field]=parseFloat(value)||0;
  else item[field]=value;
  cnState.isSaved=false;
}

function removeCNItem(id){
  cnState.lineItems=cnState.lineItems.filter(i=>i.id!==id);
  const row=document.getElementById('cni-'+id);if(row)row.remove();
  recalcCN();
}

function recalcCNLine(id){
  const item=cnState.lineItems.find(i=>i.id===id);if(!item)return;
  item.qty=parseFloat(document.querySelector('.cni-qty-'+id)?.value)||0;
  item.rate=parseFloat(document.querySelector('.cni-rate-'+id)?.value)||0;
  item.amount=parseFloat((item.qty*item.rate).toFixed(2));
  const amtEl=document.querySelector('.cni-amt-'+id);
  if(amtEl)amtEl.textContent='₹'+item.amount.toFixed(2);
  recalcCN();
}

// ── CREDIT/DEBIT NOTE TOTALS (mirrors Invoice's doc-level GST Type toggle) ──────
function recalcCN(){
  cnState.lineItems.forEach(item=>{item.amount=(parseFloat(item.qty)||0)*(parseFloat(item.rate)||0);const el=document.querySelector('.cni-amt-'+item.id);if(el)el.textContent='₹'+item.amount.toFixed(2);});
  const sub=cnState.lineItems.reduce((a,i)=>a+(i.amount||0),0);
  const gstType=document.getElementById('cn-gst-type')?.value||'CGST_SGST';
  let cgstAmt=0,sgstAmt=0,igstAmt=0;
  if(gstType==='IGST'){igstAmt=sub*(cnState.taxes.igst/100);}
  else if(gstType!=='NO_GST'){cgstAmt=sub*(cnState.taxes.cgst/100);sgstAmt=sub*(cnState.taxes.sgst/100);}
  const grand=Math.round(sub+cgstAmt+sgstAmt+igstAmt);
  const el=id=>document.getElementById(id);
  if(el('cn-modal-subtotal'))el('cn-modal-subtotal').textContent='₹'+sub.toFixed(2);
  if(gstType==='NO_GST'){
    if(el('cn-modal-cgst-row'))el('cn-modal-cgst-row').style.display='none';
    if(el('cn-modal-sgst-row'))el('cn-modal-sgst-row').style.display='none';
    if(el('cn-modal-igst-row'))el('cn-modal-igst-row').style.display='none';
  }else if(gstType==='IGST'){
    if(el('cn-modal-cgst-row'))el('cn-modal-cgst-row').style.display='none';
    if(el('cn-modal-sgst-row'))el('cn-modal-sgst-row').style.display='none';
    if(el('cn-modal-igst-row'))el('cn-modal-igst-row').style.display='';
    if(el('cn-modal-igst-label'))el('cn-modal-igst-label').textContent=`IGST (${cnState.taxes.igst}%)`;
    if(el('cn-modal-igst-amt'))el('cn-modal-igst-amt').textContent='₹'+igstAmt.toFixed(2);
  }else{
    if(el('cn-modal-igst-row'))el('cn-modal-igst-row').style.display='none';
    if(el('cn-modal-cgst-row'))el('cn-modal-cgst-row').style.display='';
    if(el('cn-modal-sgst-row'))el('cn-modal-sgst-row').style.display='';
    if(el('cn-modal-cgst-label'))el('cn-modal-cgst-label').textContent=`CGST (${cnState.taxes.cgst}%)`;
    if(el('cn-modal-sgst-label'))el('cn-modal-sgst-label').textContent=`SGST (${cnState.taxes.sgst}%)`;
    if(el('cn-modal-cgst-amt'))el('cn-modal-cgst-amt').textContent='₹'+cgstAmt.toFixed(2);
    if(el('cn-modal-sgst-amt'))el('cn-modal-sgst-amt').textContent='₹'+sgstAmt.toFixed(2);
  }
  if(el('cn-modal-grand-total'))el('cn-modal-grand-total').textContent='₹'+grand.toLocaleString('en-IN');
  if(el('cn-modal-amount-words'))el('cn-modal-amount-words').textContent='INR '+numberToWords(grand);
  const bgEl=document.getElementById('cn-bottom-grand-total');
  if(bgEl) bgEl.textContent='₹'+grand.toLocaleString('en-IN');
  const bwEl=document.getElementById('cn-bottom-words');
  if(bwEl) bwEl.textContent=grand>0?'INR '+numberToWords(grand):'';
}

function getCNComputedTotals(){
  const sub=cnState.lineItems.reduce((a,i)=>a+(parseFloat(i.qty)||0)*(parseFloat(i.rate)||0),0);
  const gstType=document.getElementById('cn-gst-type')?.value||'CGST_SGST';
  let cgstAmt=0,sgstAmt=0,igstAmt=0,cgstRate=0,sgstRate=0,igstRate=0;
  if(gstType==='NO_GST'){
    // See the matching comment in getComputedTotals() — rates stay 0 here
    // rather than falling back to cnState.taxes.*.
  }else if(gstType==='IGST'){igstAmt=sub*(cnState.taxes.igst/100);igstRate=cnState.taxes.igst;}
  else{cgstAmt=sub*(cnState.taxes.cgst/100);sgstAmt=sub*(cnState.taxes.sgst/100);cgstRate=cnState.taxes.cgst;sgstRate=cnState.taxes.sgst;}
  return{subTotal:sub,cgstAmt,sgstAmt,igstAmt,cgstRate,sgstRate,igstRate,grandTotal:Math.round(sub+cgstAmt+sgstAmt+igstAmt)};
}

// ── CREDIT/DEBIT NOTE — POPULATE ITEM FIELDS (called by onItemDescInput) ────────
function populateCNItemFields(id, name, hsn, rate, gst, unit){
  const item=cnState.lineItems.find(i=>i.id===id);
  if(item){item.desc=name;item.hsn=hsn;item.rate=rate;item.gstPct=parseFloat(gst)||18;item.unit=unit;}
  const descEl=document.querySelector('.cni-desc-'+id); if(descEl)descEl.value=name;
  const hsnEl=document.querySelector('.cni-hsn-'+id);   if(hsnEl)hsnEl.value=hsn;
  const rateEl=document.querySelector('.cni-rate-'+id); if(rateEl)rateEl.value=rate;
  const unitEl=document.querySelector('.cni-unit-'+id);
  if(unitEl){for(let o of unitEl.options){if(o.value===unit){o.selected=true;break;}}}
  const gstEl=document.querySelector('.cni-gst-'+id);
  if(gstEl){for(let o of gstEl.options){if(o.value===String(gst)){o.selected=true;break;}}}
  recalcCNLine(id);
}

// ── CREDIT/DEBIT NOTE BUYER SEARCH ──────────────────────────────────────────────
function closeCNBuyerDropdown(){
  const d=document.getElementById('cn-buyer-dropdown');if(d){d.style.display='none';d.innerHTML='';}
}

function populateCNBuyerFields(b){
  cnState.buyer={name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',stateCode:b.stateCode||b['State Code']||'27',phone:b.phone||b.Phone||'',email:b.email||b.Email||''};
  cnState.isSaved=false;
  document.getElementById('cn-buyer-name').value=cnState.buyer.name;
  document.getElementById('cn-buyer-address').value=cnState.buyer.address;
  document.getElementById('cn-buyer-gstin').value=cnState.buyer.gstin;
  document.getElementById('cn-buyer-state').value=cnState.buyer.state;
  document.getElementById('cn-buyer-phone').value=cnState.buyer.phone;
  document.getElementById('cn-buyer-email').value=cnState.buyer.email;
}

async function onCNBuyerChange(val){
  cnState.buyer.name=val;cnState.isSaved=false;
  clearTimeout(cnState.buyerSearchTimeout);closeCNBuyerDropdown();
  const query=val.trim();if(query.length<2)return;
  const local=invState.savedBuyers.filter(b=>(b.name||b.Name||'').toLowerCase().includes(query.toLowerCase()));
  if(local.length){
    const box=document.getElementById('cn-buyer-dropdown');
    box.innerHTML=local.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name||b.Name||'')}</div><div class="buyer-option-sub">${escapeHtml(b.address||b.Address||'')}</div></div>`).join('');
    box.style.display='block';
    box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateCNBuyerFields(local[parseInt(el.dataset.idx)]);closeCNBuyerDropdown();showToast('Buyer loaded','success');});});
  }
  cnState.buyerSearchTimeout=setTimeout(async()=>{
    const token=sessionStorage.getItem('gme_token')||'';
    try{
      const res=await fetch(`${googleScriptUrl}?action=searchBuyer&q=${encodeURIComponent(query)}&token=${encodeURIComponent(token)}`);
      const data=await res.json();
      if(data.sessionExpired){doLogout();return;}
      if(data.buyers&&data.buyers.length){
        const norm=data.buyers.map(b=>({name:b.name||b.Name||'',address:b.address||b.Address||'',gstin:b.gstin||b.GSTIN||'',state:b.state||b.State||'Maharashtra',stateCode:b.stateCode||b['State Code']||'27',phone:b.phone||b.Phone||'',email:b.email||b.Email||''}));
        norm.forEach(b=>{const idx=invState.savedBuyers.findIndex(x=>(x.name||x.Name)===b.name);if(idx>=0)invState.savedBuyers[idx]=b;else invState.savedBuyers.push(b);});
        const box=document.getElementById('cn-buyer-dropdown');
        box.innerHTML=norm.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name)}</div><div class="buyer-option-sub">${escapeHtml(b.address)}${b.gstin?' · '+escapeHtml(b.gstin):''}</div></div>`).join('');
        box.style.display='block';
        box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateCNBuyerFields(norm[parseInt(el.dataset.idx)]);closeCNBuyerDropdown();showToast('Buyer loaded','success');});});
      }
    }catch(e){}
  },400);
}

document.addEventListener('click',e=>{
  if(!e.target.closest('#cn-buyer-name')&&!e.target.closest('#cn-buyer-dropdown'))closeCNBuyerDropdown();
});

async function handleSaveCNBuyer(){
  if(!cnState.buyer.name.trim()){showToast('Please enter a customer name','error');return;}
  const payload={action:'addBuyer',token:sessionStorage.getItem('gme_token')||'',username:sessionStorage.getItem('gme_username')||'Unknown',data:cnState.buyer};
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.result==='success')showToast(`Buyer "${cnState.buyer.name}" saved!`,'success');
    else showToast('Saved.','success');
  }catch(e){showToast('Could not reach Google Sheets.','error');}
}

// ── SAVE CREDIT/DEBIT NOTE → GAS ────────────────────────────────────────────────
async function handleSaveCreditNote(){
  const noteNo=document.getElementById('cn-no').value.trim();
  if(!noteNo){showToast('Note No. is required.','error');return;}
  if(!cnState.buyer.name.trim()){showToast('Buyer name is required.','error');return;}
  if(!cnState.lineItems.length){showToast('Add at least one line item.','error');return;}

  const btn=document.getElementById('cn-save-btn');
  if(btn){btn.disabled=true;btn.textContent='Saving…';}

  const totals=getCNComputedTotals();
  // No-GST: see the matching comment on the invoice save path above.
  const _cnNoGst=document.getElementById('cn-gst-type')?.value==='NO_GST';
  const cleanItems=cnState.lineItems.map(item=>({desc:item.desc||'',hsn:item.hsn||'',qty:parseFloat(item.qty)||0,rate:parseFloat(item.rate)||0,unit:item.unit||'Nos',gstPct:_cnNoGst?0:(parseFloat(item.gstPct)||0),amount:parseFloat(item.amount)||0}));

  const payload={
    action:'saveCreditDebitNote',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    data:{
      noteType:cnState.noteType||'CREDIT',
      noteNo, date:document.getElementById('cn-date').value||'',
      againstInvoiceNo:document.getElementById('cn-ref-invoice-no').value.trim()||'',
      againstInvoiceDate:document.getElementById('cn-ref-invoice-date').value||'',
      reason:document.getElementById('cn-reason').value.trim()||'',
      buyerName:cnState.buyer.name, buyerPhone:cnState.buyer.phone||'', buyerEmail:cnState.buyer.email||'',
      buyerAddress:cnState.buyer.address||'', buyerGstin:cnState.buyer.gstin||'',
      buyerState:cnState.buyer.state||'Maharashtra', stateCode:cnState.buyer.stateCode||'27',
      subTotal:totals.subTotal, cgstRate:totals.cgstRate, cgstAmount:totals.cgstAmt,
      sgstRate:totals.sgstRate, sgstAmount:totals.sgstAmt,
      igstRate:totals.igstRate, igstAmount:totals.igstAmt,
      taxAmount:totals.cgstAmt+totals.sgstAmt+totals.igstAmt, grandTotal:totals.grandTotal,
      items:cleanItems, printFormat:cnState.printFormat||'default', showSignStamp:cnState.showSignStamp!==false, showGstin:cnState.showGstin!==false
    }
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false&&result.message&&result.message.toLowerCase().includes('duplicate')){
      showToast(`Note "${noteNo}" already exists!`,'error');
    }else if(result.success!==false){
      cnState.isSaved=true;
      const ss=document.getElementById('cn-save-status');
      if(ss){ss.textContent='✓ Saved';ss.style.color='var(--success)';}
      showToast(result.emailSent?'Note saved! 📧 Email sent.':'Note saved to Google Sheets.','success');
    }else{
      showToast('Error: '+(result.message||'Unknown response'),'error');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn){btn.disabled=false;btn.textContent='Save Note';}}
}

// ── PREVIEW / PRINT CREDIT/DEBIT NOTE (mirrors Invoice's printInvoiceHtml) ──────
function handlePreviewCreditNote(){
  const totals=getCNComputedTotals();
  const _cnNoGst=document.getElementById('cn-gst-type')?.value==='NO_GST';
  const cleanItems=cnState.lineItems.map(i=>({desc:i.desc||'',hsn:i.hsn||'',qty:i.qty,unit:i.unit||'Nos',rate:i.rate||0,gstPct:_cnNoGst?0:(i.gstPct||0),amount:i.amount||0}));
  buildCreditNoteHtml({
    noteType:cnState.noteType||'CREDIT',
    noteNo:document.getElementById('cn-no').value.trim()||'PREVIEW',
    date:document.getElementById('cn-date').value,
    againstInvoiceNo:document.getElementById('cn-ref-invoice-no').value.trim(),
    againstInvoiceDate:document.getElementById('cn-ref-invoice-date').value,
    reason:document.getElementById('cn-reason').value.trim(),
    buyerName:cnState.buyer.name||'-', buyerAddress:cnState.buyer.address, buyerGstin:cnState.buyer.gstin,
    buyerState:cnState.buyer.state, buyerPhone:cnState.buyer.phone, buyerEmail:cnState.buyer.email,
    stateCode:cnState.buyer.stateCode,
    subTotal:totals.subTotal, cgstRate:totals.cgstRate, cgstAmount:totals.cgstAmt,
    sgstRate:totals.sgstRate, sgstAmount:totals.sgstAmt,
    igstRate:totals.igstRate, igstAmount:totals.igstAmt,
    grandTotal:totals.grandTotal, items:cleanItems, printFormat:cnState.printFormat||'default', showSignStamp:cnState.showSignStamp!==false, showGstin:cnState.showGstin!==false
  });
}

function handlePrintCreditNote(){
  if(!cnState.isSaved){showToast('Please save the note before printing!','error');return;}
  const totals=getCNComputedTotals();
  const _cnNoGst=document.getElementById('cn-gst-type')?.value==='NO_GST';
  const cleanItems=cnState.lineItems.map(i=>({desc:i.desc||'',hsn:i.hsn||'',qty:i.qty,unit:i.unit||'Nos',rate:i.rate||0,gstPct:_cnNoGst?0:(i.gstPct||0),amount:i.amount||0}));
  buildCreditNoteHtml({
    noteType:cnState.noteType||'CREDIT',
    noteNo:cnState.noteNo||document.getElementById('cn-no').value.trim(),
    date:document.getElementById('cn-date').value,
    againstInvoiceNo:document.getElementById('cn-ref-invoice-no').value.trim(),
    againstInvoiceDate:document.getElementById('cn-ref-invoice-date').value,
    reason:document.getElementById('cn-reason').value.trim(),
    buyerName:cnState.buyer.name, buyerAddress:cnState.buyer.address, buyerGstin:cnState.buyer.gstin,
    buyerState:cnState.buyer.state, buyerPhone:cnState.buyer.phone, buyerEmail:cnState.buyer.email,
    stateCode:cnState.buyer.stateCode,
    subTotal:totals.subTotal, cgstRate:totals.cgstRate, cgstAmount:totals.cgstAmt,
    sgstRate:totals.sgstRate, sgstAmount:totals.sgstAmt,
    igstRate:totals.igstRate, igstAmount:totals.igstAmt,
    grandTotal:totals.grandTotal, items:cleanItems, printFormat:cnState.printFormat||'default', showSignStamp:cnState.showSignStamp!==false, showGstin:cnState.showGstin!==false
  });
}

// Print engine — identical layout to Invoice's printInvoiceHtml, retitled for
// Credit Note / Debit Note and swapping the reference block for "Against
// Invoice No./Date" + "Reason for Issue" instead of Challan/Delivery fields.
// Builds and prints, unchanged contract. Credit and debit notes share the
// invoice layout and add the reference to the original invoice plus the reason.
function buildCreditNoteHtml(data){
  var kind = String(data.noteType || 'CREDIT').toUpperCase() === 'DEBIT' ? 'debitnote' : 'creditnote';
  return LedgerPrint.printDocument(kind, data);
}

// ── LOAD CREDIT/DEBIT NOTES LIST ────────────────────────────────────────────────
async function loadAndRenderCreditNotes(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('creditnotes-body').innerHTML='<tr><td colspan="7" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getCreditDebitNotesData&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveCreditNotes=data.notes||[];
    renderCreditNotesTable(liveCreditNotes);
  }catch(e){
    document.getElementById('creditnotes-body').innerHTML='<tr><td colspan="7" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderCreditNotesTable(notes){
  if(!notes.length){
    document.getElementById('creditnotes-body').innerHTML='<tr><td colspan="7"><div class="empty-state" style="padding:30px;"><h3>No credit/debit notes yet</h3><p>Create your first note.</p></div></td></tr>';
    return;
  }
  document.getElementById('creditnotes-body').innerHTML=[...notes].reverse().map(n=>{
    const type=(n['Note Type']||'CREDIT')==='DEBIT'?'Debit':'Credit';
    return`<tr>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(n['Note No'])||'-'}</td>
      <td>${type}</td>
      <td>${escapeHtml(n['Buyer Name'])||'-'}</td>
      <td class="hide-mobile">${fmtDate(n['Date'])}</td>
      <td class="hide-mobile">${escapeHtml(n['Against Invoice No'])||'-'}</td>
      <td style="font-weight:600;">₹${parseFloat(n['Grand Total']||0).toLocaleString('en-IN',{minimumFractionDigits:2})}</td>
      <td><button class="btn" style="padding:4px 10px;font-size:12px;" onclick="reprintCreditNote('${escapeForInlineHandler(n['Note No'])}')">Reprint</button></td>
    </tr>`;
  }).join('');
}

function filterCreditNotes(val){
  const q=val.toLowerCase();
  renderCreditNotesTable(liveCreditNotes.filter(n=>(n['Note No']||'').toLowerCase().includes(q)||(n['Buyer Name']||'').toLowerCase().includes(q)));
}

async function reprintCreditNote(noteNo){
  const token=sessionStorage.getItem('gme_token')||'';
  showToast('Fetching note…','success');
  try{
    const res=await fetch(`${googleScriptUrl}?action=getCreditDebitNoteByNo&noteNo=${encodeURIComponent(noteNo)}&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.note){showToast('Note not found.','error');return;}
    const n=data.note;
    let items=[];try{items=JSON.parse(n['Items (JSON)']||'[]');}catch(e){}
    buildCreditNoteHtml({
      noteType:n['Note Type']||'CREDIT', noteNo:n['Note No']||noteNo, date:n['Date']||'',
      againstInvoiceNo:n['Against Invoice No']||'', againstInvoiceDate:n['Against Invoice Date']||'',
      reason:n['Reason']||'',
      buyerName:n['Buyer Name']||'', buyerAddress:n['Buyer Address']||'',
      buyerGstin:n['Buyer GSTIN']||'', buyerState:n['Buyer State']||'', stateCode:n['State Code']||'27',
      buyerPhone:n['Buyer Phone']||'', buyerEmail:n['Buyer Email']||'',
      subTotal:parseFloat(n['Sub Total']||0),
      cgstRate:parseFloat(n['CGST Rate']||0), cgstAmount:parseFloat(n['CGST Amount']||0),
      sgstRate:parseFloat(n['SGST Rate']||0), sgstAmount:parseFloat(n['SGST Amount']||0),
      igstRate:parseFloat(n['IGST Rate']||0), igstAmount:parseFloat(n['IGST Amount']||0),
      grandTotal:parseFloat(n['Grand Total']||0), items, printFormat:n['Print Format']||'default',
      showSignStamp:n['Show Sign Stamp']!=='No', showGstin:n['Show GSTIN']!=='No'
    });
  }catch(e){showToast('Could not load note.','error');}
}

// ── AMC CONTRACTS MODULE ──────────────────────────────────────────────────────
// GAS / Google Sheets backed storage (v16).
// Read  → GET  action=getAMCData
// Save  → POST action=saveAMCContract   { data:{...}, rowIndex: -1|idx }
// Delete→ POST action=deleteAMCContract { contractNo }

let liveAMC = [];

// ── GAS helpers ───────────────────────────────────────────────────────────────

function gasGetAMC(){
  return new Promise((resolve,reject)=>{
    const params=new URLSearchParams({action:'getAMCData',token:sessionStorage.getItem('gme_token')});
    fetch(googleScriptUrl+'?'+params)
      .then(r=>r.json())
      .then(d=>{
        if(d.sessionExpired){ doLogout(); reject('session'); return; }
        resolve(d.contracts||[]);
      })
      .catch(reject);
  });
}

function gasPostAMC(action, payload){
  return new Promise((resolve,reject)=>{
    fetch(googleScriptUrl,{
      method:'POST',
      headers:{'Content-Type':'text/plain'},
      body:JSON.stringify({action, token:sessionStorage.getItem('gme_token'), ...payload})
    })
    .then(r=>r.json())
    .then(d=>{
      if(d.sessionExpired){ doLogout(); reject('session'); return; }
      resolve(d);
    })
    .catch(reject);
  });
}

// ── Kept for compatibility (genNextAMCNo still reads liveAMC) ─────────────────
function amcLoad(){ /* no-op in v16 — data comes from GAS */ }
function amcSave(){ /* no-op in v16 — saved via GAS */ }

function amcDaysLeft(expiryDateStr){
  if(!expiryDateStr) return null;
  const today = new Date(); today.setHours(0,0,0,0);
  const exp = new Date(expiryDateStr); exp.setHours(0,0,0,0);
  return Math.round((exp - today)/(1000*60*60*24));
}

function amcStatus(days){
  if(days === null) return 'unknown';
  if(days < 0) return 'expired';
  if(days <= 30) return 'expiring';
  return 'active';
}

function amcBadgeHtml(days){
  const s = amcStatus(days);
  if(s==='expired')  return`<span class="badge expired-amc">Expired</span>`;
  if(s==='expiring') return`<span class="badge expiring-soon">Expiring Soon</span>`;
  return`<span class="badge active-amc">Active</span>`;
}

function amcDaysHtml(days){
  if(days===null) return '-';
  if(days<0)  return`<span style="color:var(--danger);font-weight:700;">${Math.abs(days)}d overdue</span>`;
  if(days<=30) return`<span style="color:var(--warn);font-weight:700;">${days}d</span>`;
  return`<span style="color:var(--success);font-weight:700;">${days}d</span>`;
}

function loadAndRenderAMC(){
  const tbody=document.getElementById('amc-body');
  if(tbody) tbody.innerHTML='<tr><td colspan="9" class="loading-row">Loading AMC contracts…</td></tr>';
  gasGetAMC().then(contracts=>{
    liveAMC=contracts;
    renderAMCStats();
    renderAMCTimeline();
    renderAMCTable(liveAMC);
  }).catch(err=>{
    if(err==='session') return;
    if(tbody) tbody.innerHTML='<tr><td colspan="9" class="loading-row" style="color:var(--danger);">Failed to load AMC data. Check connection.</td></tr>';
    showToast('Failed to load AMC data.','error');
  });
}

function renderAMCStats(){
  const total = liveAMC.length;
  const active = liveAMC.filter(c=>amcStatus(amcDaysLeft(c['Expiry Date']||c.expiryDate))==='active').length;
  const expiring = liveAMC.filter(c=>amcStatus(amcDaysLeft(c['Expiry Date']||c.expiryDate))==='expiring').length;
  const expired = liveAMC.filter(c=>amcStatus(amcDaysLeft(c['Expiry Date']||c.expiryDate))==='expired').length;
  document.getElementById('amc-stat-total').textContent=total;
  document.getElementById('amc-stat-active').textContent=active;
  document.getElementById('amc-stat-expiring').textContent=expiring;
  document.getElementById('amc-stat-expired').textContent=expired;
}

function renderAMCTimeline(){
  const strip = document.getElementById('amc-timeline-strip');
  const wrapper = document.getElementById('amc-renewal-timeline');
  const upcoming = liveAMC
    .map(c=>({...c, days:amcDaysLeft(c['Expiry Date']||c.expiryDate)}))
    .filter(c=>c.days!==null && c.days<=90)
    .sort((a,b)=>a.days-b.days)
    .slice(0,10);
  if(!upcoming.length){ wrapper.style.display='none'; return; }
  wrapper.style.display='';
  strip.innerHTML = upcoming.map(c=>{
    const cls = c.days<0?'urgent': c.days<=30?'warn':'ok';
    const label = c.days<0?`${Math.abs(c.days)}d overdue`: c.days===0?'Today':c.days===1?'Tomorrow':`${c.days}d left`;
    const name=escapeHtml(c['Customer Name']||c.customerName||'-');
    const expDate=c['Expiry Date']||c.expiryDate||'';
    const cno=escapeHtml(c['Contract No']||c.contractNo||'');
    return`<div class="amc-timeline-card ${cls}" title="Click to view" onclick="navigate('amc')">
      <div class="amc-tl-name">${name}</div>
      <div class="amc-tl-date">Expires: ${fmtDate(expDate)}</div>
      <div class="amc-tl-days ${cls}">${label}</div>
      <div class="amc-tl-label">${cno}</div>
    </div>`;
  }).join('');
}

function renderAMCTable(list){
  const tbody = document.getElementById('amc-body');
  if(!list.length){
    tbody.innerHTML='<tr><td colspan="9"><div class="empty-state" style="padding:30px;"><svg fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24" width="44" height="44" style="margin:0 auto 14px;display:block;opacity:.35;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><h3>No AMC contracts yet</h3><p>Add your first contract using the button above.</p></div></td></tr>';
    return;
  }
  tbody.innerHTML=[...list].sort((a,b)=>amcDaysLeft(a['Expiry Date']||a.expiryDate)-amcDaysLeft(b['Expiry Date']||b.expiryDate)).map((c)=>{
    const days=amcDaysLeft(c['Expiry Date']||c.expiryDate);
    const origIdx=liveAMC.findIndex(x=>x['Contract No']===c['Contract No']);
    const val=parseFloat(c['AMC Value']||c.value||0);
    const contractNo=escapeHtml(c['Contract No']||c.contractNo||'-');
    const customerName=escapeHtml(c['Customer Name']||c.customerName||'-');
    const service=escapeHtml(c['Service Description']||c.service||'-');
    const phone=escapeHtml(c['Phone']||c.phone||'');
    const email=escapeHtml(c['Email']||c.email||'');
    const startDate=c['Start Date']||c.startDate||'';
    const expiryDate=c['Expiry Date']||c.expiryDate||'';
    const safeNo=encodeURIComponent(c['Contract No']||c.contractNo||'');
    return`<tr>
      <td style="font-weight:600;color:var(--accent)">${contractNo}</td>
      <td><div style="font-weight:500;">${customerName}</div><div style="font-size:11px;color:var(--text3);">${phone||email||''}</div></td>
      <td style="font-size:12px;max-width:180px;">${service}</td>
      <td>${fmtDate(startDate)}</td>
      <td style="font-weight:500;">${fmtDate(expiryDate)}</td>
      <td style="font-weight:600;">₹${val?val.toLocaleString('en-IN',{minimumFractionDigits:2}):'-'}</td>
      <td>${amcBadgeHtml(days)}</td>
      <td>${amcDaysHtml(days)}</td>
      <td style="white-space:nowrap;">
        <button class="btn" title="View" style="padding:5px;width:26px;height:26px;display:inline-flex;align-items:center;justify-content:center;" onclick="viewAMC(${origIdx})"><svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
        <button class="btn" title="Edit" style="padding:5px;width:26px;height:26px;display:inline-flex;align-items:center;justify-content:center;margin-left:4px;" onclick="editAMC(${origIdx})"><svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg></button>
        <button class="btn role-admin-only" title="Delete" style="padding:5px;width:26px;height:26px;display:inline-flex;align-items:center;justify-content:center;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="deleteAMC('${safeNo}')"><svg width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2"/></svg></button>
      </td>
    </tr>`;
  }).join('');
}

function filterAMC(searchVal){
  const q=(searchVal||'').toLowerCase();
  const statusFilter=document.getElementById('amc-filter-status').value;
  let filtered=liveAMC.filter(c=>{
    const matchText=(c['Contract No']||c.contractNo||'').toLowerCase().includes(q)||(c['Customer Name']||c.customerName||'').toLowerCase().includes(q)||(c['Service Description']||c.service||'').toLowerCase().includes(q);
    if(!matchText) return false;
    if(statusFilter){
      const s=amcStatus(amcDaysLeft(c['Expiry Date']||c.expiryDate));
      if(statusFilter==='active'&&s!=='active') return false;
      if(statusFilter==='expiring'&&s!=='expiring') return false;
      if(statusFilter==='expired'&&s!=='expired') return false;
    }
    return true;
  });
  renderAMCTable(filtered);
}

// ── AMC site photo + location capture ─────────────────────────────────────
let _amcImageBase64='';
let _amcImageMimeType='';

function onAMCImageSelected(input){
  const file=input.files&&input.files[0];
  if(!file) return;
  const reader=new FileReader();
  reader.onload=function(e){
    const img=new Image();
    img.onload=function(){
      // Downscale + re-encode as JPEG client-side so the photo comfortably
      // fits a POST body and a Drive file, instead of shipping a multi-MB
      // camera original.
      const maxDim=900;
      let w=img.width, h=img.height;
      if(w>maxDim||h>maxDim){ const scale=maxDim/Math.max(w,h); w=Math.round(w*scale); h=Math.round(h*scale); }
      const canvas=document.createElement('canvas');
      canvas.width=w; canvas.height=h;
      canvas.getContext('2d').drawImage(img,0,0,w,h);
      const dataUrl=canvas.toDataURL('image/jpeg',0.7);
      _amcImageBase64=dataUrl.split(',')[1];
      _amcImageMimeType='image/jpeg';
      document.getElementById('amc-image-preview').innerHTML=`<img src="${dataUrl}" style="max-width:160px;max-height:160px;border-radius:8px;border:1px solid var(--border);">`;
    };
    img.src=e.target.result;
  };
  reader.readAsDataURL(file);
}

function captureAMCLocation(){
  if(!navigator.geolocation){ showToast('Geolocation is not supported in this browser.','error'); return; }
  showToast('Getting your location…');
  navigator.geolocation.getCurrentPosition(function(pos){
    const lat=pos.coords.latitude.toFixed(6), lng=pos.coords.longitude.toFixed(6);
    document.getElementById('amc-location').value=`https://maps.google.com/?q=${lat},${lng}`;
    showToast('Location captured.','success');
  }, function(err){
    showToast('Could not get location: '+err.message,'error');
  }, { enableHighAccuracy:true, timeout:10000 });
}

function openAddAMC(){
  document.getElementById('amc-modal-title').textContent='Add AMC Contract';
  document.getElementById('amc-edit-row').value='';
  document.getElementById('amc-calendar-event-id').value='';
  document.getElementById('amc-contract-no').value=genNextAMCNo();
  document.getElementById('amc-customer-name').value='';
  document.getElementById('amc-phone').value='';
  document.getElementById('amc-email').value='';
  document.getElementById('amc-service').value='';
  document.getElementById('amc-start-date').value=new Date().toISOString().split('T')[0];
  document.getElementById('amc-expiry-date').value='';
  document.getElementById('amc-value').value='';
  document.getElementById('amc-freq').value='Annual';
  document.getElementById('amc-notes').value='';
  document.getElementById('amc-image-file').value='';
  document.getElementById('amc-image-url').value='';
  document.getElementById('amc-image-preview').innerHTML='';
  document.getElementById('amc-location').value='';
  _amcImageBase64=''; _amcImageMimeType='';
  openModal('amc-modal');
}

function editAMC(idx){
  const c=liveAMC[idx];
  if(!c) return;
  document.getElementById('amc-modal-title').textContent='Edit AMC Contract';
  document.getElementById('amc-edit-row').value=idx;
  document.getElementById('amc-calendar-event-id').value=c['Calendar Event ID']||c.calendarEventId||'';
  document.getElementById('amc-contract-no').value=c['Contract No']||c.contractNo||'';
  document.getElementById('amc-customer-name').value=c['Customer Name']||c.customerName||'';
  document.getElementById('amc-phone').value=c['Phone']||c.phone||'';
  document.getElementById('amc-email').value=c['Email']||c.email||'';
  document.getElementById('amc-service').value=c['Service Description']||c.service||'';
  document.getElementById('amc-start-date').value=c['Start Date']||c.startDate||'';
  document.getElementById('amc-expiry-date').value=c['Expiry Date']||c.expiryDate||'';
  document.getElementById('amc-value').value=c['AMC Value']||c.value||'';
  document.getElementById('amc-freq').value=c['Payment Frequency']||c.freq||'Annual';
  document.getElementById('amc-notes').value=c['Notes']||c.notes||'';
  document.getElementById('amc-image-file').value='';
  const imgUrl=c['Image URL']||c.imageUrl||'';
  document.getElementById('amc-image-url').value=imgUrl;
  document.getElementById('amc-image-preview').innerHTML=imgUrl?`<a href="${imgUrl}" target="_blank"><img src="${imgUrl}" style="max-width:160px;max-height:160px;border-radius:8px;border:1px solid var(--border);"></a>`:'';
  document.getElementById('amc-location').value=c['Location']||c.location||'';
  _amcImageBase64=''; _amcImageMimeType='';
  openModal('amc-modal');
}

let _viewedAMCIdx=-1;

function viewAMC(idx){
  const c=liveAMC[idx];
  if(!c) return;
  _viewedAMCIdx=idx;
  const contractNo=escapeHtml(c['Contract No']||c.contractNo||'-');
  const customerName=escapeHtml(c['Customer Name']||c.customerName||'-');
  const phone=escapeHtml(c['Phone']||c.phone||'');
  const email=escapeHtml(c['Email']||c.email||'');
  const service=escapeHtml(c['Service Description']||c.service||'-');
  const startDate=c['Start Date']||c.startDate||'';
  const expiryDate=c['Expiry Date']||c.expiryDate||'';
  const value=parseFloat(c['AMC Value']||c.value||0);
  const freq=escapeHtml(c['Payment Frequency']||c.freq||'Annual');
  const notes=escapeHtml(c['Notes']||c.notes||'');
  const imageUrl=c['Image URL']||c.imageUrl||'';
  const location=c['Location']||c.location||'';
  const savedBy=escapeHtml(c['Saved By']||c.savedBy||'');
  const days=amcDaysLeft(expiryDate);
  const locationHtml=location?(/^https?:\/\//i.test(location)?`<a href="${escapeHtml(location)}" target="_blank" style="color:var(--secondary);word-break:break-all;">${escapeHtml(location)}</a>`:escapeHtml(location)):'';
  const panel=(label,inner)=>`<div style="background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:14px 16px;margin-bottom:12px;">
    <div style="font-size:11px;color:var(--text3);text-transform:uppercase;letter-spacing:.4px;margin-bottom:6px;">${label}</div>
    ${inner}
  </div>`;

  document.getElementById('amc-view-body').innerHTML=`
    <div style="display:flex;gap:18px;align-items:flex-start;margin-bottom:16px;flex-wrap:wrap;">
      <div style="flex:1;min-width:200px;">
        <div style="font-size:11px;color:var(--text3);text-transform:uppercase;letter-spacing:.4px;">Contract No.</div>
        <div style="font-size:19px;font-weight:700;font-family:var(--font-display);color:var(--accent);">${contractNo}</div>
        <div style="margin-top:10px;display:flex;align-items:center;gap:8px;">${amcBadgeHtml(days)}${amcDaysHtml(days)}</div>
      </div>
      ${imageUrl
        ?`<a href="${escapeHtml(imageUrl)}" target="_blank" title="Open full-size photo" style="display:block;width:130px;height:130px;flex-shrink:0;border-radius:var(--radius);overflow:hidden;border:1px solid var(--border);background:var(--surface2);">
            <img src="${escapeHtml(imageUrl)}" style="width:100%;height:100%;object-fit:cover;display:block;">
          </a>`
        :`<div style="width:130px;height:130px;flex-shrink:0;border-radius:var(--radius);border:1px dashed var(--border2);display:flex;align-items:center;justify-content:center;color:var(--text3);font-size:11px;text-align:center;padding:8px;">No site photo</div>`
      }
    </div>
    ${panel('Schedule & Value', `
      <div class="form-grid">
        <div><div style="font-size:11px;color:var(--text3);">Start Date</div><div style="font-weight:600;">${fmtDate(startDate)}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Expiry Date</div><div style="font-weight:600;">${fmtDate(expiryDate)}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">AMC Value</div><div style="font-weight:600;">₹${value?value.toLocaleString('en-IN',{minimumFractionDigits:2}):'-'}</div></div>
        <div><div style="font-size:11px;color:var(--text3);">Payment Frequency</div><div style="font-weight:600;">${freq}</div></div>
      </div>
    `)}
    ${panel('Customer', `
      <div style="font-weight:600;">${customerName}</div>
      <div style="font-size:12px;color:var(--text3);margin-top:2px;">${phone?'Ph: '+phone:''}${phone&&email?' · ':''}${email||''}</div>
    `)}
    ${panel('Service / Product', `<div style="font-size:13px;color:var(--text2);white-space:pre-line;">${service}</div>`)}
    ${notes?panel('Notes', `<div style="font-size:13px;color:var(--text2);white-space:pre-line;">${notes}</div>`):''}
    ${locationHtml?panel('Location', `<div style="font-size:13px;">${locationHtml}</div>`):''}
    ${savedBy?`<div style="font-size:11px;color:var(--text3);text-align:right;">Saved by ${savedBy}</div>`:''}
  `;
  openModal('amc-view-modal');
}

function deleteAMC(encodedContractNo){
  const contractNo=decodeURIComponent(encodedContractNo);
  if(!confirm('Delete AMC contract '+contractNo+'? This cannot be undone.')) return;
  gasPostAMC('deleteAMCContract',{contractNo}).then(d=>{
    if(d.success){
      showToast('Contract deleted.','error');
      loadAndRenderAMC();
      loadDashboardAMC();
    } else {
      showToast(d.message||'Delete failed.','error');
    }
  }).catch(()=>showToast('Delete failed — check connection.','error'));
}

// Manual, on-demand calendar sync — always lands on today's date rather
// than the automatic 30-days-before-expiry calculation, so clicking this
// gives an immediate, visible result regardless of what the expiry date is
// (or even whether one's been filled in yet). Works from whatever's
// currently typed into the form, without requiring a full contract save.
function syncAmcCalendarNow(){
  const contractNo=(document.getElementById('amc-contract-no').value||'').trim();
  const customerName=(document.getElementById('amc-customer-name').value||'').trim();
  if(!contractNo||!customerName){
    showToast('Contract No and Customer Name are required first.','error'); return;
  }
  const record={
    contractNo, customerName,
    phone:      document.getElementById('amc-phone').value||'',
    email:      document.getElementById('amc-email').value||'',
    service:    document.getElementById('amc-service').value||'',
    expiryDate: document.getElementById('amc-expiry-date').value||'',
    value:      document.getElementById('amc-value').value||''
  };
  const editIdx=document.getElementById('amc-edit-row').value;
  const rowIndex=(editIdx!=='')?parseInt(editIdx,10):-1;
  const existingEventId=document.getElementById('amc-calendar-event-id').value||'';

  const btn=document.getElementById('amc-calendar-btn');
  btn.disabled=true; btn.textContent='Adding…';
  gasPostAMC('syncAmcCalendarNow',{data:record, rowIndex, existingEventId}).then(d=>{
    btn.disabled=false; btn.textContent='Add to Calendar';
    if(d.success){
      // Cache the event ID so a later "Save Contract" click updates this
      // same event instead of creating a duplicate.
      if(d.eventId) document.getElementById('amc-calendar-event-id').value=d.eventId;
      showToast('Added to your calendar for today.','success');
    } else {
      showToast(d.message||'Could not add to calendar.','error');
    }
  }).catch(()=>{
    btn.disabled=false; btn.textContent='Add to Calendar';
    showToast('Failed to reach server — check connection.','error');
  });
}

function saveAMCContract(){
  const contractNo=(document.getElementById('amc-contract-no').value||'').trim();
  const customerName=(document.getElementById('amc-customer-name').value||'').trim();
  const service=(document.getElementById('amc-service').value||'').trim();
  const expiryDate=(document.getElementById('amc-expiry-date').value||'').trim();
  if(!contractNo||!customerName||!service||!expiryDate){
    showToast('Contract No, Customer, Service and Expiry Date are required.','error'); return;
  }

  const record={
    contractNo, customerName,
    phone:    document.getElementById('amc-phone').value||'',
    email:    document.getElementById('amc-email').value||'',
    service,
    startDate: document.getElementById('amc-start-date').value||'',
    expiryDate,
    value:    document.getElementById('amc-value').value||'',
    freq:     document.getElementById('amc-freq').value||'Annual',
    notes:    document.getElementById('amc-notes').value||'',
    imageUrl: document.getElementById('amc-image-url').value||'',
    location: document.getElementById('amc-location').value||''
  };
  if(_amcImageBase64){
    record.imageBase64=_amcImageBase64;
    record.imageMimeType=_amcImageMimeType||'image/jpeg';
  }

  const editIdx=document.getElementById('amc-edit-row').value;
  const rowIndex=(editIdx!=='')?parseInt(editIdx,10):-1;

  // Duplicate check for new contracts only (client-side fast check)
  if(rowIndex===-1 && liveAMC.some(c=>(c['Contract No']||c.contractNo||'').toLowerCase()===contractNo.toLowerCase())){
    showToast('Contract No. already exists.','error'); return;
  }

  const btn=document.getElementById('amc-save-btn');
  btn.disabled=true; btn.textContent='Saving…';

  const existingEventId=document.getElementById('amc-calendar-event-id').value||'';
  gasPostAMC('saveAMCContract',{data:record, rowIndex, existingEventId}).then(d=>{
    btn.disabled=false; btn.textContent='Save Contract';
    if(d.success){
      showToast(rowIndex>=0?'AMC contract updated.':'AMC contract saved.','success');
      // Shown after the success toast fades — surfaces exactly what
      // happened with the calendar reminder instead of leaving it
      // ambiguous whether it fired, was skipped, or failed silently.
      const calMsg={
        'created':'Calendar reminder created.',
        'updated':'Calendar reminder updated.',
        'skipped-no-calendar':'No Google Calendar ID set — add one in Settings to get AMC reminders.',
        'skipped-no-expiry':'',
        'skipped-invalid-date':'Calendar reminder skipped — expiry date could not be read.',
        'skipped-no-column':'',
        'error':'Calendar reminder failed: '+(d.calendarWarning||'unknown error')
      }[d.calendarStatus||''];
      if(calMsg) setTimeout(()=>showToast(calMsg, d.calendarStatus==='error'||d.calendarStatus==='skipped-invalid-date'?'error':(d.calendarStatus==='skipped-no-calendar'?'':'success')),1600);
      closeModal('amc-modal');
      loadAndRenderAMC();
      loadDashboardAMC();
    } else {
      showToast(d.message||'Save failed.','error');
    }
  }).catch(()=>{
    btn.disabled=false; btn.textContent='Save Contract';
    showToast('Save failed — check connection.','error');
  });
}

function genNextAMCNo(){
  const now=new Date(); const yr=now.getFullYear(); const mo=now.getMonth()+1;
  const fyStart=mo>=4?yr:yr-1; const fyEnd=fyStart+1;
  const fySuffix=String(fyStart).slice(-2)+'-'+String(fyEnd).slice(-2);
  const prefix='AMC/'+fySuffix+'/';
  let max=0;
  liveAMC.forEach(c=>{
    const no=c['Contract No']||c.contractNo||'';
    if(no.startsWith(prefix)){ const n=parseInt((no.split('/')).pop(),10); if(!isNaN(n)&&n>max)max=n; }
  });
  return prefix+String(max+1).padStart(3,'0');
}

// AMC Customer autocomplete from liveCustomers
function onAMCCustomerSearch(val){
  const drop=document.getElementById('amc-buyer-dropdown');
  if(!val||val.length<2){drop.style.display='none';return;}
  const q=val.toLowerCase();
  const matches=(liveCustomers||[]).filter(c=>(c['Name']||'').toLowerCase().includes(q)).slice(0,8);
  if(!matches.length){drop.style.display='none';return;}
  drop.innerHTML=matches.map(c=>`<div class="buyer-option" onmousedown="selectAMCCustomer(event,'${escapeForInlineHandler(c['Name'])}','${escapeForInlineHandler(c['Phone'])}','${escapeForInlineHandler(c['Email'])}')">
    <div class="buyer-option-name">${escapeHtml(c['Name'])||''}</div>
    <div class="buyer-option-sub">${escapeHtml(c['Phone'])||''} ${c['Email']?'· '+escapeHtml(c['Email']):''}</div>
  </div>`).join('');
  drop.style.display='block';
}

function selectAMCCustomer(e,name,phone,email){
  e.preventDefault();
  document.getElementById('amc-customer-name').value=name;
  document.getElementById('amc-phone').value=phone;
  document.getElementById('amc-email').value=email;
  closeAMCBuyerDropdown();
}
function closeAMCBuyerDropdown(){ const d=document.getElementById('amc-buyer-dropdown'); if(d)d.style.display='none'; }

// ── DASHBOARD AMC RENEWAL WIDGET ──────────────────────────────────────────────
function loadDashboardAMC(){
  const list=document.getElementById('dash-amc-list');
  const subtitle=document.getElementById('dash-amc-subtitle');
  if(list) list.innerHTML='<div style="padding:20px 24px;text-align:center;color:var(--text3);font-size:13px;">Loading AMC data…</div>';
  gasGetAMC().then(contracts=>{
    liveAMC=contracts;
    if(!liveAMC.length){
      list.innerHTML='<div style="padding:20px 24px;text-align:center;color:var(--text3);font-size:13px;">No AMC contracts added yet. <button class="btn btn-primary" style="margin-left:10px;padding:5px 12px;font-size:12px;" onclick="navigate(\'amc\')">Add First Contract</button></div>';
      subtitle.textContent='No contracts tracked';
      return;
    }
    const sorted=[...liveAMC]
      .map(c=>({...c,days:amcDaysLeft(c['Expiry Date']||c.expiryDate)}))
      .filter(c=>c.days!==null && c.days<=90)
      .sort((a,b)=>a.days-b.days);

    if(!sorted.length){
      list.innerHTML='<div style="padding:20px 24px;color:var(--success);font-size:13px;display:flex;align-items:center;gap:8px;"><span>✓</span><span>All AMC contracts are healthy — no renewals due in next 90 days.</span></div>';
      subtitle.textContent='All clear — no renewals within 90 days';
      return;
    }
    const urgent=sorted.filter(c=>c.days<0).length;
    const expiring=sorted.filter(c=>c.days>=0&&c.days<=30).length;
    subtitle.textContent=`${urgent} overdue · ${expiring} expiring within 30 days`;
    list.innerHTML=sorted.slice(0,8).map(c=>{
      const cls=c.days<0?'urgent':c.days<=30?'warn':'ok';
      const label=c.days<0?`${Math.abs(c.days)}d overdue`:c.days===0?'Expires Today':c.days===1?'Expires Tomorrow':`${c.days} days left`;
      const cName=escapeHtml(c['Customer Name']||c.customerName||'-');
      const cNo=escapeHtml(c['Contract No']||c.contractNo||'');
      const cServiceRaw=c['Service Description']||c.service||'';
      const cService=escapeHtml(cServiceRaw.substring(0,40)+(cServiceRaw.length>40?'…':''));
      return`<div class="amc-dash-row" onclick="navigate('amc')">
      <div class="amc-dash-dot ${cls}"></div>
      <div class="amc-dash-name">${cName}<span style="font-size:11px;color:var(--text3);margin-left:8px;">${cNo}</span></div>
      <div class="amc-dash-meta">${cServiceRaw?cService:''}</div>
      <div class="amc-dash-days ${cls}">${label}</div>
    </div>`;
    }).join('');
  }).catch(err=>{
    if(err==='session') return;
    if(list) list.innerHTML='<div style="padding:20px 24px;text-align:center;color:var(--danger);font-size:13px;">Failed to load AMC data.</div>';
    if(subtitle) subtitle.textContent='Load error';
  });
}

// ── INIT ──────────────────────────────────────────────────────────────────────
(function init(){
  if(sessionStorage.getItem('gme_token')){
    const cachedCompany=sessionStorage.getItem('gme_company');
    if(cachedCompany){
      try{COMPANY=Object.assign({},COMPANY,JSON.parse(cachedCompany));}catch(e){}
    }
    showApp(sessionStorage.getItem('gme_display')||sessionStorage.getItem('gme_username')||'Admin');
    if(!cachedCompany) loadCompanyInfo(); // fall back to a fresh server fetch
  }
})();

// ── CERTIFICATE STATE ────────────────────────────────────────────────────────
let certState = {
  certNo:'', certType:'Refilling', certFormat:'default', showSignStamp:true, showGstin:true,
  issueDate:new Date().toISOString().split('T')[0],
  validUntil:'', refNo:'', site:'', remarks:'',
  recipient:{name:'',address:'',phone:'',email:'',gstin:''},
  items:[],
  isSaved:false, buyerSearchTimeout:null, editMode:false, originalCertNo:''
};
let liveCertificates=[];

// ── OPEN / CLOSE CERTIFICATE PAGE ────────────────────────────────────────────
function openNewCertificatePage(){
  document.getElementById('main-topbar').style.display='none';
  ['inv-page-header','challan-page-header','quotation-page-header','creditnote-page-header'].forEach(id=>{const el=document.getElementById(id);if(el)el.style.display='none';});
  document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

  certState={
    certNo:'', certType:'Refilling', certFormat:'default', showSignStamp:COMPANY.showSignStamp!==false, showGstin:true,
    issueDate:new Date().toISOString().split('T')[0],
    validUntil:'', refNo:'', site:'', remarks:'',
    recipient:{name:'',address:'',phone:'',email:'',gstin:''},
    items:[],
    isSaved:false, buyerSearchTimeout:null, editMode:false, originalCertNo:''
  };
  syncFmtPicker('cert-format','default');
  const certSsEl=document.getElementById('cert-show-sign-stamp'); if(certSsEl) certSsEl.checked=certState.showSignStamp;
  const certGstEl=document.getElementById('cert-show-gstin'); if(certGstEl) certGstEl.checked=certState.showGstin;
  toggleCertFormatColumns();
  const ss=document.getElementById('cert-save-status');if(ss){ss.textContent='● Unsaved';ss.style.color='var(--text3)';}
  const tl=document.getElementById('cert-page-title');if(tl)tl.textContent='New Certificate';
  const lbl=document.getElementById('cert-save-btn-label');if(lbl)lbl.textContent='Save Certificate';

  ['cert-no','cert-ref-no','cert-site','cert-recipient-name','cert-recipient-address','cert-recipient-phone','cert-recipient-email','cert-recipient-gstin','cert-remarks'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});
  document.getElementById('cert-issue-date').value=certState.issueDate;
  document.getElementById('cert-valid-until').value='';
  document.getElementById('cert-type').value='Refilling';
  document.getElementById('cert-recipient-dropdown').style.display='none';
  document.getElementById('cert-no-status').textContent='';
  document.getElementById('cert-items').innerHTML='';
  addCertItem();

  document.getElementById('certificate-page-header').style.display='flex';
  document.getElementById('page-new-certificate').classList.remove('page-hidden');
  fetchNextCertNo();
}

function closeNewCertificatePage(){
  document.getElementById('certificate-page-header').style.display='none';
  document.getElementById('page-new-certificate').classList.add('page-hidden');
  document.getElementById('main-topbar').style.display='';
  navigate('certificates');
}

// ── FETCH NEXT CERT NO ────────────────────────────────────────────────────────
async function fetchNextCertNo(){
  const spin=document.getElementById('cert-no-spin');
  const statusEl=document.getElementById('cert-no-status');
  const input=document.getElementById('cert-no');
  const token=sessionStorage.getItem('gme_token')||'';
  if(spin)spin.style.display='inline-block';
  if(statusEl)statusEl.textContent='Fetching from Sheets…';
  if(input)input.disabled=true;
  try{
    const res=await fetch(googleScriptUrl+'?action=getNextCertNo&token='+encodeURIComponent(token));
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(data.certNo){
      certState.certNo=data.certNo;
      input.value=data.certNo;
      if(statusEl)statusEl.textContent='✓ Auto-set from Sheets';
    } else {
      // fallback: generate locally
      const fy=getCurrentFY();
      const fallback='CERT/'+fy+'/001';
      input.value=fallback; certState.certNo=fallback;
      if(statusEl)statusEl.textContent='⚠ Offline — defaulted to 001';
    }
  }catch(err){
    const fy=getCurrentFY();
    const fallback='CERT/'+fy+'/001';
    input.value=fallback; certState.certNo=fallback;
    if(statusEl)statusEl.textContent='⚠ Offline — enter manually';
  }finally{
    if(spin)spin.style.display='none';if(input)input.disabled=false;
  }
}

// ── CERTIFICATE LINE ITEMS ────────────────────────────────────────────────────
function addCertItem(){
  const id=Date.now()*1000+(++__gmeItemIdSeq%1000);
  certState.items.push({id,desc:'',qty:1,unit:'Nos',remarks:'',yearOfMfg:'',refillingDueDate:'',srNo:''});
  certState.isSaved=false;
  const hz=certState.certFormat==='horizon'?'':'display:none;';
  const tr=document.createElement('tr');
  tr.id='cti-'+id;
  tr.innerHTML=`
    <td><input type="text" value="" placeholder="Describe the work / item…" style="width:100%;" oninput="updateCertItem(${id},'desc',this.value)" class="cti-desc-${id}"/></td>
    <td class="cert-horizon-col" style="${hz}"><input type="text" value="" placeholder="2026" style="width:100%;" oninput="updateCertItem(${id},'yearOfMfg',this.value)" class="cti-yom-${id}"/></td>
    <td><input type="number" value="1" min="0" style="width:100%;" oninput="updateCertItem(${id},'qty',this.value)" class="cti-qty-${id}"/></td>
    <td><select style="width:100%;" onchange="updateCertItem(${id},'unit',this.value)" class="cti-unit-${id}"><option>Nos</option><option>Hrs</option><option>Pcs</option><option>Kg</option><option>Ltr</option><option>Box</option><option>Mtr</option><option>Set</option></select></td>
    <td class="cert-horizon-col" style="${hz}"><input type="date" value="" style="width:100%;" oninput="updateCertItem(${id},'refillingDueDate',this.value)" class="cti-rdd-${id}"/></td>
    <td class="cert-horizon-col" style="${hz}"><input type="text" value="" placeholder="Sr No…" style="width:100%;" oninput="updateCertItem(${id},'srNo',this.value)" class="cti-srno-${id}"/></td>
    <td><input type="text" value="" placeholder="Remarks…" style="width:100%;" oninput="updateCertItem(${id},'remarks',this.value)" class="cti-remarks-${id}"/></td>
    <td><button class="remove-row" onclick="removeCertItem(${id})">✕</button></td>`;
  document.getElementById('cert-items').appendChild(tr);
}

function updateCertItem(id,field,value){
  const item=certState.items.find(i=>i.id===id);if(!item)return;
  item[field]=(field==='qty')?(parseFloat(value)||0):value;
  certState.isSaved=false;
}

// Shows/hides the 3 Horizon-only item columns (Year of Mfg / Refilling Due
// Date / Sr No) plus the format-specific header cells, based on the
// currently selected Print Format — called on the format select's onchange
// and once after loading a saved certificate for edit.
function toggleCertFormatColumns(){
  const show=certState.certFormat==='horizon';
  document.querySelectorAll('.cert-horizon-col').forEach(el=>{el.style.display=show?'':'none';});
}

function removeCertItem(id){
  certState.items=certState.items.filter(i=>i.id!==id);
  const row=document.getElementById('cti-'+id);if(row)row.remove();
}
function closeCertRecipientDropdown(){
  const d=document.getElementById('cert-recipient-dropdown');if(d){d.style.display='none';d.innerHTML='';}
}

function populateCertRecipientFields(b){
  certState.recipient={name:b.name||b.Name||'',address:b.address||b.Address||'',phone:b.phone||b.Phone||'',email:b.email||b.Email||'',gstin:b.gstin||b.GSTIN||b.Gstin||''};
  certState.isSaved=false;
  document.getElementById('cert-recipient-name').value=certState.recipient.name;
  document.getElementById('cert-recipient-address').value=certState.recipient.address;
  document.getElementById('cert-recipient-phone').value=certState.recipient.phone;
  document.getElementById('cert-recipient-email').value=certState.recipient.email;
  document.getElementById('cert-recipient-gstin').value=certState.recipient.gstin;
}

async function onCertRecipientChange(val){
  certState.recipient.name=val;certState.isSaved=false;
  clearTimeout(certState.buyerSearchTimeout);closeCertRecipientDropdown();
  const query=val.trim();if(query.length<2)return;
  const local=invState.savedBuyers.filter(b=>(b.name||b.Name||'').toLowerCase().includes(query.toLowerCase()));
  if(local.length){
    const box=document.getElementById('cert-recipient-dropdown');
    box.innerHTML=local.map((b,i)=>{
      const sub=[b.address||b.Address||'',b.phone||b.Phone||'',b.gstin||b.GSTIN||b.Gstin||''].filter(Boolean).join(' · ');
      return `<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name||b.Name||'')}</div><div class="buyer-option-sub">${escapeHtml(sub)}</div></div>`;
    }).join('');
    box.style.display='block';
    box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateCertRecipientFields(local[parseInt(el.dataset.idx)]);closeCertRecipientDropdown();showToast('Recipient loaded','success');});});
  }
  certState.buyerSearchTimeout=setTimeout(async()=>{
    const token=sessionStorage.getItem('gme_token')||'';
    try{
      const res=await fetch(`${googleScriptUrl}?action=searchBuyer&q=${encodeURIComponent(query)}&token=${encodeURIComponent(token)}`);
      const data=await res.json();
      if(data.sessionExpired){doLogout();return;}
      if(data.buyers&&data.buyers.length){
        const norm=data.buyers.map(b=>({
          name:b.name||b.Name||'',
          address:b.address||b.Address||'',
          phone:b.phone||b.Phone||'',
          email:b.email||b.Email||'',
          gstin:b.gstin||b.GSTIN||b.Gstin||'',
          state:b.state||b.State||'Maharashtra',
          stateCode:b.stateCode||b.StateCode||'27'
        }));
        const box=document.getElementById('cert-recipient-dropdown');
        box.innerHTML=norm.map((b,i)=>{
          const sub=[b.address,b.phone,b.gstin].filter(Boolean).join(' · ');
          return `<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name)}</div><div class="buyer-option-sub">${escapeHtml(sub)}</div></div>`;
        }).join('');
        box.style.display='block';
        box.querySelectorAll('.buyer-option').forEach(el=>{el.addEventListener('mousedown',e=>{e.preventDefault();populateCertRecipientFields(norm[parseInt(el.dataset.idx)]);closeCertRecipientDropdown();showToast('Recipient loaded','success');});});
      }
    }catch(e){}
  },400);
}

document.addEventListener('click',e=>{
  if(!e.target.closest('#cert-recipient-name')&&!e.target.closest('#cert-recipient-dropdown'))closeCertRecipientDropdown();
});

async function handleSaveCertBuyer(){
  if(!certState.recipient.name.trim()){showToast('Please enter a recipient name','error');return;}
  const payload={action:'addBuyer',token:sessionStorage.getItem('gme_token')||'',username:sessionStorage.getItem('gme_username')||'Unknown',data:{name:certState.recipient.name,address:certState.recipient.address,phone:certState.recipient.phone,email:certState.recipient.email,gstin:certState.recipient.gstin||'',state:'Maharashtra',stateCode:'27'}};
  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.result==='success')showToast(`Recipient "${certState.recipient.name}" saved!`,'success');
    else showToast('Saved.','success');
  }catch(e){showToast('Could not reach Google Sheets.','error');}
}

// ── SAVE CERTIFICATE → GAS ────────────────────────────────────────────────────
async function handleSaveCertificate(){
  if(certState.editMode){ return handleUpdateCertificateToSheets(); }
  const certNo=document.getElementById('cert-no').value.trim();
  if(!certNo){showToast('Certificate No. is required.','error');return;}
  if(!certState.recipient.name.trim()){showToast('Recipient name is required.','error');return;}
  if(!certState.items.length||!certState.items.some(i=>(i.desc||'').trim())){showToast('Please add at least one item / scope of work.','error');return;}

  const btn=document.getElementById('cert-save-btn');
  const lbl=document.getElementById('cert-save-btn-label');
  if(btn)btn.disabled=true; if(lbl)lbl.textContent='Saving…';

  const cleanItems=certState.items.filter(i=>(i.desc||'').trim()).map(item=>({
    desc:item.desc||'', qty:parseFloat(item.qty)||0, unit:item.unit||'Nos', remarks:item.remarks||'',
    yearOfMfg:item.yearOfMfg||'', refillingDueDate:item.refillingDueDate||'', srNo:item.srNo||''
  }));

  const payload={
    action:'saveCertificate',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    certNo,
    certType:document.getElementById('cert-type').value,
    certFormat:certState.certFormat||'default', showSignStamp:certState.showSignStamp!==false, showGstin:certState.showGstin!==false,
    issueDate:document.getElementById('cert-issue-date').value||'',
    validUntil:document.getElementById('cert-valid-until').value||'',
    refNo:document.getElementById('cert-ref-no').value.trim()||'',
    site:document.getElementById('cert-site').value.trim()||'',
    itemsJson:JSON.stringify(cleanItems),
    remarks:document.getElementById('cert-remarks').value.trim()||'',
    recipientName:certState.recipient.name,
    recipientAddress:certState.recipient.address||'',
    recipientPhone:certState.recipient.phone||'',
    recipientEmail:certState.recipient.email||'',
    recipientGstin:certState.recipient.gstin||''
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false&&(result.message||'').toLowerCase().includes('duplicate')){
      showToast(`Certificate "${certNo}" already exists!`,'error');
    }else if(result.success!==false){
      certState.isSaved=true;
      const ss=document.getElementById('cert-save-status');
      if(ss){ss.textContent='✓ Saved';ss.style.color='var(--success)';}
      showToast('Certificate saved to Google Sheets.','success');
    }else{
      showToast('Error: '+(result.message||'Unknown response'),'error');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn)btn.disabled=false; if(lbl)lbl.textContent='Save Certificate';}
}

// ── UPDATE EXISTING CERTIFICATE (GAS) — overwrites the original Sheets row ───
// Admin-only on the backend (see updateCertificate in ADMIN_ONLY_ACTIONS,
// backend/src/index.js) — a post-migration addition, no equivalent in
// Gscript.txt. Mirrors handleUpdateChallanToSheets exactly.
async function handleUpdateCertificateToSheets(){
  const certNo=document.getElementById('cert-no').value.trim();
  if(!certNo){showToast('Certificate No. is required.','error');return;}
  if(!certState.recipient.name.trim()){showToast('Recipient name is required.','error');return;}
  if(!certState.items.length||!certState.items.some(i=>(i.desc||'').trim())){showToast('Please add at least one item / scope of work.','error');return;}

  const btn=document.getElementById('cert-save-btn');
  const lbl=document.getElementById('cert-save-btn-label');
  if(btn)btn.disabled=true; if(lbl)lbl.textContent='Updating…';

  const cleanItems=certState.items.filter(i=>(i.desc||'').trim()).map(item=>({
    desc:item.desc||'', qty:parseFloat(item.qty)||0, unit:item.unit||'Nos', remarks:item.remarks||'',
    yearOfMfg:item.yearOfMfg||'', refillingDueDate:item.refillingDueDate||'', srNo:item.srNo||''
  }));

  const payload={
    action:'updateCertificate',
    token:sessionStorage.getItem('gme_token')||'',
    username:sessionStorage.getItem('gme_username')||'Unknown',
    originalCertNo:certState.originalCertNo,
    certNo,
    certType:document.getElementById('cert-type').value,
    certFormat:certState.certFormat||'default', showSignStamp:certState.showSignStamp!==false, showGstin:certState.showGstin!==false,
    issueDate:document.getElementById('cert-issue-date').value||'',
    validUntil:document.getElementById('cert-valid-until').value||'',
    refNo:document.getElementById('cert-ref-no').value.trim()||'',
    site:document.getElementById('cert-site').value.trim()||'',
    itemsJson:JSON.stringify(cleanItems),
    remarks:document.getElementById('cert-remarks').value.trim()||'',
    recipientName:certState.recipient.name,
    recipientAddress:certState.recipient.address||'',
    recipientPhone:certState.recipient.phone||'',
    recipientEmail:certState.recipient.email||'',
    recipientGstin:certState.recipient.gstin||''
  };

  try{
    const res=await fetch(googleScriptUrl,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(payload)});
    const result=await res.json();
    if(result.sessionExpired){doLogout();return;}
    if(result.success===false){
      showToast(result.message||'Could not update certificate.','error');
    }else{
      certState.isSaved=true;
      certState.originalCertNo=certNo;
      const ss=document.getElementById('cert-save-status');
      if(ss){ss.textContent='✓ Updated';ss.style.color='var(--success)';}
      showToast('Certificate updated in Google Sheets.','success');
    }
  }catch(err){showToast('Database connection failed.','error');}
  finally{if(btn)btn.disabled=false; if(lbl)lbl.textContent='Update Certificate';}
}

// Admin-only on the backend — see updateCertificate's comment above. Loads
// an already-saved certificate into the New Certificate page for editing,
// mirroring editChallan exactly.
async function editCertificate(certNo){
  showToast('Loading certificate for edit…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getCertificates&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const c=(data.certificates||[]).find(x=>(x['Cert No']||'').toString().trim()===certNo.trim());
    if(!c){showToast('Certificate not found.','error');return;}
    let items=[];try{items=JSON.parse(c['Items (JSON)']||'[]');}catch(e){}

    document.getElementById('main-topbar').style.display='none';
    ['inv-page-header','challan-page-header','quotation-page-header','creditnote-page-header'].forEach(id=>{const el=document.getElementById(id);if(el)el.style.display='none';});
    document.querySelectorAll('[id^="page-"]').forEach(el=>el.classList.add('page-hidden'));

    certState={
      certNo:c['Cert No']||'', certType:c['Cert Type']||'Refilling', certFormat:c['Certificate Format']||'default',
      showSignStamp:c['Show Sign Stamp']!=='No', showGstin:c['Show GSTIN']!=='No',
      issueDate:toDateInputValue(c['Issue Date']),
      validUntil:c['Valid Until']?toDateInputValue(c['Valid Until']):'',
      refNo:c['Ref No']||'', site:c['Site']||'', remarks:c['Remarks']||'',
      recipient:{name:c['Recipient Name']||'',address:c['Recipient Address']||'',phone:c['Recipient Phone']||'',email:c['Recipient Email']||'',gstin:c['Recipient GSTIN']||''},
      items:[],
      isSaved:true, buyerSearchTimeout:null,
      editMode:true, originalCertNo:c['Cert No']||''
    };

    document.getElementById('cert-no').value=certState.certNo;
    document.getElementById('cert-type').value=certState.certType;
    syncFmtPicker('cert-format',certState.certFormat);
    const certSsEl2=document.getElementById('cert-show-sign-stamp'); if(certSsEl2) certSsEl2.checked=certState.showSignStamp;
    const certGstEl2=document.getElementById('cert-show-gstin'); if(certGstEl2) certGstEl2.checked=certState.showGstin;
    document.getElementById('cert-issue-date').value=certState.issueDate;
    document.getElementById('cert-valid-until').value=certState.validUntil;
    document.getElementById('cert-ref-no').value=certState.refNo;
    document.getElementById('cert-site').value=certState.site;
    document.getElementById('cert-remarks').value=certState.remarks;
    document.getElementById('cert-recipient-name').value=certState.recipient.name;
    document.getElementById('cert-recipient-address').value=certState.recipient.address;
    document.getElementById('cert-recipient-phone').value=certState.recipient.phone;
    document.getElementById('cert-recipient-email').value=certState.recipient.email;
    document.getElementById('cert-recipient-gstin').value=certState.recipient.gstin;
    document.getElementById('cert-recipient-dropdown').style.display='none';
    document.getElementById('cert-items').innerHTML='';
    document.getElementById('cert-no-status').textContent='';

    items.forEach(it=>{
      addCertItem();
      const last=certState.items[certState.items.length-1];
      last.desc=it.desc||''; last.qty=parseFloat(it.qty)||0;
      last.unit=it.unit||'Nos'; last.remarks=it.remarks||'';
      last.yearOfMfg=it.yearOfMfg||''; last.refillingDueDate=it.refillingDueDate||''; last.srNo=it.srNo||'';
      const dEl=document.querySelector('.cti-desc-'+last.id); if(dEl)dEl.value=last.desc;
      const qEl=document.querySelector('.cti-qty-'+last.id); if(qEl)qEl.value=last.qty;
      const uEl=document.querySelector('.cti-unit-'+last.id); if(uEl)uEl.value=last.unit;
      const rEl=document.querySelector('.cti-remarks-'+last.id); if(rEl)rEl.value=last.remarks;
      const yEl=document.querySelector('.cti-yom-'+last.id); if(yEl)yEl.value=last.yearOfMfg;
      const fEl=document.querySelector('.cti-rdd-'+last.id); if(fEl)fEl.value=last.refillingDueDate;
      const sEl=document.querySelector('.cti-srno-'+last.id); if(sEl)sEl.value=last.srNo;
    });
    if(!items.length) addCertItem();
    toggleCertFormatColumns();

    const titleEl=document.getElementById('cert-page-title'); if(titleEl)titleEl.textContent='Edit Certificate — '+certState.certNo;
    const lbl2=document.getElementById('cert-save-btn-label'); if(lbl2)lbl2.textContent='Update Certificate';
    const ss2=document.getElementById('cert-save-status'); if(ss2){ss2.textContent='✎ Editing saved certificate';ss2.style.color='var(--text3)';}

    document.getElementById('certificate-page-header').style.display='flex';
    document.getElementById('page-new-certificate').classList.remove('page-hidden');
    showToast('Certificate loaded — make changes and click Update.','success');
  }catch(e){showToast('Failed to load certificate for edit.','error');}
}

// ── LOAD & RENDER CERTIFICATES LIST ──────────────────────────────────────────
async function loadAndRenderCertificates(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('certificates-body').innerHTML='<tr><td colspan="7" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getCertificates&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    liveCertificates=data.certificates||[];
    renderCertificatesTable(liveCertificates);
  }catch(e){
    document.getElementById('certificates-body').innerHTML='<tr><td colspan="7" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderCertificatesTable(certs){
  if(!certs.length){
    document.getElementById('certificates-body').innerHTML='<tr><td colspan="7"><div class="empty-state" style="padding:30px;"><svg fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><circle cx="12" cy="8" r="6"/><path d="M15.477 12.89L17 22l-5-3-5 3 1.523-9.11"/></svg><h3>No certificates yet</h3><p>Create your first certificate using the button above.</p></div></td></tr>';
    return;
  }
  document.getElementById('certificates-body').innerHTML=[...certs].reverse().map(c=>{
    const no=escapeForInlineHandler(c['Cert No']);
    const phone=escapeForInlineHandler(c['Recipient Phone']);
    const email=escapeForInlineHandler(c['Recipient Email']);
    const today=new Date(); const exp=c['Valid Until']?new Date(c['Valid Until']):null;
    let statusBadge='<span class="badge sent">Issued</span>';
    if(exp){
      const diff=Math.ceil((exp-today)/(1000*60*60*24));
      if(diff<0) statusBadge='<span class="badge overdue">Expired</span>';
      else if(diff<=30) statusBadge='<span class="badge expiring-soon">Expiring Soon</span>';
      else statusBadge='<span class="badge active-amc">Active</span>';
    }
    const fmtBadge=(c['Certificate Format']||'default')==='horizon'
      ?' <span class="badge" style="background:#E2231A;color:#fff;">Horizon</span>':'';
    return`<tr>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(c['Cert No'])||'-'}</td>
      <td>${escapeHtml(c['Recipient Name'])||'-'}</td>
      <td class="hide-mobile">${escapeHtml(c['Cert Type'])||'-'}${fmtBadge}</td>
      <td class="hide-mobile">${fmtDate(c['Issue Date'])}</td>
      <td class="hide-mobile">${c['Valid Until']?fmtDate(c['Valid Until']):'-'}</td>
      <td>${statusBadge}</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:4px 10px;font-size:12px;" onclick="editCertificate('${no}')">Edit</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="reprintCertificate('${no}')">Print</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendCertificateWhatsapp('${no}','${phone}')">WhatsApp</button>
        <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="sendCertificateEmailToBuyer('${no}','${email}')">Email</button>
        <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="deleteCertificate('${no}')">Delete</button>
      </td>
    </tr>`;
  }).join('');
}

// ── BUYER-FACING SEND — WhatsApp click-to-chat + direct email ────────────────
// Mirrors sendInvoiceWhatsapp/sendInvoiceEmailToBuyer above, targeting the
// certificate's recipient phone/email instead of an invoice's buyer.
function sendCertificateWhatsapp(certNo, recipientPhone){
  certNo=String(certNo||'').trim();
  recipientPhone=String(recipientPhone||'');
  if(!certNo){ showToast('Certificate number missing.','error'); return; }
  const digits=recipientPhone.replace(/[^\d]/g,'');
  if(!digits){ showToast('No recipient phone on file for this certificate.','error'); return; }
  showToast('Preparing certificate PDF…');
  gasPostAMC('getCertificateWhatsappLink',{certNo}).then(d=>{
    if(!d.success){ showToast(d.message||'Could not prepare WhatsApp message.','error'); return; }
    const waDigits=String(d.phone||recipientPhone||'').replace(/[^\d]/g,'');
    const waPhone=waDigits.length===10?'91'+waDigits:waDigits;
    const text=`Hi ${d.recipientName||''}, please find your certificate ${certNo} here: ${d.pdfUrl}`;
    window.open(`https://wa.me/${waPhone}?text=${encodeURIComponent(text)}`,'_blank');
  }).catch(()=>showToast('Failed to prepare WhatsApp message — check connection.','error'));
}

function sendCertificateEmailToBuyer(certNo, recipientEmail){
  certNo=String(certNo||'').trim();
  recipientEmail=String(recipientEmail||'').trim();
  if(!certNo){ showToast('Certificate number missing.','error'); return; }
  if(!recipientEmail){ showToast('No recipient email on file for this certificate.','error'); return; }
  showToast('Sending certificate email…');
  gasPostAMC('sendCertificateToBuyer',{certNo}).then(d=>{
    showToast(d.message||(d.success?'Certificate emailed.':'Email failed.'), d.success?'success':'error');
  }).catch(()=>showToast('Failed to send email — check connection.','error'));
}

// Admin-only on the backend, logged — see the comment above deleteInvoice.
function deleteCertificate(certNo){
  certNo=String(certNo||'').trim();
  if(!certNo){ showToast('Certificate number missing.','error'); return; }
  if(!confirm('Delete certificate '+certNo+'? This cannot be undone.')) return;
  gasPostAMC('deleteCertificate',{certNo}).then(d=>{
    if(d.success){
      showToast('Certificate deleted.','error');
      loadAndRenderCertificates();
    } else {
      showToast(d.message||'Delete failed.','error');
    }
  }).catch(()=>showToast('Delete failed — check connection.','error'));
}

function filterCertificates(val){
  const q=val.toLowerCase();
  renderCertificatesTable(liveCertificates.filter(c=>(c['Cert No']||'').toLowerCase().includes(q)||(c['Recipient Name']||'').toLowerCase().includes(q)||(c['Cert Type']||'').toLowerCase().includes(q)));
}

// ── DELETION LOG (read-only) — who deleted which Invoice/Challan/
// Quotation/Certificate and when. getDeletionLog is Admin-only on the
// backend; a non-Admin viewing this page gets the backend's rejection
// message rendered into the table body below, same pattern as every
// other Admin-only action in this app.
let liveDeletionLog=[];
async function loadAndRenderDeletionLog(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('deletionlog-body').innerHTML='<tr><td colspan="4" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getDeletionLog&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.success){
      document.getElementById('deletionlog-body').innerHTML=`<tr><td colspan="4" class="loading-row">${escapeHtml(data.message||'Could not load deletion log.')}</td></tr>`;
      return;
    }
    liveDeletionLog=data.log||[];
    renderDeletionLogTable(liveDeletionLog);
  }catch(e){
    document.getElementById('deletionlog-body').innerHTML='<tr><td colspan="4" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderDeletionLogTable(log){
  if(!log.length){
    document.getElementById('deletionlog-body').innerHTML='<tr><td colspan="4"><div class="empty-state" style="padding:30px;"><h3>No deletions yet</h3><p>Invoice, Challan, Quotation and Certificate deletions will be recorded here.</p></div></td></tr>';
    return;
  }
  document.getElementById('deletionlog-body').innerHTML=log.map(l=>`
    <tr>
      <td>${escapeHtml(l['Document Type'])||'-'}</td>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(l['Document No'])||'-'}</td>
      <td>${escapeHtml(l['Deleted By'])||'-'}</td>
      <td style="font-size:12px;color:var(--text3);">${escapeHtml(l['Timestamp'])||'-'}</td>
    </tr>`).join('');
}

function filterDeletionLog(val){
  const q=val.toLowerCase();
  renderDeletionLogTable(liveDeletionLog.filter(l=>(l['Document No']||'').toLowerCase().includes(q)||(l['Deleted By']||'').toLowerCase().includes(q)));
}

// ── MANAGE USERS (tenant's own Admin managing their own tenant's users) —
// listMyTenantUsers/addMyTenantUser/updateMyTenantUser/deleteMyTenantUser
// are all Admin-only on the backend; same no-frontend-role-hiding pattern
// as the Deletion Log above.
let liveMyTenantUsers=[];
async function loadAndRenderMyTenantUsers(){
  const token=sessionStorage.getItem('gme_token')||'';
  document.getElementById('manageusers-body').innerHTML='<tr><td colspan="6" class="loading-row">Loading…</td></tr>';
  try{
    const res=await fetch(`${googleScriptUrl}?action=listMyTenantUsers&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    if(!data.success){
      document.getElementById('manageusers-body').innerHTML=`<tr><td colspan="6" class="loading-row">${escapeHtml(data.message||'Could not load users.')}</td></tr>`;
      return;
    }
    liveMyTenantUsers=data.users||[];
    renderMyTenantUsersTable(liveMyTenantUsers);
  }catch(e){
    document.getElementById('manageusers-body').innerHTML='<tr><td colspan="6" class="loading-row">Failed to load. Check connection.</td></tr>';
  }
}

function renderMyTenantUsersTable(list){
  if(!list.length){
    document.getElementById('manageusers-body').innerHTML='<tr><td colspan="6"><div class="empty-state" style="padding:30px;"><h3>No users yet</h3><p>Add a user using the button above.</p></div></td></tr>';
    return;
  }
  document.getElementById('manageusers-body').innerHTML=list.map(u=>{
    const uname=escapeForInlineHandler(u['Username']);
    return `<tr>
      <td style="font-weight:600;color:var(--accent)">${escapeHtml(u['Username'])||'-'}</td>
      <td>${escapeHtml(u['Display Name'])||'-'}</td>
      <td>${escapeHtml(u['Role'])||'-'}</td>
      <td>${escapeHtml(u['Status'])||'-'}</td>
      <td style="font-size:12px;color:var(--text3);">${escapeHtml(u['Created Date'])||'-'}</td>
      <td style="white-space:nowrap;">
        <button class="btn" style="padding:4px 10px;font-size:12px;" onclick="openEditMyTenantUser('${uname}')">Edit</button>
        <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="deleteMyTenantUser('${uname}')">Delete</button>
      </td>
    </tr>`;
  }).join('');
}

function filterMyTenantUsers(val){
  const q=val.toLowerCase();
  renderMyTenantUsersTable(liveMyTenantUsers.filter(u=>(u['Username']||'').toLowerCase().includes(q)||(u['Display Name']||'').toLowerCase().includes(q)));
}

function openAddMyTenantUser(){
  document.getElementById('mtu-mode').value='add';
  document.getElementById('mtu-modal-title').textContent='Add User';
  const uEl=document.getElementById('mtu-username'); uEl.value=''; uEl.disabled=false;
  document.getElementById('mtu-display-name').value='';
  document.getElementById('mtu-role').value='Admin';
  document.getElementById('mtu-status').value='Active';
  document.getElementById('mtu-password').value='';
  document.getElementById('mtu-password-label').innerHTML='Password <span style="color:var(--danger);">*</span>';
  document.getElementById('mtu-password').placeholder='';
  openModal('mtu-modal');
}

function openEditMyTenantUser(username){
  const u=liveMyTenantUsers.find(x=>(x['Username']||'')===username);
  if(!u){showToast('User not found.','error');return;}
  document.getElementById('mtu-mode').value='edit';
  document.getElementById('mtu-modal-title').textContent='Edit User — '+username;
  const uEl=document.getElementById('mtu-username'); uEl.value=username; uEl.disabled=true;
  document.getElementById('mtu-display-name').value=u['Display Name']||'';
  document.getElementById('mtu-role').value=(u['Role']==='Staff')?'Biller':(u['Role']||'Admin');
  document.getElementById('mtu-status').value=u['Status']||'Active';
  document.getElementById('mtu-password').value='';
  document.getElementById('mtu-password-label').textContent='New Password (optional)';
  document.getElementById('mtu-password').placeholder='Leave blank to keep unchanged';
  openModal('mtu-modal');
}

function saveMyTenantUser(){
  const mode=document.getElementById('mtu-mode').value;
  const username=document.getElementById('mtu-username').value.trim();
  const displayName=document.getElementById('mtu-display-name').value.trim();
  const role=document.getElementById('mtu-role').value;
  const status=document.getElementById('mtu-status').value;
  const password=document.getElementById('mtu-password').value;
  if(!username){showToast('Username is required.','error');return;}

  const btn=document.getElementById('mtu-save-btn');
  btn.disabled=true; btn.textContent='Saving…';

  const done=(d)=>{
    btn.disabled=false; btn.textContent='Save';
    if(d.success){
      closeModal('mtu-modal');
      showToast('User saved.','success');
      loadAndRenderMyTenantUsers();
    } else {
      showToast(d.message||'Save failed.','error');
    }
  };
  const fail=()=>{ btn.disabled=false; btn.textContent='Save'; showToast('Save failed — check connection.','error'); };

  if(mode==='add'){
    if(!password){showToast('Password is required for a new user.','error');btn.disabled=false;btn.textContent='Save';return;}
    gasPostAMC('addMyTenantUser',{data:{username,password,displayName,role,status}}).then(done).catch(fail);
  } else {
    const data={displayName,role,status};
    if(password) data.newPassword=password;
    gasPostAMC('updateMyTenantUser',{username,data}).then(done).catch(fail);
  }
}

function deleteMyTenantUser(username){
  username=String(username||'').trim();
  if(!username){showToast('Username missing.','error');return;}
  if(!confirm('Delete user '+username+'? This cannot be undone.')) return;
  gasPostAMC('deleteMyTenantUser',{username}).then(d=>{
    if(d.success){
      showToast('User deleted.','success');
      loadAndRenderMyTenantUsers();
    } else {
      showToast(d.message||'Delete failed.','error');
    }
  }).catch(()=>showToast('Delete failed — check connection.','error'));
}

// ── PRINT CERTIFICATE ─────────────────────────────────────────────────────────
function handlePrintCertificate(){
  if(!certState.isSaved){showToast('Please save the certificate before printing!','error');return;}
  printCertificateHtml({
    certNo:document.getElementById('cert-no').value.trim(),
    certType:document.getElementById('cert-type').value,
    certFormat:certState.certFormat||'default', showSignStamp:certState.showSignStamp!==false, showGstin:certState.showGstin!==false,
    issueDate:document.getElementById('cert-issue-date').value,
    validUntil:document.getElementById('cert-valid-until').value,
    refNo:document.getElementById('cert-ref-no').value.trim(),
    site:document.getElementById('cert-site').value.trim(),
    items:certState.items.filter(i=>(i.desc||'').trim()),
    remarks:document.getElementById('cert-remarks').value.trim(),
    recipientName:certState.recipient.name,
    recipientAddress:certState.recipient.address,
    recipientPhone:certState.recipient.phone,
    recipientEmail:certState.recipient.email,
    recipientGstin:certState.recipient.gstin||''
  });
}

function handlePreviewCertificate(){
  printCertificateHtml({
    certNo:document.getElementById('cert-no').value.trim()||'PREVIEW',
    certType:document.getElementById('cert-type').value,
    certFormat:certState.certFormat||'default', showSignStamp:certState.showSignStamp!==false, showGstin:certState.showGstin!==false,
    issueDate:document.getElementById('cert-issue-date').value,
    validUntil:document.getElementById('cert-valid-until').value,
    refNo:document.getElementById('cert-ref-no').value.trim(),
    site:document.getElementById('cert-site').value.trim(),
    items:certState.items.filter(i=>(i.desc||'').trim()),
    remarks:document.getElementById('cert-remarks').value.trim(),
    recipientName:certState.recipient.name||'-',
    recipientAddress:certState.recipient.address,
    recipientPhone:certState.recipient.phone,
    recipientEmail:certState.recipient.email,
    recipientGstin:certState.recipient.gstin||''
  });
}

async function reprintCertificate(certNo){
  showToast('Loading certificate…');
  const token=sessionStorage.getItem('gme_token')||'';
  try{
    const res=await fetch(`${googleScriptUrl}?action=getCertificates&token=${encodeURIComponent(token)}`);
    const data=await res.json();
    if(data.sessionExpired){doLogout();return;}
    const c=(data.certificates||[]).find(x=>(x['Cert No']||'').toString().trim()===certNo.trim());
    if(!c){showToast('Certificate not found.','error');return;}
    let items=[];
    try{items=JSON.parse(c['Items (JSON)']||'[]');}catch(e){items=[];}
    printCertificateHtml({
      certNo:c['Cert No'],certType:c['Cert Type']||'',
      certFormat:c['Certificate Format']||'default', showSignStamp:c['Show Sign Stamp']!=='No', showGstin:c['Show GSTIN']!=='No',
      issueDate:c['Issue Date'],validUntil:c['Valid Until']||'',
      refNo:c['Ref No']||'',site:c['Site']||'',
      items:items,remarks:c['Remarks']||'',
      recipientName:c['Recipient Name']||'',recipientAddress:c['Recipient Address']||'',
      recipientPhone:c['Recipient Phone']||'',recipientEmail:c['Recipient Email']||'',
      recipientGstin:c['Recipient GSTIN']||''
    });
  }catch(e){showToast('Failed to load certificate for print.','error');}
}

// ── CERTIFICATE PRINT ENGINE (A4 Portrait) ────────────────────────────────────
// Dispatches to whichever template the certificate was saved with —
// certFormat rides on `data` from every one of printCertificateHtml's
// callers (handlePrintCertificate/handlePreviewCertificate/
// reprintCertificate). Mirrors the backend's buildCertificateHtml
// dispatcher in backend/src/lib/certificateHtml.js — must stay in sync.
function printCertificateHtml(data){
  const htmlContent = data.certFormat==='horizon' ? buildHorizonCertHtml(data)
    : data.certFormat==='modern' ? buildModernCertHtml(data)
    : buildDefaultCertHtml(data);

  const old=document.getElementById('_print_frame_cert');if(old)old.parentNode.removeChild(old);
  const iframe=document.createElement('iframe');
  iframe.id='_print_frame_cert';
  iframe.style.cssText='position:fixed;top:-9999px;left:-9999px;width:210mm;height:297mm;border:none;';
  // Signature/Stamp are Drive-hosted URLs needing an actual network fetch,
  // unlike the rest of this self-contained document — a fixed delay isn't
  // enough on a slower connection, so wait for every image to actually
  // finish loading (same fix as the invoice/quotation print path).
  document.body.appendChild(iframe);
  const iDoc=iframe.contentDocument||iframe.contentWindow.document;
  // document.write()/close() run synchronously — the DOM (incl. every <img>
  // tag) already exists the instant close() returns, so there's no need to
  // wait for an onload event at all. That's deliberate: appendChild() fires
  // its OWN "load" for the initial blank frame, and depending on timing
  // the write can fire a second one — an onload handler here runs twice,
  // printing once too early (blank/no stamp-signature) and once correctly,
  // which is exactly the double-print-dialog bug this replaces.
  iDoc.open();iDoc.write(htmlContent);iDoc.close();
  const iWin=iframe.contentWindow;
  LedgerPrint.waitForImagesToLoad(iWin.document, 4000).then(()=>{ iWin.focus(); iWin.print(); });
}

function buildDefaultCertHtml(data){
  const _showSignStamp = typeof data.showSignStamp==='boolean' ? data.showSignStamp : COMPANY.showSignStamp!==false;
  const _stamp = _showSignStamp ? (COMPANY.stamp||'') : '';
  const _signature = _showSignStamp ? (COMPANY.signature||'') : '';
  const _gstin = data.showGstin!==false ? (COMPANY.gstin||'') : '';
  const fmtD=fmtDMY(data.issueDate);
  const fmtV=data.validUntil?fmtDMY(data.validUntil):null;

  // Signature layered directly over the stamp (both centered on the same
  // point) so they blend into one mark, same treatment as the invoice's
  // Authorised Signatory block — only when BOTH are present; with just one
  // of the two, it falls back to showing that one on its own (signature
  // above the line, or the stamp stays in its separate seal circle below).
  const sigStampHtml = (_stamp && _signature)
    // max-width widened from 16mm to 28mm — matches the backend
    // certificateHtml.js port exactly (must stay in sync); only width
    // changed, max-height stays at 16mm.
    ? `<div style="position:relative;width:40mm;height:16mm;margin:0 auto;">
         <img src="${_stamp}" style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);max-height:16mm;max-width:28mm;">
         <img src="${_signature}" style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);max-height:12mm;max-width:40mm;">
       </div>`
    : (_signature ? `<img src="${_signature}" style="max-height:12mm;max-width:40mm;display:block;margin:0 auto;">` : '');
  const showSeparateSeal = !(_stamp && _signature); // merged above once both exist — no need to show the stamp twice

  // Remarks column is optional — only shown at all if at least one item
  // actually has something in it; otherwise dropped entirely (not just left
  // blank) and the other columns widen to fill the space.
  const certItems=(data.items&&data.items.length?data.items:[]);
  const hasItemRemarks=certItems.some(it=>(it.remarks||'').toString().trim());

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=UnifrakturMaguntia&display=swap" rel="stylesheet">
<style>
@page{size:A4 portrait;margin:0;}
html,body{margin:0;padding:0;width:210mm;height:297mm;overflow:hidden;}
body{font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#000;background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact;}
.pc{width:210mm;height:297mm;margin:0 auto;background:#fff;display:flex;flex-direction:column;padding:10mm 12mm;box-sizing:border-box;}
.cert-border{border:3px solid #B71C1C;border-radius:4px;flex:1;display:flex;flex-direction:column;padding:8mm 10mm;position:relative;}
.cert-border::before{content:'';position:absolute;inset:4px;border:1px solid #E57373;border-radius:2px;pointer-events:none;}
.cert-header{display:flex;align-items:center;gap:4mm;border-bottom:2px solid #B71C1C;padding-bottom:6mm;margin-bottom:6mm;}
.cert-header-logo{flex:0 0 24mm;width:24mm;display:flex;align-items:center;justify-content:center;}
.cert-header-logo img{max-width:24mm;max-height:20mm;object-fit:contain;}
.cert-header-text{flex:1;text-align:center;}
.cert-company{font-size:30px;font-weight:bold;text-transform:uppercase;letter-spacing:1px;color:#2A2660;}
.cert-company-sub{font-size:9px;color:#8B5A2B;margin-top:2px;}
.cert-title{font-family:'UnifrakturMaguntia',"Old English Text MT","Blackletter",serif;font-size:50px;font-weight:700;text-transform:none;letter-spacing:2px;color:#000;margin:5mm 0 2mm;}
.cert-type{font-size:12px;color:#555;letter-spacing:1px;text-transform:uppercase;}
.cert-body{flex:1;}
.cert-no-block{text-align:center;margin-bottom:5mm;}
.cert-no-label{font-size:9px;color:#777;text-transform:uppercase;letter-spacing:0.6px;}
.cert-no-value{font-size:16px;font-weight:bold;color:#2A2660;letter-spacing:0.5px;margin-top:1mm;}
.cert-items-table{width:100%;border-collapse:collapse;margin:5mm 0;font-size:10px;}
.cert-items-table th{background:#f5f5fb;border:1px solid #ddd;padding:2mm 3mm;text-align:left;color:#2A2660;text-transform:uppercase;font-size:9px;letter-spacing:0.3px;}
.cert-items-table td{border:1px solid #ddd;padding:2mm 3mm;color:#222;vertical-align:top;}
.cert-issued-to{text-align:center;margin:5mm 0;}
.cert-issued-label{font-size:10px;color:#777;text-transform:uppercase;letter-spacing:0.5px;}
.cert-recipient{font-size:26px;font-weight:bold;color:#2A2660;margin:2mm 0;text-transform:uppercase;}
.cert-recipient-addr{font-size:14px;color:#444;}
.cert-meta{display:flex;justify-content:space-between;margin:4mm 0;font-size:10px;}
.cert-meta-item{text-align:center;}
.cert-meta-label{color:#777;text-transform:uppercase;letter-spacing:0.4px;font-size:9px;}
.cert-meta-value{font-weight:bold;color:#2A2660;margin-top:1mm;}
.cert-remarks{font-size:9px;color:#555;margin-top:3mm;font-style:italic;border-top:1px dashed #ccc;padding-top:3mm;}
.cert-footer{border-top:2px solid #B71C1C;padding-top:5mm;margin-top:auto;display:flex;justify-content:space-between;align-items:flex-end;}
.cert-sign{text-align:center;}
.cert-sign-line{width:45mm;border-top:1px solid #000;margin:0 auto 1mm;}
.cert-sign-label{font-size:9px;text-transform:uppercase;letter-spacing:0.5px;color:#555;}
.cert-seal{width:22mm;height:22mm;border:2px solid #2A2660;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:8px;font-weight:bold;text-align:center;color:#2A2660;text-transform:uppercase;letter-spacing:0.5px;}
</style></head><body>
<div class="pc">
<div class="cert-border" style="${COMPANY.watermark ? `background-image:url('${COMPANY.watermark}');background-repeat:no-repeat;background-position:center center;background-size:65% auto;` : ''}">

  <div class="cert-header">
    ${COMPANY.logo?`<div class="cert-header-logo"><img src="${COMPANY.logo}"></div>`:''}
    <div class="cert-header-text">
      <div class="cert-company">${escapeHtml(COMPANY.name)}</div>
      <div class="cert-company-sub">${escapeHtml(COMPANY.address)}</div>
      <div class="cert-company-sub">Ph: ${escapeHtml(COMPANY.phone)}${_gstin?' &nbsp;|&nbsp; GSTIN: '+escapeHtml(_gstin):''}</div>
      <div class="cert-title" style="font-family:'UnifrakturMaguntia',serif;">Certificate</div>
      <div class="cert-type">${escapeHtml(data.certType||'Refilling')}</div>
    </div>
    ${COMPANY.logo?`<div class="cert-header-logo" style="visibility:hidden;"></div>`:''}
  </div>

  <div class="cert-body">
    <div class="cert-no-block">
      <div class="cert-no-label">Certificate No.</div>
      <div class="cert-no-value">${escapeHtml(data.certNo)||'-'}</div>
    </div>

    <div class="cert-issued-to">
      <div class="cert-issued-label">This is to certify that</div>
      <div class="cert-recipient">${escapeHtml(data.recipientName)||'-'}</div>
      ${data.recipientAddress?`<div class="cert-recipient-addr">${escapeHtml(data.recipientAddress)}</div>`:''}
      ${data.recipientGstin?`<div class="cert-recipient-addr" style="margin-top:1mm;font-family:monospace;">GSTIN: <strong>${escapeHtml(data.recipientGstin)}</strong></div>`:''}
      ${data.recipientPhone||data.recipientEmail?`<div class="cert-recipient-addr" style="margin-top:1mm;">${data.recipientPhone?'Ph: '+escapeHtml(data.recipientPhone):''}${data.recipientPhone&&data.recipientEmail?' &nbsp;|&nbsp; ':''}${data.recipientEmail?escapeHtml(data.recipientEmail):''}</div>`:''}
    </div>

    <table class="cert-items-table">
      <thead><tr>${hasItemRemarks
        ?`<th style="width:46%;">Description of Work / Item</th><th style="width:12%;">Qty</th><th style="width:12%;">Unit</th><th style="width:30%;">Remarks</th>`
        :`<th style="width:66%;">Description of Work / Item</th><th style="width:17%;">Qty</th><th style="width:17%;">Unit</th>`
      }</tr></thead>
      <tbody>
        ${certItems.map(it=>`<tr><td>${escapeHtml(it.desc||'').replace(/\n/g,'<br/>')}</td><td style="text-align:center;">${escapeHtml(it.qty||'')}</td><td style="text-align:center;">${escapeHtml(it.unit||'')}</td>${hasItemRemarks?`<td>${escapeHtml(it.remarks||'').replace(/\n/g,'<br/>')}</td>`:''}</tr>`).join('')||`<tr><td colspan="${hasItemRemarks?4:3}" style="text-align:center;color:#999;">No items specified</td></tr>`}
      </tbody>
    </table>

    <div class="cert-meta">
      <div class="cert-meta-item"><div class="cert-meta-label">Issue Date</div><div class="cert-meta-value">${fmtD}</div></div>
      ${fmtV?`<div class="cert-meta-item"><div class="cert-meta-label">Valid Until</div><div class="cert-meta-value">${fmtV}</div></div>`:''}
      ${data.refNo?`<div class="cert-meta-item"><div class="cert-meta-label">Ref. No.</div><div class="cert-meta-value">${escapeHtml(data.refNo)}</div></div>`:''}
      ${data.site?`<div class="cert-meta-item"><div class="cert-meta-label">Site / Location</div><div class="cert-meta-value">${escapeHtml(data.site)}</div></div>`:''}
    </div>

    ${data.remarks?`<div class="cert-remarks"><strong>Remarks:</strong> ${escapeHtml(data.remarks)}</div>`:''}
  </div>

  <div class="cert-footer">
    <div class="cert-sign">
      ${sigStampHtml}
      <div class="cert-sign-line"></div>
      <div class="cert-sign-label">Authorised Signatory</div>
      <div style="font-size:9px;color:#555;margin-top:1mm;">${escapeHtml(COMPANY.name)}</div>
    </div>
    ${showSeparateSeal?`<div class="cert-seal" style="${_stamp?'border:none;':''}">${_stamp?`<img src="${_stamp}" style="width:100%;height:100%;object-fit:contain;">`:'Company<br/>Seal'}</div>`:''}
    <div style="text-align:right;font-size:9px;color:#555;">
      <div>This is a computer-generated certificate.</div>
      <div style="margin-top:1mm;">Subject to Maharashtra Jurisdiction.</div>
    </div>
  </div>

</div>
</div>
</body></html>`;
}

// "Horizon Style" — a second, visually distinct certificate print template
// (red/black diagonal corner accents, black footer bar, a fire-extinguisher-
// specific item table: Year of Mfg / Refilling Due Date / Sr No). Mirrors
// backend/src/lib/certificateHtml.js's buildCertificateHtmlHorizon — must
// stay in sync. Reuses the exact same COMPANY.logo/signature/stamp/
// watermark fields as buildDefaultCertHtml above; visually inspired by a
// tenant-supplied sample PDF, not a pixel-perfect trace of it.
function buildHorizonCertHtml(data){
  const _showSignStamp = typeof data.showSignStamp==='boolean' ? data.showSignStamp : COMPANY.showSignStamp!==false;
  const _stamp = _showSignStamp ? (COMPANY.stamp||'') : '';
  const _signature = _showSignStamp ? (COMPANY.signature||'') : '';
  const fmtD=fmtDMY(data.issueDate);

  const sigStampHtml = (_stamp && _signature)
    ? `<div style="margin:0 auto 1mm;">
         <img src="${_stamp}" style="max-height:16mm;max-width:28mm;vertical-align:middle;">
         <img src="${_signature}" style="max-height:12mm;max-width:34mm;vertical-align:middle;margin-left:-12mm;">
       </div>`
    : (_signature ? `<img src="${_signature}" style="max-height:12mm;max-width:40mm;display:block;margin:0 auto;">` : '');

  const certItems=(data.items&&data.items.length?data.items:[]);
  const itemsHtml = certItems.length
    ? certItems.map((it,idx)=>`<tr>
        <td style="text-align:center;">${idx+1}</td>
        <td>${escapeHtml(it.desc||'').replace(/\n/g,'<br/>')}</td>
        <td style="text-align:center;">${escapeHtml(it.yearOfMfg||'')}</td>
        <td style="text-align:center;">${escapeHtml(it.qty||'')}</td>
        <td style="text-align:center;">${it.refillingDueDate?fmtDMY(it.refillingDueDate):''}</td>
        <td style="text-align:center;">${escapeHtml(it.srNo||'')}</td>
      </tr>`).join('')
    : `<tr><td colspan="6" style="text-align:center;color:#999;">No items specified</td></tr>`;

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;900&family=UnifrakturMaguntia&display=swap" rel="stylesheet">
<style>
@page{size:A4 portrait;margin:0;}
html,body{margin:0;padding:0;width:210mm;height:297mm;overflow:hidden;}
body{font-family:Arial,Helvetica,sans-serif;font-size:11px;color:#000;background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact;}
.hz-page{width:210mm;height:297mm;margin:0 auto;background:#fff;display:flex;flex-direction:column;box-sizing:border-box;border:5px solid #E2231A;position:relative;overflow:hidden;}
.hz-corner{position:absolute;top:-5px;right:-5px;width:60mm;height:32mm;}
.hz-corner-black{position:absolute;top:0;left:0;width:100%;height:100%;background:#141414;clip-path:polygon(100% 0,100% 100%,0 0);}
.hz-corner-ribbon{position:absolute;left:-12.5mm;top:12mm;width:85mm;height:8mm;background:#E2231A;clip-path:polygon(0% 50%,18% 0%,100% 0%,100% 100%,18% 100%);transform:rotate(28.1deg);transform-origin:center;}
.hz-body{flex:1;display:flex;flex-direction:column;padding:10mm 12mm 6mm;box-sizing:border-box;position:relative;}
.hz-header{display:flex;align-items:center;gap:4mm;margin-bottom:4mm;}
.hz-logo{flex:0 0 22mm;width:22mm;display:flex;align-items:center;justify-content:center;}
.hz-logo img{max-width:22mm;max-height:20mm;object-fit:contain;}
.hz-company-name{font-family:'Playfair Display',Georgia,serif;font-size:28px;font-weight:900;letter-spacing:0.3px;color:#1f4d2c;line-height:1.15;-webkit-text-stroke:0.4px #1f4d2c;}
.hz-tagline{font-size:9px;font-weight:bold;letter-spacing:2px;text-transform:uppercase;color:#E2231A;margin-top:2mm;}
.hz-title-row{display:flex;justify-content:space-between;align-items:flex-start;margin:5mm 0 4mm;}
.hz-title{font-family:'UnifrakturMaguntia',"Old English Text MT","Blackletter",serif;font-size:50px;font-weight:700;text-decoration:underline;letter-spacing:2px;color:#111;}
.hz-report-no{font-size:10px;color:#333;margin-top:1mm;}
.hz-date{font-size:12px;font-weight:bold;color:#111;white-space:nowrap;}
.hz-client{font-size:26px;font-weight:900;color:#111;margin-bottom:2mm;text-transform:uppercase;-webkit-text-stroke:0.3px #111;}
.hz-address{font-size:14px;font-weight:bold;color:#222;line-height:1.6;margin-bottom:5mm;}
.hz-warranty{font-size:11px;font-weight:bold;color:#111;text-align:center;line-height:1.6;margin-bottom:5mm;}
.hz-items{width:100%;border-collapse:collapse;font-size:10px;margin-bottom:4mm;}
.hz-items th{border:1px solid #111;padding:2mm;background:#fceceb;color:#111;font-size:9px;text-transform:uppercase;}
.hz-items td{border:1px solid #111;padding:2mm;color:#111;}
.hz-supplied{font-size:10px;color:#111;margin-bottom:10mm;}
.hz-sign-row{display:flex;justify-content:flex-end;margin-top:auto;}
.hz-sign{text-align:center;}
.hz-sign-for{font-size:11px;font-weight:bold;color:#111;margin-bottom:2mm;}
.hz-sign-label{font-size:10px;font-weight:bold;color:#111;margin-top:1mm;letter-spacing:0.5px;}
.hz-footer{background:#141414;color:#fff;padding:4mm 12mm;position:relative;overflow:hidden;font-size:10px;line-height:1.7;}
.hz-footer-accent{position:absolute;top:0;right:0;width:45mm;height:100%;background:#E2231A;clip-path:polygon(100% 0,100% 100%,35% 100%);}
.hz-footer-inner{position:relative;z-index:1;}
</style></head><body>
<div class="hz-page">
  <div class="hz-corner"><div class="hz-corner-black"></div><div class="hz-corner-ribbon"></div></div>
  <div class="hz-body" style="${COMPANY.watermark?`background-image:url('${COMPANY.watermark}');background-repeat:no-repeat;background-position:center 55%;background-size:60% auto;`:''}">

    <div class="hz-header">
      ${COMPANY.logo?`<div class="hz-logo"><img src="${COMPANY.logo}"></div>`:''}
      <div>
        <div class="hz-company-name">${escapeHtml(COMPANY.name)}</div>
        ${COMPANY.tagline?`<div class="hz-tagline">${escapeHtml(COMPANY.tagline)}</div>`:''}
      </div>
    </div>

    <div class="hz-title-row">
      <div>
        <div class="hz-title" style="font-family:'UnifrakturMaguntia',serif;">Certificate</div>
        <div class="hz-report-no">Report No. ${escapeHtml(data.certNo)||'-'}</div>
      </div>
      <div class="hz-date">DATE:- ${fmtD}</div>
    </div>

    <div class="hz-client">Client Name: ${escapeHtml(data.recipientName)||'-'}</div>
    ${data.recipientAddress?`<div class="hz-address">Address: ${escapeHtml(data.recipientAddress).replace(/\n/g,'<br/>')}</div>`:''}

    <div class="hz-warranty">This is certified that the under-noted fire extinguisher(s) have been supplied by us and are warranted for a period of One year from the date of sale.</div>

    <table class="hz-items">
      <thead><tr>
        <th style="width:8%;">Sr No.</th><th style="width:32%;">Description</th>
        <th style="width:16%;">Year of Manufacturing</th><th style="width:10%;">Qty</th>
        <th style="width:18%;">Refilling Due Date</th><th style="width:16%;">Sr.No.</th>
      </tr></thead>
      <tbody>${itemsHtml}</tbody>
    </table>

    <div class="hz-supplied">The above said fire extinguisher have been supplied to the client on <strong>Dated: ${fmtD}</strong></div>

    <div class="hz-sign-row"><div class="hz-sign">
      <div class="hz-sign-for">FOR : ${escapeHtml(COMPANY.name)}</div>
      ${sigStampHtml}
      <div class="hz-sign-label">Authorised Signature</div>
    </div></div>
  </div>

  <div class="hz-footer"><div class="hz-footer-accent"></div><div class="hz-footer-inner">
    ${COMPANY.address?`<div>Add. ${escapeHtml(COMPANY.address)}</div>`:''}
    <div>${COMPANY.phone?'Contact No. '+escapeHtml(COMPANY.phone)+' ':''}${COMPANY.email?'&nbsp;|&nbsp; E-mail: '+escapeHtml(COMPANY.email):''}</div>
  </div></div>
</div>
</body></html>`;
}

// "Modern" certificate format — clean sans-serif, single indigo accent, thin
// soft border. Own markup/CSS, same pattern as Horizon Style above. Must
// stay in sync with backend/src/lib/certificateHtml.js's
// buildCertificateHtmlModern.
function buildModernCertHtml(data){
  const _showSignStamp = typeof data.showSignStamp==='boolean' ? data.showSignStamp : COMPANY.showSignStamp!==false;
  const _stamp = _showSignStamp ? (COMPANY.stamp||'') : '';
  const _signature = _showSignStamp ? (COMPANY.signature||'') : '';
  const _gstin = data.showGstin!==false ? (COMPANY.gstin||'') : '';
  const ACCENT='#4338CA', ACCENT_TINT='#EEF2FF', LINE='#E5E7EB', TEXT='#1F2937', MUTED='#6B7280';
  const fmtD=fmtDMY(data.issueDate);
  const fmtV=data.validUntil?fmtDMY(data.validUntil):null;

  const sigStampHtml = (_stamp && _signature)
    ? `<div style="margin:0 auto 1mm;">
         <img src="${_stamp}" style="max-height:16mm;max-width:28mm;vertical-align:middle;">
         <img src="${_signature}" style="max-height:12mm;max-width:34mm;vertical-align:middle;margin-left:-12mm;">
       </div>`
    : (_signature ? `<img src="${_signature}" style="max-height:12mm;max-width:40mm;display:block;margin:0 auto;">` : '');

  const items=(data.items&&data.items.length?data.items:[]);
  const hasItemRemarks=items.some(it=>(it.remarks||'').toString().trim());
  const itemsHtml = items.length
    ? items.map(it=>`<tr><td>${escapeHtml(it.desc||'').replace(/\n/g,'<br/>')}</td>` +
        `<td style="text-align:center;">${escapeHtml(it.qty||'')}</td>` +
        `<td style="text-align:center;">${escapeHtml(it.unit||'')}</td>` +
        (hasItemRemarks?`<td>${escapeHtml(it.remarks||'').replace(/\n/g,'<br/>')}</td>`:'') + '</tr>').join('')
    : `<tr><td colspan="${hasItemRemarks?4:3}" style="text-align:center;color:${MUTED};">No items specified</td></tr>`;

  const chips=[
    {l:'Issue Date',v:fmtD},
    fmtV?{l:'Valid Until',v:fmtV}:null,
    data.refNo?{l:'Ref. No.',v:escapeHtml(data.refNo)}:null,
    data.site?{l:'Site / Location',v:escapeHtml(data.site)}:null
  ].filter(Boolean).map(c=>`<div class="mc-chip"><div class="mc-chip-l">${c.l}</div><div class="mc-chip-v">${c.v}</div></div>`).join('');

  return `<!DOCTYPE html><html><head><meta charset="UTF-8">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=UnifrakturMaguntia&display=swap" rel="stylesheet">
<style>
@page{size:A4 portrait;margin:0;}
html,body{margin:0;padding:0;width:210mm;height:297mm;overflow:hidden;}
body{font-family:'Inter',Arial,Helvetica,sans-serif;font-size:11px;color:${TEXT};background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact;}
.mc-page{width:210mm;height:297mm;margin:0 auto;background:#fff;display:flex;flex-direction:column;padding:14mm 16mm;box-sizing:border-box;border:.4mm solid ${LINE};}
.mc-header{display:flex;align-items:center;justify-content:space-between;gap:6mm;border-bottom:.3mm solid ${LINE};padding-bottom:6mm;margin-bottom:6mm;}
.mc-brand{display:flex;align-items:center;gap:4mm;}
.mc-logo{flex:0 0 20mm;width:20mm;display:flex;align-items:center;justify-content:center;}
.mc-logo img{max-width:20mm;max-height:16mm;object-fit:contain;}
.mc-company{font-size:18px;font-weight:800;color:${TEXT};}
.mc-company-sub{font-size:9px;color:${MUTED};margin-top:1mm;}
.mc-badge{text-align:right;}
.mc-badge-title{font-family:'UnifrakturMaguntia',"Old English Text MT","Blackletter",serif;font-weight:700;display:inline-block;background:${ACCENT};color:#fff;font-size:32px;letter-spacing:1.5px;text-transform:none;padding:2mm 5mm;border-radius:8mm;}
.mc-badge-no{font-size:9px;color:${MUTED};margin-top:2mm;}
.mc-body{flex:1;}
.mc-issued{text-align:center;margin:6mm 0;}
.mc-issued-label{font-size:9px;color:${MUTED};text-transform:uppercase;letter-spacing:1px;}
.mc-recipient{font-size:26px;font-weight:800;color:${ACCENT};margin:2mm 0;}
.mc-recipient-addr{font-size:14px;color:${MUTED};}
.mc-chips{display:flex;justify-content:center;gap:4mm;flex-wrap:wrap;margin:5mm 0;}
.mc-chip{background:${ACCENT_TINT};border-radius:2mm;padding:2mm 4mm;text-align:center;min-width:28mm;}
.mc-chip-l{font-size:7.5px;color:${ACCENT};text-transform:uppercase;letter-spacing:.5px;}
.mc-chip-v{font-size:10px;font-weight:700;color:${TEXT};margin-top:.6mm;}
.mc-items{width:100%;border-collapse:collapse;margin:5mm 0;font-size:10px;}
.mc-items th{border-bottom:.4mm solid ${ACCENT};padding:2mm 3mm;text-align:left;color:${ACCENT};text-transform:uppercase;font-size:9px;letter-spacing:0.3px;}
.mc-items td{border-bottom:.15mm solid ${LINE};padding:2mm 3mm;color:${TEXT};vertical-align:top;}
.mc-remarks{font-size:9px;color:${MUTED};margin-top:3mm;border-top:.2mm dashed ${LINE};padding-top:3mm;}
.mc-footer{border-top:.3mm solid ${LINE};padding-top:5mm;margin-top:auto;display:flex;justify-content:space-between;align-items:flex-end;}
.mc-sign{text-align:center;}
.mc-sign-line{width:45mm;border-top:.3mm solid ${TEXT};margin:0 auto 1mm;}
.mc-sign-label{font-size:9px;text-transform:uppercase;letter-spacing:0.5px;color:${MUTED};}
.mc-seal{width:22mm;height:22mm;border:.4mm solid ${ACCENT};border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:8px;font-weight:700;text-align:center;color:${ACCENT};text-transform:uppercase;letter-spacing:0.5px;}
</style></head><body>
<div class="mc-page"${COMPANY.watermark?` style="background-image:url('${COMPANY.watermark}');background-repeat:no-repeat;background-position:center center;background-size:60% auto;"`:''}>
  <div class="mc-header">
    <div class="mc-brand">
      ${COMPANY.logo?`<div class="mc-logo"><img src="${COMPANY.logo}"></div>`:''}
      <div><div class="mc-company">${escapeHtml(COMPANY.name||'')}</div>
        <div class="mc-company-sub">${escapeHtml(COMPANY.address||'')}</div>
        <div class="mc-company-sub">Ph: ${escapeHtml(COMPANY.phone||'')}${_gstin?' &nbsp;|&nbsp; GSTIN: '+escapeHtml(_gstin):''}</div>
      </div>
    </div>
    <div class="mc-badge"><div class="mc-badge-title" style="font-family:'UnifrakturMaguntia',serif;">Certificate</div>
      <div class="mc-badge-no">No. ${escapeHtml(data.certNo||'-')} &middot; ${escapeHtml(data.certType||'Refilling')}</div>
    </div>
  </div>
  <div class="mc-body">
    <div class="mc-issued">
      <div class="mc-issued-label">This is to certify that</div>
      <div class="mc-recipient">${escapeHtml(data.recipientName||'-')}</div>
      ${data.recipientAddress?`<div class="mc-recipient-addr">${escapeHtml(data.recipientAddress)}</div>`:''}
    </div>
    <div class="mc-chips">${chips}</div>
    ${hasItemRemarks
      ? `<table class="mc-items"><thead><tr>
          <th style="width:46%;">Description of Work / Item</th><th style="width:12%;">Qty</th>
          <th style="width:12%;">Unit</th><th style="width:30%;">Remarks</th>
        </tr></thead><tbody>${itemsHtml}</tbody></table>`
      : `<table class="mc-items"><thead><tr>
          <th style="width:66%;">Description of Work / Item</th><th style="width:17%;">Qty</th>
          <th style="width:17%;">Unit</th>
        </tr></thead><tbody>${itemsHtml}</tbody></table>`}
    ${data.remarks?`<div class="mc-remarks"><strong>Remarks:</strong> ${escapeHtml(data.remarks)}</div>`:''}
  </div>
  <div class="mc-footer">
    <div class="mc-sign">${sigStampHtml}
      <div class="mc-sign-line"></div>
      <div class="mc-sign-label">Authorised Signatory</div>
      <div style="font-size:9px;color:${MUTED};margin-top:1mm;">${escapeHtml(COMPANY.name||'')}</div>
    </div>
    ${!(_stamp && _signature)?`<div class="mc-seal">${_stamp?`<img src="${_stamp}" style="width:100%;height:100%;object-fit:contain;border-radius:50%;">`:'Company<br/>Seal'}</div>`:''}
    <div style="text-align:right;font-size:9px;color:${MUTED};">
      <div>This is a computer-generated certificate.</div>
    </div>
  </div>
</div>
</body></html>`;
}


/* ══════════════════════════════════════════════════════════════════════════
   LOGIN BACKGROUND — geodesic orb, pointer parallax, and the wiring that
   makes the scene react to the form.

   This module never touches doLogin(), toggleLoginPwd(), showApp() or
   doLogout(). It attaches its own listeners alongside the existing inline
   handlers, so the authentication path is byte-for-byte what it was.

   It also stops itself. The orb's animation frame is cancelled the moment
   #login-overlay gains the .hidden class, so no canvas loop keeps running
   behind the application after sign-in.
   ══════════════════════════════════════════════════════════════════════════ */
(function loginScene() {
  var overlay = document.getElementById('login-overlay');
  var canvas = document.getElementById('lg-orb');
  if (!overlay || !canvas) return;

  var reduced = matchMedia('(prefers-reduced-motion: reduce)');
  var fine = matchMedia('(hover: hover) and (pointer: fine)');

  /* ---------------------------------------------------------------- 1. orb
     An icosahedron subdivided once: 42 vertices, 120 edges, plus three
     orbit rings and a dust field. Rendered on a 2D canvas, no dependencies. */
  var Orb = (function () {
    var ctx = canvas.getContext('2d', { alpha: true });
    var W = 0, H = 0, dpr = 1, R = 150, glow = null;
    var small = function () { return innerWidth < 700; };
    var BASE_SPIN = 0.0018;

    var t = (1 + Math.sqrt(5)) / 2;
    var verts = [[-1,t,0],[1,t,0],[-1,-t,0],[1,-t,0],[0,-1,t],[0,1,t],
                 [0,-1,-t],[0,1,-t],[t,0,-1],[t,0,1],[-t,0,-1],[-t,0,1]];
    var faces = [[0,11,5],[0,5,1],[0,1,7],[0,7,10],[0,10,11],[1,5,9],[5,11,4],
                 [11,10,2],[10,7,6],[7,1,8],[3,9,4],[3,4,2],[3,2,6],[3,6,8],
                 [3,8,9],[4,9,5],[2,4,11],[6,2,10],[8,6,7],[9,8,1]];
    var mc = {};
    function mid(a, b) {
      var k = Math.min(a, b) + ':' + Math.max(a, b);
      if (mc[k] != null) return mc[k];
      var p = [(verts[a][0]+verts[b][0])/2, (verts[a][1]+verts[b][1])/2, (verts[a][2]+verts[b][2])/2];
      verts.push(p); mc[k] = verts.length - 1; return mc[k];
    }
    var subdivided = [];
    faces.forEach(function (f) {
      var a = mid(f[0], f[1]), b = mid(f[1], f[2]), c = mid(f[2], f[0]);
      subdivided.push([f[0],a,c], [f[1],b,a], [f[2],c,b], [a,b,c]);
    });
    verts = verts.map(function (p) {
      var m = Math.hypot(p[0], p[1], p[2]) || 1;
      return [p[0]/m, p[1]/m, p[2]/m];
    });
    var seen = {}, edges = [];
    subdivided.forEach(function (f) {
      [[f[0],f[1]],[f[1],f[2]],[f[2],f[0]]].forEach(function (e) {
        var k = Math.min(e[0],e[1]) + ':' + Math.max(e[0],e[1]);
        if (!seen[k]) { seen[k] = 1; edges.push([e[0], e[1]]); }
      });
    });

    var rings = [
      { tilt: 0.34, yaw: 0.0, r: 1.42 },
      { tilt: -0.72, yaw: 1.1, r: 1.66 },
      { tilt: 1.15, yaw: 2.3, r: 1.28 }
    ];
    var seed = 90210;
    function rnd() { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; }
    var dust = [];
    function seedDust() {
      dust = [];
      var n = small() ? 34 : 78;
      for (var i = 0; i < n; i++) {
        var a = rnd() * Math.PI * 2, z = rnd() * 2 - 1, r = 1.9 + rnd() * 1.5;
        dust.push([Math.cos(a) * Math.sqrt(1 - z * z) * r, z * r, Math.sin(a) * Math.sqrt(1 - z * z) * r]);
      }
    }

    var cam = { yaw: 0.4, pitch: -0.22, spin: BASE_SPIN, aimX: 0, aimY: 0,
                scale: 1, tScale: 1, gain: 1, tGain: 1, surge: 0, flash: 0 };
    var dragging = false, lastX = 0, raf = null, pulses = [];

    function resize() {
      dpr = Math.min(devicePixelRatio || 1, 2);
      W = overlay.clientWidth; H = overlay.clientHeight;
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      canvas.style.width = W + 'px'; canvas.style.height = H + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      R = Math.min(W, H) * (small() ? 0.30 : 0.24);
      glow = ctx.createRadialGradient(0, 0, 0, 0, 0, R * 2.6);
      glow.addColorStop(0, 'rgba(108,99,255,0.16)');
      glow.addColorStop(0.5, 'rgba(0,217,255,0.07)');
      glow.addColorStop(1, 'rgba(0,0,0,0)');
      seedDust();
    }
    addEventListener('resize', resize);

    canvas.addEventListener('pointerdown', function (e) {
      dragging = true; lastX = e.clientX; canvas.classList.add('is-drag'); start();
    });
    canvas.addEventListener('pointermove', function (e) {
      if (!dragging) return;
      cam.yaw += (e.clientX - lastX) * 0.006; lastX = e.clientX; start();
    }, { passive: true });
    function stopDrag() { dragging = false; canvas.classList.remove('is-drag'); }
    canvas.addEventListener('pointerup', stopDrag);
    canvas.addEventListener('pointercancel', stopDrag);

    var FOV = 3.4;
    function rot(p, sy, cy, sp, cp) {
      var x = p[0] * cy - p[2] * sy, z = p[0] * sy + p[2] * cy;
      return [x, p[1] * cp - z * sp, p[1] * sp + z * cp];
    }
    function proj(v) {
      var d = FOV / (FOV - v[2] * 0.55);
      return [v[0] * R * d, v[1] * R * d, d];
    }

    function frame() {
      if (overlay.classList.contains('hidden')) { raf = null; return; }
      cam.scale += (cam.tScale - cam.scale) * 0.07;
      cam.gain += (cam.tGain - cam.gain) * 0.07;
      cam.surge *= 0.94;
      cam.flash *= 0.93;
      if (!dragging) cam.yaw += cam.spin + cam.surge * 0.02;
      cam.pitch += (cam.aimY * 0.22 - 0.22 - cam.pitch) * 0.05;

      var sy = Math.sin(cam.yaw), cy = Math.cos(cam.yaw);
      var sp = Math.sin(cam.pitch), cp = Math.cos(cam.pitch);
      var cx = W / 2 + cam.aimX * 26, ctr = H / 2 + cam.aimY * 18;

      ctx.clearRect(0, 0, W, H);
      ctx.save();
      ctx.translate(cx, ctr);
      ctx.scale(cam.scale, cam.scale);

      ctx.fillStyle = glow; ctx.beginPath();
      ctx.arc(0, 0, R * 2.6, 0, Math.PI * 2); ctx.fill();

      var pv = verts.map(function (p) { return proj(rot(p, sy, cy, sp, cp)); });

      ctx.lineWidth = 0.7;
      edges.forEach(function (e) {
        var a = pv[e[0]], b = pv[e[1]];
        var depth = (a[2] + b[2]) / 2;
        var alpha = Math.max(0, (depth - 0.72)) * 0.55 * cam.gain;
        if (alpha < 0.004) return;
        ctx.strokeStyle = 'rgba(140,190,255,' + alpha.toFixed(3) + ')';
        ctx.beginPath(); ctx.moveTo(a[0], a[1]); ctx.lineTo(b[0], b[1]); ctx.stroke();
      });

      pv.forEach(function (p) {
        var a = Math.max(0, (p[2] - 0.78)) * 0.9 * cam.gain;
        if (a < 0.01) return;
        ctx.fillStyle = 'rgba(190,225,255,' + a.toFixed(3) + ')';
        ctx.beginPath(); ctx.arc(p[0], p[1], 1.15 * p[2], 0, Math.PI * 2); ctx.fill();
      });

      rings.forEach(function (ring, ri) {
        ctx.beginPath();
        for (var i = 0; i <= 72; i++) {
          var a = i / 72 * Math.PI * 2;
          var p = [Math.cos(a) * ring.r, 0, Math.sin(a) * ring.r];
          var q = rot([p[0] * Math.cos(ring.yaw) - p[2] * Math.sin(ring.yaw),
                       p[1] * Math.cos(ring.tilt) - p[2] * Math.sin(ring.tilt),
                       p[0] * Math.sin(ring.yaw) + p[2] * Math.cos(ring.tilt)], sy, cy, sp, cp);
          var s = proj(q);
          if (i === 0) ctx.moveTo(s[0], s[1]); else ctx.lineTo(s[0], s[1]);
        }
        ctx.strokeStyle = 'rgba(120,170,255,' + (0.1 * cam.gain).toFixed(3) + ')';
        ctx.lineWidth = 0.8; ctx.stroke();

        pulses.filter(function (pl) { return pl.ring === ri; }).forEach(function (pl) {
          var a = pl.t * Math.PI * 2;
          var p = [Math.cos(a) * ring.r, 0, Math.sin(a) * ring.r];
          var q = rot([p[0] * Math.cos(ring.yaw) - p[2] * Math.sin(ring.yaw),
                       p[1] * Math.cos(ring.tilt) - p[2] * Math.sin(ring.tilt),
                       p[0] * Math.sin(ring.yaw) + p[2] * Math.cos(ring.tilt)], sy, cy, sp, cp);
          var s = proj(q);
          ctx.fillStyle = 'rgba(34,211,238,' + Math.max(0, 1 - pl.t).toFixed(2) + ')';
          ctx.beginPath(); ctx.arc(s[0], s[1], 2.1 * s[2], 0, Math.PI * 2); ctx.fill();
        });
      });

      dust.forEach(function (p) {
        var s = proj(rot(p, sy, cy, sp, cp));
        var a = Math.max(0, (s[2] - 0.8)) * 0.5 * cam.gain;
        if (a < 0.01) return;
        ctx.fillStyle = 'rgba(180,210,255,' + a.toFixed(3) + ')';
        ctx.fillRect(s[0], s[1], 1.1, 1.1);
      });

      if (cam.flash > 0.01) {
        ctx.strokeStyle = 'rgba(52,211,153,' + (cam.flash * 0.5).toFixed(3) + ')';
        ctx.lineWidth = 2; ctx.beginPath();
        ctx.arc(0, 0, R * (1.2 + (1.1 - cam.flash)), 0, Math.PI * 2); ctx.stroke();
      }
      ctx.restore();

      pulses.forEach(function (pl) { pl.t += pl.v; });
      pulses = pulses.filter(function (pl) { return pl.t < 1; });

      var settled = !dragging && Math.abs(cam.tScale - cam.scale) < 0.002 &&
                    Math.abs(cam.tGain - cam.gain) < 0.002;
      raf = (reduced.matches && settled && !pulses.length) ? null : requestAnimationFrame(frame);
    }
    function start() { if (!raf && !overlay.classList.contains('hidden')) raf = requestAnimationFrame(frame); }
    function stop() { if (raf) { cancelAnimationFrame(raf); raf = null; } }

    resize();
    document.addEventListener('visibilitychange', function () { document.hidden ? stop() : start(); });
    start();

    return {
      aim: function (x, y) { cam.aimX = x; cam.aimY = y; start(); },
      recede: function (on) { cam.tScale = on ? 0.88 : 1; cam.tGain = on ? 0.45 : 1; start(); },
      connect: function () {
        cam.tScale = 1.12; cam.tGain = 1; cam.surge = 1.6;
        for (var i = 0; i < 9; i++) {
          (function (i) {
            setTimeout(function () { pulses.push({ ring: i % 3, t: 0, v: 0.014 + Math.random() * 0.008 }); }, i * 80);
          })(i);
        }
        start();
      },
      connected: function () { cam.flash = 1.1; cam.tScale = 1.02; start(); },
      reset: function () { cam.tScale = 1; cam.tGain = 1; cam.surge = 0; start(); },
      stop: stop, start: start, resize: resize
    };
  })();

  /* ------------------------------------------------------------ 2. pointer
     One listener, one frame loop, two custom properties. The blobs, the card
     tilt and the glare all read --mx/--my from CSS. */
  if (fine.matches && !reduced.matches) {
    var tx = 0, ty = 0, px = 0, py = 0, praf = null;
    overlay.addEventListener('pointermove', function (e) {
      tx = (e.clientX / innerWidth - 0.5) * 2;
      ty = (e.clientY / innerHeight - 0.5) * 2;
      if (!praf) praf = requestAnimationFrame(ploop);
    }, { passive: true });
    function ploop() {
      px += (tx - px) * 0.07; py += (ty - py) * 0.07;
      overlay.style.setProperty('--mx', px.toFixed(4));
      overlay.style.setProperty('--my', py.toFixed(4));
      Orb.aim(px, py);
      praf = (Math.abs(tx - px) + Math.abs(ty - py) > 0.001) ? requestAnimationFrame(ploop) : null;
    }
  }

  /* ------------------------------------------------- 3. form state wiring
     Added alongside the existing inline handlers, never replacing them. */
  var user = document.getElementById('login-username');
  var pass = document.getElementById('login-password');
  var btn = document.getElementById('login-btn');
  var eye = overlay.querySelector('.login-eye');

  [user, pass].forEach(function (f) {
    if (!f) return;
    f.addEventListener('focus', function () { overlay.classList.add('is-typing'); Orb.recede(true); });
    f.addEventListener('blur', function () {
      if (!overlay.querySelector('input:focus')) { overlay.classList.remove('is-typing'); Orb.recede(false); }
    });
  });

  /* The eye button keeps calling toggleLoginPwd(); this only mirrors the
     resulting state onto the icon and the accessible label. */
  if (eye && pass) {
    eye.addEventListener('click', function () {
      var shown = pass.type === 'text';
      eye.classList.toggle('is-on', shown);
      eye.setAttribute('aria-label', shown ? 'Hide password' : 'Show password');
    });
  }

  /* doLogin() is still the click handler; this fires as well and only drives
     the animation. */
  if (btn) btn.addEventListener('click', function () { Orb.connect(); });

  /* showApp() hides the overlay by adding .hidden, doLogout() removes it.
     Watching that one class is enough to know when to flash and shut down,
     and when to spin back up, without editing either function. */
  new MutationObserver(function () {
    if (overlay.classList.contains('hidden')) {
      Orb.connected();
      setTimeout(Orb.stop, 700);
    } else {
      Orb.reset(); Orb.resize(); Orb.start();
    }
  }).observe(overlay, { attributes: true, attributeFilter: ['class'] });
})();

/* ═══ BOQ (SUPPLY & INSTALLATION) QUOTATION — separate module, own sheet & actions ═══ */
const _boqNavBase=navigate;
navigate=function(p){ _boqNavBase(p); if(p==='boq'){ document.getElementById('topbar-title').textContent='BOQ Quotation'; const b=document.getElementById('topbar-new-inv-btn'); if(b)b.style.display='none'; boqShowList(); } };

const BOQ_TERMS='1. Prices are exclusive of GST, charged extra as applicable.\n2. This quotation is valid up to the date mentioned above.\n3. Delivery and installation schedule to be mutually agreed.\n4. Payment terms: as agreed in the purchase order.';
let boq={orig:'',saved:false,rows:[]}, boqData=[];
const boqR2=n=>Math.round(((+n||0)+Number.EPSILON)*100)/100;
const boqM=n=>(+n||0).toLocaleString('en-IN',{minimumFractionDigits:2,maximumFractionDigits:2});
const boqEl=id=>document.getElementById(id);
const BOQ_ERR='BOQ server session not found or expired. Please log out and log in again.';
// The BOQ script has its own sessions, so sign in to it with the same credentials at login time.
async function boqLogin(username,password){
  sessionStorage.removeItem('gme_boq_token');
  try{
    const d=await (await fetch(BOQ_SCRIPT_URL,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify({action:'checkLogin',username,password,secret:LOGIN_SECRET})})).json();
    if(d.success&&d.token) sessionStorage.setItem('gme_boq_token',d.token);
  }catch(e){}
}
// One door for every BOQ call: body given = POST, otherwise GET. Never logs the user out of the main app.
async function boqApi(action,body,query){
  const t=sessionStorage.getItem('gme_boq_token')||'';
  if(!t) throw new Error(BOQ_ERR);
  let r;
  if(body) r=await fetch(BOQ_SCRIPT_URL,{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify({action,token:t,...body})});
  else r=await fetch(`${BOQ_SCRIPT_URL}?action=${action}${query||''}&token=${encodeURIComponent(t)}`);
  const d=await r.json();
  if(d.sessionExpired){ sessionStorage.removeItem('gme_boq_token'); throw new Error(BOQ_ERR); }
  return d;
}

function boqCalc(rows,gs,gi){
  let s=0,i=0;
  rows.forEach(r=>{ if(r.type==='section')return; const q=+r.qty||0; s+=q*(+r.sr||0); i+=q*(+r.ir||0); });
  s=boqR2(s); i=boqR2(i); const ts=boqR2(s*gs/100), ti=boqR2(i*gi/100);
  return {supply:s,inst:i,sub:boqR2(s+i),taxS:ts,taxI:ti,tax:boqR2(ts+ti),grand:boqR2(s+i+ts+ti)};
}
function boqShowList(){ boqEl('boq-editor').style.display='none'; boqEl('boq-list').style.display=''; boqLoad(); }
async function boqLoad(){
  boqEl('boq-body').innerHTML='<tr><td colspan="6" class="loading-row">Loading…</td></tr>';
  try{
    const d=await boqApi('getBoqData');
    boqData=d.boqs||[]; boqRenderList(boqData);
  }catch(e){ boqEl('boq-body').innerHTML='<tr><td colspan="6" class="loading-row">'+escapeHtml(e.message===BOQ_ERR?BOQ_ERR:'Failed to load. Check connection.')+'</td></tr>'; }
}
function boqRenderList(list){
  if(!list.length){ boqEl('boq-body').innerHTML='<tr><td colspan="6"><div class="empty-state" style="padding:30px;"><h3>No BOQ quotations yet</h3></div></td></tr>'; return; }
  boqEl('boq-body').innerHTML=[...list].reverse().map(q=>{ const n=escapeForInlineHandler(q['BOQ No']);
    return `<tr><td style="font-weight:600;color:var(--accent)">${escapeHtml(q['BOQ No'])}</td><td>${escapeHtml(q['Buyer Name'])}</td>
    <td class="hide-mobile">${escapeHtml(q['Project'])}</td><td class="hide-mobile">${fmtDate(q['Date'])}</td>
    <td style="font-weight:600;">₹${boqM(q['Grand Total'])}</td><td style="white-space:nowrap;">
    <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;" onclick="boqEdit('${n}')">Edit</button>
    <button class="btn" style="padding:4px 10px;font-size:12px;margin-left:4px;" onclick="boqReprint('${n}')">Reprint</button>
    <button class="btn role-admin-only" style="padding:4px 10px;font-size:12px;margin-left:4px;color:var(--danger);border-color:var(--danger);" onclick="boqDelete('${n}')">Delete</button></td></tr>`; }).join('');
}
function boqFilter(v){ v=v.toLowerCase(); boqRenderList(boqData.filter(q=>['BOQ No','Buyer Name','Project'].some(k=>String(q[k]||'').toLowerCase().includes(v)))); }

function boqOpen(s){
  boq={orig:s.orig||'',saved:!!s.orig,rows:s.rows};
  const set=(id,v)=>{boqEl(id).value=v==null?'':v;};
  set('boq-no',s.no); set('boq-date',s.date); set('boq-valid',s.valid); set('boq-ref',s.ref); set('boq-project',s.project);
  set('boq-b-name',s.buyer.name); set('boq-b-address',s.buyer.address); set('boq-b-gstin',s.buyer.gstin);
  set('boq-b-state',s.buyer.state||'Maharashtra'); set('boq-b-phone',s.buyer.phone); set('boq-b-email',s.buyer.email);
  set('boq-gs',s.gs); set('boq-gi',s.gi); set('boq-notes',s.notes);
  boqEl('boq-list').style.display='none'; boqEl('boq-editor').style.display=''; boqRows();
}
async function boqNew(){
  let no=''; try{ no=(await boqApi('getNextBoqNo')).boqNo||''; }catch(e){ if(e.message===BOQ_ERR){showToast(BOQ_ERR,'error');return;} }
  boqOpen({no,date:new Date().toISOString().split('T')[0],valid:'',ref:'',project:'',buyer:{},gs:18,gi:18,notes:BOQ_TERMS,rows:[{id:Date.now(),type:'item',desc:'',make:'',unit:'Nos',qty:1,sr:0,ir:0}]});
  boq.saved=false;
}
function boqEdit(no){
  const q=boqData.find(x=>String(x['BOQ No'])===String(no)); if(!q){showToast('Quotation not found.','error');return;}
  let rows=[]; try{rows=JSON.parse(q['Items (JSON)']||'[]');}catch(e){}
  rows.forEach((r,i)=>r.id=Date.now()+i);
  boqOpen({orig:q['BOQ No'],no:q['BOQ No'],date:q['Date'],valid:q['Valid Until'],ref:q['Ref No'],project:q['Project'],
    buyer:{name:q['Buyer Name'],address:q['Buyer Address'],gstin:q['Buyer GSTIN'],state:q['Buyer State'],phone:q['Buyer Phone'],email:q['Buyer Email']},
    gs:q['GST % Supply'],gi:q['GST % Installation'],notes:q['Notes'],rows});
}
let boqBuyerTimer=null;
function boqCloseBuyerBox(){ const d=boqEl('boq-buyer-dropdown'); if(d){d.style.display='none';d.innerHTML='';} }
function boqFillBuyer(b){
  const g=(a,c)=>b[a]||b[c]||'';
  boqEl('boq-b-name').value=g('name','Name'); boqEl('boq-b-address').value=g('address','Address'); boqEl('boq-b-gstin').value=g('gstin','GSTIN');
  boqEl('boq-b-state').value=g('state','State')||'Maharashtra'; boqEl('boq-b-phone').value=g('phone','Phone'); boqEl('boq-b-email').value=g('email','Email');
  boq.saved=false;
}
function boqShowBuyers(list){
  const box=boqEl('boq-buyer-dropdown'); if(!list.length){boqCloseBuyerBox();return;}
  box.innerHTML=list.map((b,i)=>`<div class="buyer-option" data-idx="${i}"><div class="buyer-option-name">${escapeHtml(b.name||b.Name||'')}</div><div class="buyer-option-sub">${escapeHtml(b.address||b.Address||'')}${(b.gstin||b.GSTIN)?' · '+escapeHtml(b.gstin||b.GSTIN):''}</div></div>`).join('');
  box.style.display='block';
  box.querySelectorAll('.buyer-option').forEach(el=>el.addEventListener('mousedown',e=>{e.preventDefault();boqFillBuyer(list[+el.dataset.idx]);boqCloseBuyerBox();showToast('Customer loaded','success');}));
}
function boqBuyerSearch(val){
  clearTimeout(boqBuyerTimer); boqCloseBuyerBox();
  const q=val.trim().toLowerCase(); if(q.length<2)return;
  const saved=(typeof invState!=='undefined'&&invState.savedBuyers)||[];
  boqShowBuyers(saved.filter(b=>(b.name||b.Name||'').toLowerCase().includes(q)));
  boqBuyerTimer=setTimeout(async()=>{
    try{
      const d=await (await fetch(`${googleScriptUrl}?action=searchBuyer&q=${encodeURIComponent(val.trim())}&token=${encodeURIComponent(sessionStorage.getItem('gme_token')||'')}`)).json(); // customers live in the main backend
      if(d.sessionExpired){doLogout();return;}
      if(boqEl('boq-b-name').value.trim().toLowerCase()!==q)return; // user kept typing
      if(d.buyers&&d.buyers.length) boqShowBuyers(d.buyers);
    }catch(e){}
  },400);
}
document.addEventListener('click',e=>{ if(!e.target.closest('#boq-b-name')&&!e.target.closest('#boq-buyer-dropdown'))boqCloseBuyerBox(); });

function boqAddRow(type){ boq.rows.push({id:Date.now(),type,desc:'',make:'',unit:'Nos',qty:1,sr:0,ir:0}); boqRows(); }
function boqDel(id){ boq.rows=boq.rows.filter(r=>r.id!==id); boqRows(); }
function boqMove(id,d){ const i=boq.rows.findIndex(r=>r.id===id), j=i+d; if(j<0||j>=boq.rows.length)return; [boq.rows[i],boq.rows[j]]=[boq.rows[j],boq.rows[i]]; boq.saved=false; boqRows(); }
function boqSet(id,f,v){ const r=boq.rows.find(x=>x.id===id); if(!r)return; r[f]=['qty','sr','ir'].includes(f)?(parseFloat(v)||0):v;
  const sa=boqEl('boq-sa-'+id), ia=boqEl('boq-ia-'+id); if(sa)sa.textContent=boqM((+r.qty||0)*(+r.sr||0)); if(ia)ia.textContent=boqM((+r.qty||0)*(+r.ir||0)); boqTotals(); }
function boqRows(){
  let n=0,sec=0;
  boqEl('boq-rows').innerHTML=boq.rows.map(r=>{
    const ctl=`<td class="boq-ctl"><button class="remove-row" title="Up" onclick="boqMove(${r.id},-1)">▲</button><button class="remove-row" title="Down" onclick="boqMove(${r.id},1)">▼</button><button class="remove-row" onclick="boqDel(${r.id})">✕</button></td>`;
    if(r.type==='section') return `<tr class="boq-sec"><td class="boq-no">${String.fromCharCode(65+(sec++)%26)}</td><td colspan="8"><input type="text" style="width:100%;font-weight:700" placeholder="Section heading" value="${escapeHtml(r.desc)}" oninput="boqSet(${r.id},'desc',this.value)"/></td>${ctl}</tr>`;
    const inp=(f,t,ex)=>`<td><input type="${t}" ${t==='number'?'min="0" step="0.01"':''} style="width:100%" value="${escapeHtml(r[f])}" ${ex||''} oninput="boqSet(${r.id},'${f}',this.value)"/></td>`;
    return `<tr><td class="boq-no">${++n}</td><td><textarea oninput="boqSet(${r.id},'desc',this.value)" placeholder="Description">${escapeHtml(r.desc)}</textarea></td>${inp('make','text')}${inp('unit','text','list="boq-units"')}${inp('qty','number')}${inp('sr','number')}<td class="boq-amt" id="boq-sa-${r.id}">${boqM((+r.qty||0)*(+r.sr||0))}</td>${inp('ir','number')}<td class="boq-amt" id="boq-ia-${r.id}">${boqM((+r.qty||0)*(+r.ir||0))}</td>${ctl}</tr>`;
  }).join('');
  boqTotals();
}
function boqTotals(){
  const gs=+boqEl('boq-gs').value, gi=+boqEl('boq-gi').value, c=boqCalc(boq.rows,gs,gi);
  boqEl('boq-sum').innerHTML=`<div><span>Total Supply</span><span>₹${boqM(c.supply)}</span></div><div><span>Total Installation</span><span>₹${boqM(c.inst)}</span></div><div><span>Sub Total</span><span>₹${boqM(c.sub)}</span></div><div><span>GST on Supply @ ${gs}%</span><span>₹${boqM(c.taxS)}</span></div><div><span>GST on Installation @ ${gi}%</span><span>₹${boqM(c.taxI)}</span></div><div class="g"><span>Grand Total</span><span>₹${boqM(c.grand)}</span></div>`;
}
function boqPayload(){
  const v=id=>boqEl(id).value.trim();
  return {boqNo:v('boq-no'),originalNo:boq.orig,date:v('boq-date'),validUntil:v('boq-valid'),refNo:v('boq-ref'),project:v('boq-project'),
    buyerName:v('boq-b-name'),buyerAddress:v('boq-b-address'),buyerGstin:v('boq-b-gstin'),buyerState:v('boq-b-state'),buyerPhone:v('boq-b-phone'),buyerEmail:v('boq-b-email'),
    gstSupply:+boqEl('boq-gs').value,gstInstall:+boqEl('boq-gi').value,notes:boqEl('boq-notes').value,
    rows:boq.rows.map(r=>({type:r.type,desc:r.desc||'',make:r.make||'',unit:r.unit||'',qty:+r.qty||0,sr:+r.sr||0,ir:+r.ir||0}))};
}
async function boqSave(){
  const p=boqPayload();
  if(!p.boqNo)return showToast('Quotation No. is required.','error');
  if(!p.buyerName)return showToast('Customer name is required.','error');
  if(!p.rows.some(r=>r.type!=='section'&&r.desc.trim()))return showToast('Add at least one item with a description.','error');
  const btn=boqEl('boq-save-btn'); btn.disabled=true; btn.textContent='Saving…';
  try{
    const d=await boqApi('saveBoq',{...p,itemsJson:JSON.stringify(p.rows)});
    if(d.success){ boq.orig=p.boqNo; boq.saved=true; showToast('BOQ quotation saved.','success'); } else showToast(d.message||'Save failed.','error');
  }catch(e){ showToast(e.message===BOQ_ERR?BOQ_ERR:'Save failed — check connection.','error'); }
  btn.disabled=false; btn.textContent='Save';
}
function boqPrintCurrent(){ if(!boq.saved)return showToast('Please save the quotation before printing!','error'); boqPrint(boqPayload()); }
function boqReprint(no){
  const q=boqData.find(x=>String(x['BOQ No'])===String(no)); if(!q)return showToast('Quotation not found.','error');
  let rows=[]; try{rows=JSON.parse(q['Items (JSON)']||'[]');}catch(e){}
  boqPrint({boqNo:q['BOQ No'],date:q['Date'],validUntil:q['Valid Until'],refNo:q['Ref No'],project:q['Project'],buyerName:q['Buyer Name'],buyerAddress:q['Buyer Address'],
    buyerGstin:q['Buyer GSTIN'],buyerState:q['Buyer State'],buyerPhone:q['Buyer Phone'],buyerEmail:q['Buyer Email'],gstSupply:+q['GST % Supply'],gstInstall:+q['GST % Installation'],notes:q['Notes'],rows});
}
function boqDelete(no){
  if(!confirm('Delete BOQ quotation '+no+'? This cannot be undone.'))return;
  boqApi('deleteBoq',{boqNo:no}).then(d=>{ if(d.success){showToast('Quotation deleted.','error');boqLoad();} else showToast(d.message||'Delete failed.','error'); }).catch(e=>showToast(e.message===BOQ_ERR?BOQ_ERR:'Delete failed — check connection.','error'));
}

/* ---- print: A4 landscape, header rows exactly as the agreed BOQ format ---- */
function boqBuildHtml(d){
  const gs=+d.gstSupply||0, gi=+d.gstInstall||0, c=boqCalc(d.rows,gs,gi), E=escapeHtml, M=boqM;
  const br=t=>E(t).replace(/\n/g,'<br>');
  const intra=!COMPANY.state||!d.buyerState||String(COMPANY.state).trim().toLowerCase()===String(d.buyerState).trim().toLowerCase();
  let n=0,sec=0;
  const body=d.rows.map(r=>{
    if(r.type==='section') return `<tr class="sec"><td class="c">${String.fromCharCode(65+(sec++)%26)}</td><td colspan="8">${br(r.desc)}</td></tr>`;
    const q=+r.qty||0, sa=q*(+r.sr||0), ia=q*(+r.ir||0), dash=v=>v?M(v):'–';
    return `<tr><td class="c">${++n}</td><td>${br(r.desc)}</td><td>${E(r.make)}</td><td class="c">${E(r.unit)}</td><td class="c">${q}</td><td class="n">${dash(r.sr)}</td><td class="n">${dash(sa)}</td><td class="n">${dash(r.ir)}</td><td class="n">${dash(ia)}</td></tr>`;
  }).join('');
  const L=(a,b,cls)=>`<tr class="${cls||''}"><td>${a}</td><td class="n">${b}</td></tr>`;
  const taxRows=gs===gi
    ? (intra?L(`CGST @ ${gs/2}%`,M(c.tax/2))+L(`SGST @ ${gs/2}%`,M(c.tax/2)):L(`IGST @ ${gs}%`,M(c.tax)))
    : L(`GST on Supply @ ${gs}%`,M(c.taxS))+L(`GST on Installation @ ${gi}%`,M(c.taxI));
  const words=(typeof numberToWords==='function')?numberToWords(c.grand):'';
  const showSS=COMPANY.showSignStamp!==false;
  const bank=COMPANY.acctNo?`<div class="bank"><b>Bank details:</b> ${E(COMPANY.acctName||COMPANY.name)} | A/c ${E(COMPANY.acctNo)} | IFSC ${E(COMPANY.ifsc)}${COMPANY.bank?' | '+E(COMPANY.bank):''}${COMPANY.upi?' | UPI '+E(COMPANY.upi):''}</div>`:'';
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${E(String(d.boqNo).replace(/\//g,'-'))} - ${E(d.buyerName)}</title><style>
@page{size:A4 landscape;margin:8mm}*{box-sizing:border-box}body{margin:0;font:11px/1.35 "Times New Roman",Times,serif;color:#000}
.top{display:flex;justify-content:space-between;gap:12px;border-bottom:2px solid #000;padding-bottom:6px}.top img{max-height:56px;max-width:150px;margin-right:10px}
.co{display:flex;align-items:center}.co h1{margin:0;font-size:19px}.meta{text-align:right}.meta h2{margin:0 0 3px;font-size:16px;letter-spacing:1px}
.to{display:flex;justify-content:space-between;gap:12px;margin:7px 0}.subj{margin:0 0 7px;font-weight:700}
table.b{width:100%;border-collapse:collapse;table-layout:fixed}table.b th,table.b td{border:1px solid #000;padding:3px 5px;vertical-align:top;word-wrap:break-word}
table.b th{text-align:center;font-weight:700;font-size:11.5px}thead{display:table-header-group}tr{page-break-inside:avoid}
.c{text-align:center}.n{text-align:right;white-space:nowrap}tr.sec td{font-weight:700;background:#f0f0f0}
.tot{display:flex;justify-content:space-between;gap:16px;margin-top:8px;page-break-inside:avoid}.tot .l{flex:1}
table.s{border-collapse:collapse;min-width:330px}table.s td{border:1px solid #000;padding:3px 8px}tr.g td{font-weight:700;font-size:12.5px}
.words{margin:6px 0;font-weight:700}.terms{margin-top:6px;white-space:pre-line}.bank{margin-top:6px}
.sign{margin-top:10px;text-align:right;page-break-inside:avoid}.sign img{max-height:60px;margin-left:10px}</style></head><body>
<div class="top"><div class="co">${COMPANY.logo?`<img src="${E(COMPANY.logo)}">`:''}<div><h1>${E(COMPANY.name)}</h1>${br(COMPANY.address)}<br>${COMPANY.gstin?'GSTIN: '+E(COMPANY.gstin)+' | ':''}${E(COMPANY.phone)}${COMPANY.email?' | '+E(COMPANY.email):''}</div></div>
<div class="meta"><h2>QUOTATION</h2>No: <b>${E(d.boqNo)}</b><br>Date: ${fmtDate(d.date)}${d.validUntil?'<br>Valid until: '+fmtDate(d.validUntil):''}${d.refNo?'<br>Ref: '+E(d.refNo):''}</div></div>
<div class="to"><div><b>To,</b><br><b>${E(d.buyerName)}</b><br>${br(d.buyerAddress)}${d.buyerGstin?'<br>GSTIN: '+E(d.buyerGstin):''}${d.buyerPhone?'<br>Phone: '+E(d.buyerPhone):''}</div></div>
${d.project?`<p class="subj">Subject: ${E(d.project)}</p>`:''}
<table class="b"><colgroup><col style="width:4%"><col style="width:32%"><col style="width:12%"><col style="width:6%"><col style="width:6%"><col style="width:9%"><col style="width:11%"><col style="width:9%"><col style="width:11%"></colgroup>
<thead><tr><th rowspan="2">NO.</th><th rowspan="2">DESCRIPTION</th><th rowspan="2">MAKE</th><th rowspan="2">Unit</th><th rowspan="2">Qty</th><th colspan="2">SUPPLY RATE</th><th colspan="2">INSTALLATION</th></tr>
<tr><th>Rate</th><th>Total Amount</th><th>Rate</th><th>Total Amount</th></tr></thead><tbody>${body}</tbody></table>
<div class="tot"><div class="l"><div class="words">Amount in words: ${E(words)}</div><div class="terms"><b>Terms &amp; Notes</b>\n${E(d.notes)}</div>${bank}</div>
<div><table class="s">${L('Total Supply',M(c.supply))}${L('Total Installation',M(c.inst))}${L('Sub Total',M(c.sub),'')}${taxRows}${L('Grand Total (₹)',M(c.grand),'g')}</table></div></div>
<div class="sign">For <b>${E(COMPANY.name)}</b><br>${showSS&&COMPANY.stamp?`<img src="${E(COMPANY.stamp)}">`:''}${showSS&&COMPANY.signature?`<img src="${E(COMPANY.signature)}">`:''}<br>Authorised Signatory</div></body></html>`;
}
function boqPrint(d){
  const f=document.createElement('iframe'); f.style.cssText='position:fixed;right:0;bottom:0;width:0;height:0;border:0'; document.body.appendChild(f);
  const w=f.contentWindow; w.document.open(); w.document.write(boqBuildHtml(d)); w.document.close();
  const go=()=>{ w.focus(); w.print(); setTimeout(()=>f.remove(),60000); };
  (typeof LedgerPrint!=='undefined'&&LedgerPrint.waitForImagesToLoad)?LedgerPrint.waitForImagesToLoad(w.document,4000).then(go):setTimeout(go,500);
}
