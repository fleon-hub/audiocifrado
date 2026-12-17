'use strict';
/* AudioCifrado: graba, cifra con AES-256-GCM y empaqueta un audio para enviarlo por WhatsApp. */
const $ = s => document.querySelector(s);
const $$ = s => Array.from(document.querySelectorAll(s));
const enc = new TextEncoder(), dec = new TextDecoder();
const subtle = crypto.subtle;
const MAGIC = enc.encode('AUDCIF01');
const PBKDF2_ITER = 600000;
const TOK = 'AT1-', TARJ = 'AP1-';

/* ---------- utilidades ---------- */
function b64(u8){let s='';for(let i=0;i<u8.length;i+=0x8000)s+=String.fromCharCode.apply(null,u8.subarray(i,i+0x8000));return btoa(s);}
function unb64(s){const bin=atob(s.replace(/\s+/g,''));const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u;}
const b64u = u8 => b64(u8).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64u = s => {s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return unb64(s);};
const hex = u8 => Array.from(u8,b=>b.toString(16).padStart(2,'0')).join('');
const cortoHex = (u8,n=24) => { const h=hex(u8); return h.length>n*2 ? h.slice(0,n*2)+'… ('+u8.length+' bytes)' : h; };
const concat = (...a) => {const n=a.reduce((s,x)=>s+x.length,0);const o=new Uint8Array(n);let p=0;for(const x of a){o.set(x,p);p+=x.length;}return o;};
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const u32 = n => new Uint8Array([n>>>24&255,n>>>16&255,n>>>8&255,n&255]);
const leeU32 = (u,p) => ((u[p]<<24)>>>0)+(u[p+1]<<16)+(u[p+2]<<8)+u[p+3];
const iguales = (a,b) => a.length===b.length && a.every((x,i)=>x===b[i]);
const kb = n => n<1024 ? n+' B' : n<1048576 ? (n/1024).toFixed(1)+' KB' : (n/1048576).toFixed(2)+' MB';
async function sha256(u8){return new Uint8Array(await subtle.digest('SHA-256',u8));}
async function huella(u8){return hex((await sha256(u8)).subarray(0,10)).toUpperCase().match(/.{4}/g).join(' ');}
const fecha = iso => new Date(iso).toLocaleString('es-EC',{dateStyle:'medium',timeStyle:'short'});
const ahora = () => performance.now();
const esc = t => String(t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function mostrar(el,txt,tipo){ el=typeof el==='string'?$(el):el; if(!txt){el.classList.add('oculto');return;} el.className='aviso '+(tipo||'mal'); el.innerHTML=txt; }
function tabla(el, filas){ el=typeof el==='string'?$(el):el; el.innerHTML=''; for(const [k,v,mono] of filas){ const tr=document.createElement('tr'); const a=document.createElement('td'); a.textContent=k; const b=document.createElement('td'); b.textContent=v; if(mono!==false) b.className='mono'; tr.append(a,b); el.append(tr);} }
function descargar(bytesOBlob, nombre, tipo){ const blob = bytesOBlob instanceof Blob ? bytesOBlob : new Blob([bytesOBlob],{type:tipo||'application/octet-stream'}); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=nombre; document.body.append(a); a.click(); setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1500); }
async function copiar(txt, btn){ try{ await navigator.clipboard.writeText(txt); }catch(e){ const t=document.createElement('textarea'); t.value=txt; document.body.append(t); t.select(); document.execCommand('copy'); t.remove(); } if(btn){const o=btn.textContent; btn.textContent='✔ Copiado'; setTimeout(()=>btn.textContent=o,1500);} }

/* ---------- derivación de claves ---------- */
async function hkdf(ikm, sal, info){
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:sal,info:enc.encode(info)}, base, 256));
}
async function pbkdf2(pass, sal, iter){
  const base = await subtle.importKey('raw', enc.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:sal,iterations:iter}, base, 256));
}
const claveAES = raw => subtle.importKey('raw', raw, {name:'AES-GCM'}, false, ['encrypt','decrypt']);
const ECDH = {name:'ECDH', namedCurve:'P-256'}, ECDSA = {name:'ECDSA', namedCurve:'P-256'};
const pubECDH = raw => subtle.importKey('raw', raw, ECDH, true, []);
const pubECDSA = raw => subtle.importKey('raw', raw, ECDSA, true, ['verify']);
const infoToken = h => `AudioCifrado v1|token|exp=${h.exp}`;
const infoEcdh = h => `AudioCifrado v1|ecdh|${h.eph}|${h.para.e}`;

/* ---------- token ---------- */
function nuevoToken(){ const b=rnd(32); return {bytes:b, texto:TOK+b64u(b)}; }
function leerToken(t){ const m=(t||'').trim().match(/AT1-([A-Za-z0-9_-]{43})/); if(!m) throw new Error('El token no tiene el formato esperado (AT1- seguido de 43 caracteres).'); return unb64u(m[1]); }

/* ---------- identidad y contactos ---------- */
const ALM_ID='audiocifrado_identidad', ALM_CON='audiocifrado_contactos';
function cargarId(){ try{return JSON.parse(localStorage.getItem(ALM_ID));}catch(e){return null;} }
function cargarContactos(){ try{return JSON.parse(localStorage.getItem(ALM_CON))||[];}catch(e){return [];} }
function guardarContactos(l){ localStorage.setItem(ALM_CON, JSON.stringify(l)); }
function armarTarjeta(nombre, e, s){ const n=enc.encode(nombre).slice(0,60); return TARJ+b64u(concat(new Uint8Array([n.length]), n, e, s)); }
async function leerTarjeta(t){
  const m=(t||'').trim().match(/AP1-([A-Za-z0-9_-]+)/); if(!m) throw new Error('No es una tarjeta pública válida (debe empezar con AP1-).');
  const u=unb64u(m[1]); const n=u[0]; if(u.length!==1+n+130) throw new Error('La tarjeta está incompleta o dañada.');
  const nombre=dec.decode(u.subarray(1,1+n)), e=u.slice(1+n,1+n+65), s=u.slice(1+n+65);
  await pubECDH(e); await pubECDSA(s); // valida que sean puntos de la curva
  return {nombre, e:b64(e), s:b64(s), fp: await huella(concat(e,s))};
}
async function generarId(nombre){
  const kE = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const kS = await subtle.generateKey(ECDSA, true, ['sign','verify']);
  const e = new Uint8Array(await subtle.exportKey('raw', kE.publicKey));
  const s = new Uint8Array(await subtle.exportKey('raw', kS.publicKey));
  const id = {nombre, e:b64(e), s:b64(s), privE: await subtle.exportKey('jwk', kE.privateKey), privS: await subtle.exportKey('jwk', kS.privateKey), fp: await huella(concat(e,s)), creado:new Date().toISOString()};
  localStorage.setItem(ALM_ID, JSON.stringify(id)); return id;
}

/* ---------- formato de archivo ---------- */
function empaquetar(hdrBytes, firma, ct){ return concat(MAGIC, u32(hdrBytes.length), hdrBytes, u32(firma.length), firma, ct); }
function desempaquetar(u){
  if(u.length<24 || !iguales(u.subarray(0,8), MAGIC)) throw new Error('No es un archivo de AudioCifrado.');
  let p=8; const hl=leeU32(u,p); p+=4; if(p+hl>u.length) throw new Error('Archivo truncado.');
  const hdrBytes=u.slice(p,p+hl); p+=hl; const sl=leeU32(u,p); p+=4; if(p+sl>u.length) throw new Error('Archivo truncado.');
  const firma=u.slice(p,p+sl); p+=sl; const ct=u.slice(p);
  let h; try{ h=JSON.parse(dec.decode(hdrBytes)); }catch(e){ throw new Error('La cabecera está dañada.'); }
  if(h.v!==1) throw new Error('Versión de archivo no soportada.');
  return {h, hdrBytes, firma, ct};
}
function armadura(u){ const b=b64(u).match(/.{1,64}/g).join('\n'); return '-----BEGIN AUDIO CIFRADO-----\n'+b+'\n-----END AUDIO CIFRADO-----\n'; }
function quitarArmadura(t){ const m=t.match(/-----BEGIN AUDIO CIFRADO-----([\s\S]*?)-----END AUDIO CIFRADO-----/); if(!m) throw new Error('No encontré el bloque BEGIN/END AUDIO CIFRADO.'); return unb64(m[1]); }
function leerBytesArchivo(u){ if(u.length>=8 && iguales(u.subarray(0,8),MAGIC)) return u; return quitarArmadura(dec.decode(u)); }

/* ---------- cifrar ---------- */
async function cifrar(o){
  const t0=ahora(), det=[];
  const sal=rnd(16), iv=rnd(12);
  const h={v:1, app:'AudioCifrado', alg:'AES-256-GCM', modo:o.modo, mime:o.mime, tam:o.audio.length, creado:new Date().toISOString(), sal:b64(sal), iv:b64(iv)};
  let raw, extra={};
  if(o.modo==='token'){
    const tk=o.token||nuevoToken();
    h.kdf='HKDF-SHA256'; h.exp=new Date(Date.now()+o.minutos*60000).toISOString(); h.kid=await huella(tk.bytes);
    raw=await hkdf(tk.bytes, sal, infoToken(h));
    extra.token=tk; det.push(['Token (32 bytes aleatorios)', hex(tk.bytes)],['Huella del token (SHA-256)', h.kid],['info de HKDF', infoToken(h), false]);
  } else if(o.modo==='clave'){
    if(!o.clave) throw new Error('Escribe la contraseña acordada.');
    h.kdf='PBKDF2-SHA256'; h.iter=PBKDF2_ITER;
    const t1=ahora(); raw=await pbkdf2(o.clave, sal, PBKDF2_ITER);
    det.push(['Iteraciones PBKDF2', PBKDF2_ITER.toLocaleString('es-EC')+' ('+Math.round(ahora()-t1)+' ms en este equipo)', false]);
  } else {
    const c=o.contacto; if(!c) throw new Error('Elige un contacto.');
    const eph=await subtle.generateKey(ECDH, true, ['deriveBits']);
    const ephRaw=new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
    h.kdf='ECDH-P256+HKDF-SHA256'; h.eph=b64(ephRaw); h.para={n:c.nombre, fp:c.fp, e:c.e};
    const comp=new Uint8Array(await subtle.deriveBits({name:'ECDH', public:await pubECDH(unb64(c.e))}, eph.privateKey, 256));
    raw=await hkdf(comp, sal, infoEcdh(h));
    det.push(['Clave pública efímera (emisor)', cortoHex(ephRaw)],['Clave pública del receptor', cortoHex(unb64(c.e))],['Secreto ECDH compartido (coordenada x)', hex(comp)]);
  }
  const id=o.firmar?cargarId():null;
  if(id) h.de={n:id.nombre, e:id.e, s:id.s, fp:id.fp};
  const hdrBytes=enc.encode(JSON.stringify(h)), aad=concat(MAGIC,hdrBytes);
  const ct=new Uint8Array(await subtle.encrypt({name:'AES-GCM', iv, additionalData:aad, tagLength:128}, await claveAES(raw), o.audio));
  let firma=new Uint8Array(0);
  if(id){ const k=await subtle.importKey('jwk', id.privS, ECDSA, false, ['sign']); firma=new Uint8Array(await subtle.sign({name:'ECDSA',hash:'SHA-256'}, k, concat(aad,ct))); }
  const archivo=empaquetar(hdrBytes, firma, ct);
  det.unshift(['Sal (16 bytes)', hex(sal)],['IV / nonce GCM (12 bytes)', hex(iv)]);
  det.push(['Clave AES-256 derivada', hex(raw)+'  ← solo se muestra para la clase'],
    ['Audio original', kb(o.audio.length)+' · '+cortoHex(o.audio,12)],
    ['Audio cifrado', kb(ct.length-16)+' · '+cortoHex(ct.subarray(0,ct.length-16),12)],
    ['Etiqueta GCM (16 bytes)', hex(ct.subarray(ct.length-16))],
    ['Firma ECDSA', firma.length? cortoHex(firma,16) : 'sin firma'],
    ['Cabecera (AAD)', JSON.stringify(h), false],
    ['Tiempo total', Math.round(ahora()-t0)+' ms', false]);
  return {archivo, h, hdrBytes, firma, ct, det, ...extra};
}

/* ---------- descifrar ---------- */
async function descifrar(paq, o){
  const {h, firma} = paq; let {hdrBytes, ct} = paq; const det=[], pasos=[];
  if(o.manip==='ct'){ ct=ct.slice(); ct[Math.floor((ct.length-16)/2)]^=1; pasos.push('Laboratorio: se invirtió 1 bit del audio cifrado.'); }
  if(o.manip==='tag'){ ct=ct.slice(); ct[ct.length-1]^=0x80; pasos.push('Laboratorio: se invirtió 1 bit de la etiqueta GCM.'); }
  let hh=h;
  if(o.manip==='exp'){ hh=JSON.parse(JSON.stringify(h)); const base=hh.exp?new Date(hh.exp):new Date(); hh.exp=new Date(base.getTime()+30*86400000).toISOString(); hdrBytes=enc.encode(JSON.stringify(hh)); pasos.push('Laboratorio: la caducidad de la cabecera se cambió a '+fecha(hh.exp)+'.'); }
  const aad=concat(MAGIC,hdrBytes);
  // 1. firma
  if(firma.length){
    if(!hh.de) throw new Error('El archivo trae una firma pero no la clave del firmante.');
    const ok=await subtle.verify({name:'ECDSA',hash:'SHA-256'}, await pubECDSA(unb64(hh.de.s)), firma, concat(aad,ct));
    if(!ok) throw new Error('❌ La firma ECDSA no es válida: el archivo fue modificado después de firmarse. No se descifra.');
    pasos.push('✔ Firma ECDSA válida.'); det.push(['Firma verificada con la clave de', hh.de.n+' · huella '+hh.de.fp, false]);
  }
  // 2. clave
  let raw;
  if(hh.modo==='token'){
    const vencido = Date.now() > new Date(hh.exp).getTime();
    if(vencido && !o.ignorarExp) throw new Error('⌛ El token caducó el '+fecha(hh.exp)+'; pide al remitente un audio nuevo.');
    if(vencido) pasos.push('⚠ El token había caducado, pero se ignoró la fecha (modo laboratorio).');
    const tb=leerToken(o.token); const kid=await huella(tb);
    if(hh.kid && kid!==hh.kid) throw new Error('🎟️ Ese token no corresponde a este audio (huella '+kid+', se esperaba '+hh.kid+').');
    raw=await hkdf(tb, unb64(hh.sal), infoToken(hh));
    det.push(['Huella del token', kid],['info de HKDF', infoToken(hh), false]);
  } else if(hh.modo==='clave'){
    if(!o.clave) throw new Error('Escribe la contraseña acordada.');
    const t1=ahora(); raw=await pbkdf2(o.clave, unb64(hh.sal), hh.iter);
    det.push(['PBKDF2', hh.iter.toLocaleString('es-EC')+' iteraciones, '+Math.round(ahora()-t1)+' ms', false]);
  } else if(hh.modo==='ecdh'){
    const id=cargarId(); if(!id) throw new Error('Este audio se cifró para una clave pública. Necesitas tu identidad (pestaña Mis claves) en este mismo navegador.');
    if(hh.para.e!==id.e) throw new Error('Este audio se cifró para «'+hh.para.n+'» (huella '+hh.para.fp+'), no para tu identidad ('+id.fp+').');
    const priv=await subtle.importKey('jwk', id.privE, ECDH, false, ['deriveBits']);
    const comp=new Uint8Array(await subtle.deriveBits({name:'ECDH', public:await pubECDH(unb64(hh.eph))}, priv, 256));
    raw=await hkdf(comp, unb64(hh.sal), infoEcdh(hh));
    det.push(['Clave pública efímera recibida', cortoHex(unb64(hh.eph))],['Secreto ECDH recalculado', hex(comp)]);
  } else throw new Error('Modo desconocido: '+hh.modo);
  det.push(['Clave AES-256 derivada', hex(raw)]);
  // 3. AES-GCM
  let audio;
  try{ audio=new Uint8Array(await subtle.decrypt({name:'AES-GCM', iv:unb64(hh.iv), additionalData:aad, tagLength:128}, await claveAES(raw), ct)); }
  catch(e){ throw new Error('🛑 AES-GCM rechazó el archivo: la etiqueta de autenticación no coincide. O la clave es incorrecta, o la cabecera o el audio cifrado fueron alterados. No se entrega ningún byte.'); }
  pasos.push('✔ Etiqueta GCM correcta: el audio y la cabecera llegaron intactos.');
  det.push(['Etiqueta GCM comprobada', hex(ct.subarray(ct.length-16))],['Audio descifrado', kb(audio.length)+' · '+hh.mime, false]);
  return {audio, pasos, det, h:hh};
}

/* ---------- QR ---------- */
function dibujarQR(canvas, texto){
  const q=qrcode(0,'M'); q.addData(texto,'Byte'); q.make();
  const n=q.getModuleCount(), m=4, tam=(n+2*m), px=Math.max(4,Math.floor(440/tam));
  canvas.width=canvas.height=tam*px; const c=canvas.getContext('2d');
  c.fillStyle='#fff'; c.fillRect(0,0,canvas.width,canvas.height); c.fillStyle='#000';
  for(let r=0;r<n;r++) for(let k=0;k<n;k++) if(q.isDark(r,k)) c.fillRect((k+m)*px,(r+m)*px,px,px);
}
async function leerQRdeImagen(file){
  const img=await createImageBitmap(file);
  const fx=Math.min(1, 1200/Math.max(img.width,img.height));
  const cv=document.createElement('canvas'); cv.width=Math.round(img.width*fx); cv.height=Math.round(img.height*fx);
  const c=cv.getContext('2d'); c.drawImage(img,0,0,cv.width,cv.height);
  const r=jsQR(c.getImageData(0,0,cv.width,cv.height).data, cv.width, cv.height);
  if(!r) throw new Error('No encontré un código QR en la imagen.');
  return r.data;
}
let escStream=null, escActivo=false;
async function escanearQR(cb){
  const caja=$('#escaner'), v=$('#vEsc'); caja.classList.remove('oculto'); $('#escMsg').textContent='Apunta la cámara al código QR…';
  try{ escStream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}}); }
  catch(e){ $('#escMsg').textContent='No se pudo abrir la cámara ('+e.name+'). Usa «QR desde imagen» o pega el texto.'; return; }
  v.srcObject=escStream; await v.play(); escActivo=true;
  const det = ('BarcodeDetector' in window) ? new BarcodeDetector({formats:['qr_code']}) : null;
  const cv=document.createElement('canvas'), c=cv.getContext('2d',{willReadFrequently:true});
  const bucle=async()=>{
    if(!escActivo) return;
    let txt=null;
    try{
      if(det){ const r=await det.detect(v); if(r.length) txt=r[0].rawValue; }
      else if(v.videoWidth){ cv.width=v.videoWidth; cv.height=v.videoHeight; c.drawImage(v,0,0); const r=jsQR(c.getImageData(0,0,cv.width,cv.height).data,cv.width,cv.height,{inversionAttempts:'dontInvert'}); if(r) txt=r.data; }
    }catch(e){}
    if(txt){ cerrarEscaner(); cb(txt); } else requestAnimationFrame(bucle);
  };
  bucle();
}
function cerrarEscaner(){ escActivo=false; if(escStream) escStream.getTracks().forEach(t=>t.stop()); escStream=null; $('#escaner').classList.add('oculto'); }

function canvasAPng(cv){ return new Promise(r=>cv.toBlob(r,'image/png')); }
async function compartirArchivo(file, texto){
  if(navigator.canShare && navigator.canShare({files:[file]})){ await navigator.share({files:[file], title:file.name, text:texto}); return true; }
  return false;
}

/* =================== interfaz =================== */
const est={audio:null, mime:'', nombre:'', res:null, paq:null, audioRec:null};

// pestañas
$$('nav button').forEach(b=>b.onclick=()=>{ $$('nav button').forEach(x=>x.classList.toggle('on',x===b)); $$('.tab').forEach(t=>t.classList.toggle('on',t.id==='tab-'+b.dataset.tab)); if(b.dataset.tab==='claves') pintarClaves(); if(b.dataset.tab==='enviar') pintarModos(); window.scrollTo(0,0); });

// modos
$$('.modo').forEach(m=>m.addEventListener('click',()=>{ m.querySelector('input[type=radio]').checked=true; pintarModos(); }));
function modoActual(){ return document.querySelector('input[name=modo]:checked').value; }
function pintarModos(){
  const md=modoActual(); $$('.modo').forEach(m=>m.classList.toggle('on',m.dataset.modo===md));
  const cs=cargarContactos(), sel=$('#sContacto'), prev=sel.value; sel.innerHTML='';
  cs.forEach((c,i)=>{ const o=document.createElement('option'); o.value=i; o.textContent=c.nombre+' · '+c.fp; sel.append(o); });
  if(prev && prev<cs.length) sel.value=prev;
  sel.classList.toggle('oculto',!cs.length); $('#sinContactos').classList.toggle('oculto',!!cs.length);
  const id=cargarId(); $('#cFirmar').disabled=!id;
  $('#firmaNota').textContent = id ? 'como '+id.nombre : 'primero crea tu identidad en Mis claves';
  if(!id) $('#cFirmar').checked=false;
  actualizarBotonCifrar();
}
function actualizarBotonCifrar(){ const md=modoActual(); let ok=!!est.audio; if(md==='ecdh'&&!cargarContactos().length) ok=false; $('#bCifrar').disabled=!ok; }

// grabación
let rec=null, recStream=null, recChunks=[], recT0=0, recTimer=null, actx=null, anal=null;
function elegirMime(){ if(!window.MediaRecorder) return null; return ['audio/webm;codecs=opus','audio/mp4','audio/ogg;codecs=opus','audio/webm'].find(m=>MediaRecorder.isTypeSupported(m))||''; }
$('#bGrabar').onclick=async()=>{
  mostrar('#errGrab');
  const mime=elegirMime();
  if(mime===null||!navigator.mediaDevices){ mostrar('#errGrab','Este navegador no permite grabar. Elige un archivo de audio. (La grabación necesita abrir la app desde <b>https://</b> o como archivo en la PC).'); return; }
  try{ recStream=await navigator.mediaDevices.getUserMedia({audio:{echoCancellation:true,noiseSuppression:true}}); }
  catch(e){ mostrar('#errGrab','No se pudo usar el micrófono ('+e.name+'). Revisa el permiso del navegador. La grabación necesita <b>https://</b>.'); return; }
  const opRec=mime?{mimeType:mime}:{}; const kbps=+$('#sCalidad').value; if(kbps) opRec.audioBitsPerSecond=kbps*1000;
  rec=new MediaRecorder(recStream, opRec); recChunks=[];
  rec.ondataavailable=e=>{ if(e.data.size) recChunks.push(e.data); };
  rec.onstop=async()=>{
    const tipo=(rec.mimeType||mime||'audio/webm'); const blob=new Blob(recChunks,{type:tipo});
    recStream.getTracks().forEach(t=>t.stop()); if(actx){actx.close();actx=null;}
    const ext=tipo.includes('mp4')?'m4a':tipo.includes('ogg')?'ogg':'webm';
    await ponerAudio(new Uint8Array(await blob.arrayBuffer()), tipo.split(';')[0], 'nota_de_voz.'+ext);
  };
  rec.start(250); recT0=Date.now();
  $('#bGrabar').classList.add('oculto'); $('#bParar').classList.remove('oculto');
  recTimer=setInterval(()=>{ const s=Math.floor((Date.now()-recT0)/1000); $('#reloj').textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0'); },250);
  try{ actx=new AudioContext(); const src=actx.createMediaStreamSource(recStream); anal=actx.createAnalyser(); anal.fftSize=512; src.connect(anal);
    const d=new Uint8Array(anal.fftSize); const pinta=()=>{ if(!actx) { $('#nivel').style.width='0'; return; } anal.getByteTimeDomainData(d); let m=0; for(const x of d) m=Math.max(m,Math.abs(x-128)); $('#nivel').style.width=Math.min(100,m/1.1)+'%'; requestAnimationFrame(pinta); }; pinta(); }catch(e){}
};
$('#bParar').onclick=()=>{ if(rec&&rec.state!=='inactive') rec.stop(); clearInterval(recTimer); $('#bParar').classList.add('oculto'); $('#bGrabar').classList.remove('oculto'); $('#bGrabar').textContent='⏺ Grabar de nuevo'; };
$('#fAudio').onchange=async e=>{ const f=e.target.files[0]; if(!f) return; if(f.size>60*1048576){ mostrar('#errGrab','El audio pesa más de 60 MB.'); return; } await ponerAudio(new Uint8Array(await f.arrayBuffer()), f.type||'audio/mpeg', f.name); };
async function ponerAudio(bytes, mime, nombre){
  est.audio=bytes; est.mime=mime; est.nombre=nombre;
  const a=$('#aPrevia'); if(a.src) URL.revokeObjectURL(a.src); a.src=URL.createObjectURL(new Blob([bytes],{type:mime}));
  $('#audioInfo').classList.remove('oculto');
  $('#audioDatos').textContent=nombre+' · '+mime+' · '+kb(bytes.length)+' · SHA-256 '+hex((await sha256(bytes)).subarray(0,8))+'…';
  $('#resEnv').classList.add('oculto'); actualizarBotonCifrar();
}

// cifrar
$('#bCifrar').onclick=async()=>{
  mostrar('#errCif'); const b=$('#bCifrar'); b.disabled=true; const t=b.textContent; b.textContent='⏳ Cifrando…';
  try{
    const md=modoActual();
    const r=await cifrar({audio:est.audio, mime:est.mime, modo:md, minutos:+$('#sValidez').value, clave:$('#iClaveEnv').value, contacto:cargarContactos()[+$('#sContacto').value], firmar:$('#cFirmar').checked});
    est.res=r; pintarResultado(r);
  }catch(e){ mostrar('#errCif', e.message||String(e)); console.error(e); }
  b.textContent=t; b.disabled=false;
};
function nombreBase(){ const d=new Date(), p=n=>String(n).padStart(2,'0'); return 'audio_'+d.getFullYear()+p(d.getMonth()+1)+p(d.getDate())+'_'+p(d.getHours())+p(d.getMinutes()); }
function pintarResultado(r){
  est.nombreArch=nombreBase();
  const desc = r.h.modo==='token' ? 'Se descifra con el token de abajo hasta el '+fecha(r.h.exp)+'' : r.h.modo==='ecdh' ? 'Solo <b></b> puede descifrarlo con su clave privada.' : 'Se descifra con la contraseña acordada.';
  mostrar('#resResumen','✔ Audio cifrado: '+kb(r.archivo.length)+'. '+desc+(r.h.modo==='token'?'':'')+(r.firma.length?' Va firmado por ti.':''),'ok');
  if(r.h.modo==='ecdh') $('#resResumen b').textContent=r.h.para.n;
  // mapa de bytes
  const partes=[['Firma mágica',8,'#6b7280'],['Largos',8,'#9ca3af'],['Cabecera (AAD)',r.hdrBytes.length,'#2563eb'],['Firma ECDSA',r.firma.length,'#9333ea'],['Audio cifrado',r.ct.length-16,'#16a34a'],['Etiqueta GCM',16,'#dc2626']].filter(p=>p[1]);
  const tot=r.archivo.length, mapa=$('#mapaEnv'), ley=$('#leyEnv'); mapa.innerHTML=''; ley.innerHTML='';
  for(const [n,l,c] of partes){ const d=document.createElement('div'); d.style.background=c; d.style.flex=Math.max(l/tot,0.035)+' 0 0'; d.title=n+': '+l+' bytes'; d.textContent=l/tot>0.12?n:''; mapa.append(d); const s=document.createElement('span'); s.style.setProperty('--c',c); s.textContent=n+' '+l+' B'; ley.append(s); }
  // token
  $('#cajaToken').classList.toggle('oculto', r.h.modo!=='token');
  if(r.h.modo==='token'){ $('#tTexto').textContent=r.token.texto; $('#tExp').textContent=fecha(r.h.exp); $('#tKid').textContent=r.h.kid; dibujarQR($('#qrToken'), r.token.texto); }
  tabla('#inspEnv', r.det); mostrar('#notaCompartir'); pintarEnlace(r);
  $('#resEnv').classList.remove('oculto'); $('#resEnv').scrollIntoView({behavior:'smooth'});
}
$('#bDescBin').onclick=()=>descargar(est.res.archivo, est.nombreArch+'.cifrado');
$('#bDescTxt').onclick=()=>descargar(armadura(est.res.archivo), est.nombreArch+'.txt', 'text/plain');
$('#bCompartir').onclick=async()=>{
  const r=est.res, txt='Audio cifrado con AudioCifrado. Ábrelo en la app para escucharlo.';
  try{
    if(await compartirArchivo(new File([r.archivo], est.nombreArch+'.cifrado', {type:'application/octet-stream'}), txt)) return;
    if(await compartirArchivo(new File([armadura(r.archivo)], est.nombreArch+'.txt', {type:'text/plain'}), txt)){ mostrar('#notaCompartir','Este teléfono no deja compartir archivos <span class="mono">.cifrado</span>, así que se envió la versión <span class="mono">.txt</span> (mismo contenido en Base64).','info'); return; }
    mostrar('#notaCompartir','Este navegador no permite compartir archivos directamente. Descarga el <span class="mono">.cifrado</span> y adjúntalo en WhatsApp como <b>Documento</b> (📎 → Documento).','info');
  }catch(e){ if(e.name!=='AbortError') mostrar('#notaCompartir','No se pudo compartir ('+e.name+'). Descarga el archivo y adjúntalo en WhatsApp como Documento.','info'); }
};
$('#bCopTok').onclick=e=>copiar(est.res.token.texto, e.target);
$('#bCompTok').onclick=async()=>{ try{ if(navigator.share) await navigator.share({text:est.res.token.texto}); else await copiar(est.res.token.texto, $('#bCompTok')); }catch(e){} };
$('#bDescQR').onclick=async()=>descargar(await canvasAPng($('#qrToken')), 'token_'+est.nombreArch+'.png');
$('#bProbar').onclick=()=>{ cargarPaquete(est.res.archivo); if(est.res.token) $('#iToken').value=est.res.token.texto; if(est.res.h.modo==='clave') $('#iClaveRec').value=$('#iClaveEnv').value; document.querySelector('nav button[data-tab=recibir]').click(); };

// recibir
$('#fCifrado').onchange=async e=>{ const f=e.target.files[0]; if(!f) return; cargarPaquete(new Uint8Array(await f.arrayBuffer())); };
$('#bLeerArmado').onclick=()=>cargarPaquete(enc.encode($('#tArmado').value));
function cargarPaquete(bytes){
  mostrar('#errAbrir'); mostrar('#errDesc'); ['#cabRec','#credRec','#resRec'].forEach(s=>$(s).classList.add('oculto'));
  let paq; try{ paq=desempaquetar(leerBytesArchivo(bytes)); }catch(e){ mostrar('#errAbrir', e.message); return; }
  est.paq=paq; const h=paq.h;
  const modos={token:'Token temporal → HKDF-SHA256', clave:'Contraseña → PBKDF2-SHA256 ('+(h.iter||0).toLocaleString('es-EC')+' it.)', ecdh:'ECDH P-256 → HKDF-SHA256'};
  const filas=[['Cifrado', h.alg, false],['Derivación de clave', modos[h.modo]||h.modo, false],['Creado', fecha(h.creado), false],['Tipo y tamaño del audio', h.mime+' · '+kb(h.tam), false]];
  if(h.modo==='token'){ const v=Date.now()>new Date(h.exp).getTime(); filas.push(['Caducidad', fecha(h.exp)+(v?'  ⌛ CADUCADO':'  (vigente)'), false],['Huella del token esperado', h.kid]); }
  if(h.modo==='ecdh') filas.push(['Destinatario', h.para.n+' · '+h.para.fp, false]);
  filas.push(['Sal / IV', h.sal+' / '+h.iv]);
  tabla('#tCab', filas);
  const fr=$('#firmaRec');
  if(paq.firma.length){ const c=cargarContactos().find(x=>x.s===h.de.s), yo=cargarId(), soyYo=!!(yo&&yo.s===h.de.s);
    const quien=c?'tu contacto «'+esc(c.nombre)+'»':soyYo?'ti mismo':'alguien que se presenta como «'+esc(h.de.n)+'», pero <b>no está en tus contactos</b>';
    mostrar(fr,'✍️ Archivo firmado por '+quien+'. Huella '+esc(h.de.fp)+'. La firma se comprueba al descifrar.', (c||soyYo)?'info':'ojo'); }
  else mostrar(fr,'Sin firma: no hay prueba de quién lo envió.','ojo');
  $('#credToken').classList.toggle('oculto',h.modo!=='token'); $('#credClave').classList.toggle('oculto',h.modo!=='clave'); $('#credEcdh').classList.toggle('oculto',h.modo!=='ecdh');
  if(h.modo==='ecdh'){ const id=cargarId(); $('#credEcdh').textContent = id ? (id.e===h.para.e ? '✔ Este audio es para ti ('+id.nombre+'). Se usará tu clave privada ECDH guardada en este navegador.' : '✖ Este audio es para «'+h.para.n+'», no para tu identidad.') : 'Necesitas tu identidad en Mis claves para descifrarlo.'; }
  $('#cabRec').classList.remove('oculto'); $('#credRec').classList.remove('oculto');
}
$('#bDescifrar').onclick=async()=>{
  mostrar('#errDesc'); $('#resRec').classList.add('oculto'); const b=$('#bDescifrar'); b.disabled=true; const t=b.textContent; b.textContent='⏳ Descifrando…';
  try{
    const r=await descifrar(est.paq,{token:$('#iToken').value, clave:$('#iClaveRec').value, manip:$('#sManip').value, ignorarExp:$('#cIgnorarExp').checked});
    est.audioRec=r; const a=$('#aRec'); if(a.src) URL.revokeObjectURL(a.src); a.src=URL.createObjectURL(new Blob([r.audio],{type:r.h.mime}));
    mostrar('#resRecTxt', r.pasos.join('<br>'),'ok'); tabla('#inspRec', r.det);
    $('#resRec').classList.remove('oculto'); $('#resRec').scrollIntoView({behavior:'smooth'});
  }catch(e){ mostrar('#errDesc', (e.message||String(e)).replace(/[<>]/g,'')); console.error(e); }
  b.textContent=t; b.disabled=false;
};
$('#bDescAudio').onclick=()=>{ const m=est.audioRec.h.mime; const ext=m.includes('mp4')?'m4a':m.includes('ogg')?'ogg':m.includes('mpeg')?'mp3':m.includes('wav')?'wav':'webm'; descargar(new Blob([est.audioRec.audio],{type:m}),'audio_descifrado.'+ext); };
$('#bEscTok').onclick=()=>escanearQR(t=>{ $('#iToken').value=t.trim(); });
$('#fQRTok').onchange=async e=>{ const f=e.target.files[0]; if(!f) return; try{ $('#iToken').value=(await leerQRdeImagen(f)).trim(); mostrar('#errDesc'); }catch(x){ mostrar('#errDesc',x.message); } e.target.value=''; };
$('#bCerrarEsc').onclick=cerrarEscaner;

// claves
function pintarClaves(){
  const id=cargarId(); $('#sinId').classList.toggle('oculto',!!id); $('#conId').classList.toggle('oculto',!id);
  if(id){ const tj=armarTarjeta(id.nombre, unb64(id.e), unb64(id.s)); $('#idNombre').textContent=id.nombre; $('#idHuella').textContent=id.fp; $('#idTarjeta').textContent=tj; dibujarQR($('#qrId'), tj); }
  const l=$('#listaCont'); l.innerHTML=''; const cs=cargarContactos();
  if(!cs.length) l.innerHTML='<p style="color:var(--gr)">Sin contactos todavía.</p>';
  cs.forEach((c,i)=>{ const d=document.createElement('div'); d.className='contacto'; const x=document.createElement('div'); const b=document.createElement('b'); b.textContent=c.nombre; const s=document.createElement('small'); s.className='mono'; s.textContent='Huella '+c.fp; x.append(b,s); const del=document.createElement('button'); del.className='btn peq sec'; del.textContent='🗑'; del.title='Eliminar'; del.onclick=()=>{ const n=cargarContactos(); n.splice(i,1); guardarContactos(n); pintarClaves(); }; d.append(x,del); l.append(d); });
}
$('#bGenId').onclick=async()=>{ const n=$('#iNombre').value.trim(); if(!n){ $('#iNombre').focus(); return; } await generarId(n); pintarClaves(); };
$('#bBorrarId').onclick=()=>{ if(confirm('¿Borrar tu identidad? Ya no podrás descifrar los audios que te enviaron con tu clave pública.')){ localStorage.removeItem(ALM_ID); pintarClaves(); } };
$('#bCopId').onclick=e=>copiar($('#idTarjeta').textContent, e.target);
$('#bCompId').onclick=async()=>{ try{ const f=new File([await canvasAPng($('#qrId'))],'mi_clave_publica.png',{type:'image/png'}); const txt=$('#idTarjeta').textContent; if(navigator.canShare&&navigator.canShare({files:[f]})) await navigator.share({files:[f],text:txt}); else if(navigator.share) await navigator.share({text:txt}); else copiar(txt,$('#bCompId')); }catch(e){} };
$('#bDescQRId').onclick=async()=>descargar(await canvasAPng($('#qrId')),'mi_clave_publica.png');
async function agregarContacto(txt){
  try{ const c=await leerTarjeta(txt); const yo=cargarId(); if(yo&&yo.e===c.e) throw new Error('Esa es tu propia tarjeta.');
    const cs=cargarContactos(); const i=cs.findIndex(x=>x.e===c.e); if(i>=0) cs[i]=c; else cs.push(c); guardarContactos(cs);
    mostrar('#msgCont','✔ Contacto agregado. Confirma con esa persona que su huella es <b class="mono"></b>.','ok'); $('#msgCont b').textContent=c.fp; $('#tTarjeta').value=''; pintarClaves();
  }catch(e){ mostrar('#msgCont', e.message); }
}
$('#bAgregar').onclick=()=>agregarContacto($('#tTarjeta').value);
$('#bEscId').onclick=()=>escanearQR(agregarContacto);
$('#fQRId').onchange=async e=>{ const f=e.target.files[0]; if(!f) return; try{ await agregarContacto(await leerQRdeImagen(f)); }catch(x){ mostrar('#msgCont',x.message); } e.target.value=''; };

if(!window.isSecureContext || !crypto.subtle){ document.querySelector('main').insertAdjacentHTML('afterbegin','<div class="aviso mal">Este navegador no ofrece Web Crypto en esta página. Abre la app desde <b>https://</b> o como archivo local en la PC.</div>'); }
pintarModos();

/* ---------- PWA y versión nativa (Capacitor) ---------- */
const NATIVO = !!(window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform());
if('serviceWorker' in navigator && /^https?:$/.test(location.protocol) && !NATIVO){
  navigator.serviceWorker.register('sw.js').catch(()=>{});
}
// La app de Android llama a esta función cuando se abre o se comparte un archivo desde WhatsApp.
window.abrirArchivoNativo = (b64txt, nombre) => {
  document.querySelector('nav button[data-tab=recibir]').click();
  cargarPaquete(unb64(b64txt));
};
async function compartirNativo(bytes, nombre, texto){
  const C = window.Capacitor; if(!C || !C.nativePromise) return false;
  const r = await C.nativePromise('Filesystem','writeFile',{path:nombre, data:b64(bytes), directory:'CACHE'});
  await C.nativePromise('Share','share',{title:nombre, text:texto, files:[r.uri], dialogTitle:'Enviar audio cifrado'});
  return true;
}
if(NATIVO){
  const viejo = $('#bCompartir').onclick;
  $('#bCompartir').onclick = async () => {
    try{ if(await compartirNativo(est.res.archivo, est.nombreArch+'.cifrado', 'Audio cifrado con AudioCifrado. Ábrelo en la app para escucharlo.')) return; }
    catch(e){ if(!/cancel/i.test(e.message||'')) mostrar('#notaCompartir','No se pudo compartir: '+(e.message||e),'info'); return; }
    viejo();
  };
  $('#bDescQR').onclick = async () => { try{ const u=new Uint8Array(await (await canvasAPng($('#qrToken'))).arrayBuffer()); await compartirNativo(u,'token_'+est.nombreArch+'.png','Token para descifrar el audio'); }catch(e){} };
  const t=document.querySelector('#tab-recibir .card p'); if(t) t.innerHTML='En WhatsApp toca el documento <span class="mono">.cifrado</span> y elige <b>AudioCifrado</b> en «Abrir con», o compártelo a la app. También puedes elegirlo aquí.';
}
// Texto compartido a la app de Android (por ejemplo, el token o una tarjeta pública).
window.recibirTextoNativo = txt => {
  const t = String(txt||'');
  if(/AT1-[A-Za-z0-9_-]{43}/.test(t)){ document.querySelector('nav button[data-tab=recibir]').click(); $('#iToken').value=t.match(/AT1-[A-Za-z0-9_-]{43}/)[0]; return; }
  if(/AP1-/.test(t)){ document.querySelector('nav button[data-tab=claves]').click(); $('#tTarjeta').value=t.match(/AP1-[A-Za-z0-9_-]+/)[0]; agregarContacto($('#tTarjeta').value); return; }
  if(/BEGIN AUDIO CIFRADO/.test(t)){ document.querySelector('nav button[data-tab=recibir]').click(); cargarPaquete(enc.encode(t)); }
};

/* ---------- enviar y recibir por enlace ----------
   El archivo cifrado viaja en el fragmento (#a=...) de la URL. El navegador nunca envía el
   fragmento al servidor: GitHub Pages solo entrega la app, no ve el audio cifrado. */
const URL_PUBLICA = (location.protocol==='https:' && !NATIVO) ? location.origin+location.pathname : 'https://fleon-hub.github.io/audiocifrado/';
const MAX_ENLACE = 60000; // WhatsApp corta los mensajes de más de ~65 000 caracteres
function enlaceDe(bytes){ return URL_PUBLICA+'#a='+b64u(bytes); }
function pintarEnlace(r){
  const url=enlaceDe(r.archivo), b=$('#bEnlace'), n=$('#notaEnlace');
  b.disabled = url.length>MAX_ENLACE;
  n.textContent = url.length>MAX_ENLACE
    ? 'Este audio es largo para un enlace ('+url.length.toLocaleString('es-EC')+' caracteres; WhatsApp admite unos 60 000). Envía el archivo, o graba en calidad «Voz» hasta ~20 s.'
    : 'Enlace de '+url.length.toLocaleString('es-EC')+' caracteres. Quien lo toque en WhatsApp abre la app con el audio ya cargado; igual necesitará el token, la contraseña o su clave.';
}
$('#bEnlace').onclick=async()=>{
  const url=enlaceDe(est.res.archivo), txt='🔐 Audio cifrado. Toca para abrirlo en AudioCifrado:\n'+url;
  try{ if(navigator.share){ await navigator.share({text:txt}); return; } }catch(e){ if(e.name==='AbortError') return; }
  await copiar(txt, $('#bEnlace')); mostrar('#notaCompartir','Enlace copiado. Pégalo en el chat de WhatsApp.','info');
};
function recibirBytes(u, origen){
  document.querySelector('nav button[data-tab=recibir]').click();
  cargarPaquete(u);
  if(origen && !$('#cabRec').classList.contains('oculto')) mostrar('#errAbrir', '📥 Archivo recibido '+origen+'. Ahora entrega la clave y pulsa Descifrar.', 'ok');
}
function leerHash(){
  const m=location.hash.match(/^#(?:a|archivo)=([\s\S]+)$/); if(!m) return;
  history.replaceState(null,'',location.pathname+location.search);
  let u; try{ u=unb64u(decodeURIComponent(m[1]).replace(/\s+/g,'')); }catch(e){ document.querySelector('nav button[data-tab=recibir]').click(); mostrar('#errAbrir','El enlace está incompleto o dañado.'); return; }
  recibirBytes(u, 'desde un enlace');
}
window.addEventListener('hashchange', leerHash); leerHash();
// Android con la app web instalada: «Compartir → AudioCifrado» (share_target del manifest).
(async()=>{
  if(!/[?&]recibido=1/.test(location.search) || !('caches' in window)) return;
  history.replaceState(null,'',location.pathname);
  const c=await caches.open('audiocifrado-compartido');
  const f=await c.match('./__compartido'), t=await c.match('./__compartido_txt');
  await c.delete('./__compartido'); await c.delete('./__compartido_txt');
  if(f) recibirBytes(new Uint8Array(await f.arrayBuffer()), 'desde Compartir');
  else if(t) window.recibirTextoNativo(await t.text());
})();
// PC con la app instalada: doble clic en un .cifrado (file_handlers del manifest).
if('launchQueue' in window) launchQueue.setConsumer(async p=>{ if(p.files && p.files.length){ const f=await p.files[0].getFile(); recibirBytes(new Uint8Array(await f.arrayBuffer()), 'al abrir '+f.name); } });
