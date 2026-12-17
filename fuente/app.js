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

/* ---------- algoritmos ----------
   Los "modernos" usan una clave de 128 o 256 bits derivada del token, de ECDH o de la contraseña.
   Los "tradicionales" están aquí a propósito, para romperlos en clase. */
const ALGS = {
  'AES-256-GCM':      {grupo:'moderno', klen:32, iv:12, bits:256, auth:true,  nombre:'AES-256-GCM', nivel:'Muy alto',
    desc:'Cifrado autenticado con clave de 256 bits. Es lo que usan TLS 1.3, Signal y WhatsApp. Detecta cualquier cambio.'},
  'AES-128-GCM':      {grupo:'moderno', klen:16, iv:12, bits:128, auth:true,  nombre:'AES-128-GCM', nivel:'Alto',
    desc:'Igual que el anterior con clave de 128 bits. Sigue fuera del alcance de la fuerza bruta; frente a un computador cuántico (Grover) bajaría a ~64 bits.'},
  'AES-256-CBC-HMAC': {grupo:'moderno', klen:64, iv:16, bits:256, auth:true,  nombre:'AES-256-CBC + HMAC-SHA256', nivel:'Muy alto',
    desc:'Esquema clásico «cifrar y luego autenticar» (TLS 1.2, IPsec). Dos claves: una para AES-CBC y otra para el HMAC.'},
  'AES-256-CBC':      {grupo:'sinauth', klen:32, iv:16, bits:256, auth:false, nombre:'AES-256-CBC sin autenticación', nivel:'Clave fuerte, integridad nula',
    desc:'La clave no se puede adivinar, pero nadie comprueba que el archivo llegue intacto. Se puede alterar sin que se note, y el relleno PKCS#7 abre la puerta al ataque de oráculo de relleno.'},
  'AES-256-CTR':      {grupo:'sinauth', klen:32, iv:16, bits:256, auth:false, nombre:'AES-256-CTR sin autenticación', nivel:'Clave fuerte, integridad nula',
    desc:'Cifrado de flujo con AES. Cambiar un bit del cifrado cambia exactamente ese bit del audio: es maleable.'},
  'PIN4':             {grupo:'trad', bits:13.3, iv:12, auth:true, nombre:'PIN de 4 dígitos (SHA-256 sin sal) + AES-GCM', nivel:'Muy bajo',
    desc:'El algoritmo es fuerte, pero la clave sale de un PIN: solo hay 10 000 posibilidades. La etiqueta GCM le avisa al atacante cuándo acertó.', etiqueta:'PIN de 4 dígitos', ph:'Ej.: 4821'},
  'XOR':              {grupo:'trad', bits:0, auth:false, nombre:'XOR con palabra clave repetida (Vigenère de bytes)', nivel:'Nulo',
    desc:'Cada byte del audio se combina con la palabra clave, que se repite. Los ceros del formato de audio delatan la clave por análisis de frecuencias.', etiqueta:'Palabra clave', ph:'Ej.: cenestur'},
  'CESAR':            {grupo:'trad', bits:8, auth:false, nombre:'César de bytes (desplazamiento)', nivel:'Nulo',
    desc:'Suma un número fijo a cada byte. Solo hay 255 claves: se prueban todas en milisegundos.', etiqueta:'Desplazamiento (1 a 255)', ph:'Ej.: 13'},
};
const algDe = h => h.alg || 'AES-256-GCM';

async function hkdfN(ikm, sal, info, n){
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:sal,info:enc.encode(info)}, base, n*8));
}
async function pbkdf2N(pass, sal, iter, n){
  const base = await subtle.importKey('raw', enc.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:sal,iterations:iter}, base, n*8));
}
const imp = (raw, name, usos) => subtle.importKey('raw', raw, name, false, usos);

/** Cifra pt con el algoritmo alg. raw es la clave (bytes), iv el vector inicial, aad los datos autenticados. */
async function cifrarAlg(alg, raw, iv, aad, pt){
  switch(alg){
    case 'AES-256-GCM': case 'AES-128-GCM': case 'PIN4':
      return new Uint8Array(await subtle.encrypt({name:'AES-GCM', iv, additionalData:aad, tagLength:128}, await imp(raw,'AES-GCM',['encrypt']), pt));
    case 'AES-256-CBC-HMAC': {
      const c = new Uint8Array(await subtle.encrypt({name:'AES-CBC', iv}, await imp(raw.subarray(0,32),'AES-CBC',['encrypt']), pt));
      const mac = new Uint8Array(await subtle.sign('HMAC', await imp(raw.subarray(32),{name:'HMAC',hash:'SHA-256'},['sign']), concat(aad, iv, c)));
      return concat(c, mac); }
    case 'AES-256-CBC': return new Uint8Array(await subtle.encrypt({name:'AES-CBC', iv}, await imp(raw,'AES-CBC',['encrypt']), pt));
    case 'AES-256-CTR': return new Uint8Array(await subtle.encrypt({name:'AES-CTR', counter:iv, length:64}, await imp(raw,'AES-CTR',['encrypt']), pt));
    case 'XOR': { const o=new Uint8Array(pt.length), n=raw.length; for(let i=0;i<pt.length;i++) o[i]=pt[i]^raw[i%n]; return o; }
    case 'CESAR': { const k=raw[0], o=new Uint8Array(pt.length); for(let i=0;i<pt.length;i++) o[i]=(pt[i]+k)&255; return o; }
  }
  throw new Error('Algoritmo desconocido: '+alg);
}
/** Descifra. Lanza Error con un mensaje didáctico si la autenticación falla. */
async function descifrarAlg(alg, raw, iv, aad, ct){
  try{
    switch(alg){
      case 'AES-256-GCM': case 'AES-128-GCM': case 'PIN4':
        return new Uint8Array(await subtle.decrypt({name:'AES-GCM', iv, additionalData:aad, tagLength:128}, await imp(raw,'AES-GCM',['decrypt']), ct));
      case 'AES-256-CBC-HMAC': {
        if(ct.length<48) throw new Error('corto');
        const c=ct.subarray(0,ct.length-32), mac=ct.subarray(ct.length-32);
        const ok=await subtle.verify('HMAC', await imp(raw.subarray(32),{name:'HMAC',hash:'SHA-256'},['verify']), mac, concat(aad, iv, c));
        if(!ok) throw Object.assign(new Error('hmac'),{tipo:'hmac'});
        return new Uint8Array(await subtle.decrypt({name:'AES-CBC', iv}, await imp(raw.subarray(0,32),'AES-CBC',['decrypt']), c)); }
      case 'AES-256-CBC':
        try{ return new Uint8Array(await subtle.decrypt({name:'AES-CBC', iv}, await imp(raw,'AES-CBC',['decrypt']), ct)); }
        catch(e){ throw Object.assign(new Error('relleno'),{tipo:'relleno'}); }
      case 'AES-256-CTR': return new Uint8Array(await subtle.decrypt({name:'AES-CTR', counter:iv, length:64}, await imp(raw,'AES-CTR',['decrypt']), ct));
      case 'XOR': case 'CESAR': {
        if(alg==='CESAR'){ const k=raw[0], o=new Uint8Array(ct.length); for(let i=0;i<ct.length;i++) o[i]=(ct[i]-k)&255; return o; }
        return cifrarAlg('XOR', raw, null, null, ct); }
    }
  }catch(e){
    if(e.tipo==='hmac') throw new Error('🛑 El HMAC-SHA256 no coincide: o la clave es incorrecta, o la cabecera o el audio fueron alterados. No se descifra nada.');
    if(e.tipo==='relleno') throw new Error('🧱 Error de relleno PKCS#7: la clave es incorrecta o el último bloque fue alterado. Si un atacante puede distinguir este error de otros, tiene un «oráculo de relleno» y puede descifrar el archivo byte a byte sin la clave.');
    throw new Error('🛑 AES-GCM rechazó el archivo: la etiqueta de autenticación no coincide. O la clave es incorrecta, o la cabecera o el audio cifrado fueron alterados. No se entrega ningún byte.');
  }
  throw new Error('Algoritmo desconocido: '+alg);
}
/** Clave de los algoritmos tradicionales a partir de lo que escribe el usuario. */
async function claveTradicional(alg, txt){
  txt=(txt||'').trim();
  if(alg==='PIN4'){ if(!/^\d{4}$/.test(txt)) throw new Error('El PIN debe tener exactamente 4 dígitos.'); return sha256(enc.encode(txt)); }
  if(alg==='XOR'){ if(!txt) throw new Error('Escribe la palabra clave.'); return enc.encode(txt); }
  if(alg==='CESAR'){ const k=parseInt(txt,10); if(!(k>=1&&k<=255)) throw new Error('El desplazamiento debe ser un número entre 1 y 255.'); return new Uint8Array([k]); }
}

/* ---------- cifrar ---------- */
async function cifrar(o){
  const t0=ahora(), det=[], alg=o.alg||'AES-256-GCM', A=ALGS[alg];
  const sal=rnd(16), iv=A.iv?rnd(A.iv):null;
  const h={v:1, app:'AudioCifrado', alg, mime:o.mime, tam:o.audio.length, creado:new Date().toISOString()};
  if(A.grupo!=='trad') h.sal=b64(sal);
  if(iv) h.iv=b64(iv);
  let raw, extra={};
  if(A.grupo==='trad'){
    h.modo='tradicional';
    if(alg==='PIN4') h.kdf='SHA-256 sin sal';
    raw=await claveTradicional(alg, o.claveTrad);
    det.push(['Clave usada', alg==='CESAR'?'desplazamiento '+raw[0]:alg==='XOR'?'«'+o.claveTrad.trim()+'» = '+hex(raw)+' ('+raw.length+' bytes que se repiten)':'SHA-256(«'+o.claveTrad.trim()+'») = '+hex(raw)]);
  } else if(o.modo==='token'){
    const tk=o.token||nuevoToken();
    h.modo='token'; h.kdf='HKDF-SHA256'; h.exp=new Date(Date.now()+o.minutos*60000).toISOString(); h.kid=await huella(tk.bytes);
    raw=await hkdfN(tk.bytes, sal, infoToken(h), A.klen);
    extra.token=tk; det.push(['Token (32 bytes aleatorios)', hex(tk.bytes)],['Huella del token (SHA-256)', h.kid],['info de HKDF', infoToken(h), false]);
  } else if(o.modo==='clave'){
    if(!o.clave) throw new Error('Escribe la contraseña acordada.');
    h.modo='clave'; h.kdf='PBKDF2-SHA256'; h.iter=PBKDF2_ITER;
    const t1=ahora(); raw=await pbkdf2N(o.clave, sal, PBKDF2_ITER, A.klen);
    det.push(['Iteraciones PBKDF2', PBKDF2_ITER.toLocaleString('es-EC')+' ('+Math.round(ahora()-t1)+' ms en este equipo)', false]);
  } else {
    const c=o.contacto; if(!c) throw new Error('Elige un contacto.');
    const eph=await subtle.generateKey(ECDH, true, ['deriveBits']);
    const ephRaw=new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
    h.modo='ecdh'; h.kdf='ECDH-P256+HKDF-SHA256'; h.eph=b64(ephRaw); h.para={n:c.nombre, fp:c.fp, e:c.e};
    const comp=new Uint8Array(await subtle.deriveBits({name:'ECDH', public:await pubECDH(unb64(c.e))}, eph.privateKey, 256));
    raw=await hkdfN(comp, sal, infoEcdh(h), A.klen);
    det.push(['Clave pública efímera (emisor)', cortoHex(ephRaw)],['Clave pública del receptor', cortoHex(unb64(c.e))],['Secreto ECDH compartido (coordenada x)', hex(comp)]);
  }
  const id=o.firmar?cargarId():null;
  if(id) h.de={n:id.nombre, e:id.e, s:id.s, fp:id.fp};
  const hdrBytes=enc.encode(JSON.stringify(h)), aad=concat(MAGIC,hdrBytes);
  const ct=await cifrarAlg(alg, raw, iv, aad, o.audio);
  let firma=new Uint8Array(0);
  if(id){ const k=await subtle.importKey('jwk', id.privS, ECDSA, false, ['sign']); firma=new Uint8Array(await subtle.sign({name:'ECDSA',hash:'SHA-256'}, k, concat(aad,ct))); }
  const archivo=empaquetar(hdrBytes, firma, ct);
  const tl=tagLen(alg);
  det.unshift(['Algoritmo', A.nombre+' · nivel: '+A.nivel, false]);
  if(h.sal) det.splice(1,0,['Sal (16 bytes)', hex(sal)]);
  if(iv) det.splice(h.sal?2:1,0,['IV / nonce ('+iv.length+' bytes)', hex(iv)]);
  if(A.grupo!=='trad') det.push(['Clave derivada ('+raw.length*8+' bits)', hex(raw)+'  ← solo se muestra para la clase']);
  det.push(['Audio original', kb(o.audio.length)+' · '+cortoHex(o.audio,12)],
    ['Audio cifrado', kb(ct.length-tl)+' · '+cortoHex(ct.subarray(0,ct.length-tl),12)]);
  if(tl) det.push([alg==='AES-256-CBC-HMAC'?'HMAC-SHA256 (32 bytes)':'Etiqueta GCM (16 bytes)', hex(ct.subarray(ct.length-tl))]);
  else det.push(['Autenticación', 'ninguna: nadie comprobará si el archivo fue alterado', false]);
  det.push(['Firma ECDSA', firma.length? cortoHex(firma,16) : 'sin firma'],
    ['Cabecera (AAD)', JSON.stringify(h), false],
    ['Tiempo total', Math.round(ahora()-t0)+' ms', false]);
  return {archivo, h, hdrBytes, firma, ct, det, ...extra};
}
const tagLen = alg => alg==='AES-256-CBC-HMAC'?32 : (alg==='AES-256-GCM'||alg==='AES-128-GCM'||alg==='PIN4')?16 : 0;

/** Obtiene la clave del receptor (sin descifrar). */
async function claveReceptor(hh, o, det){
  const alg=algDe(hh), A=ALGS[alg];
  if(A.grupo==='trad') return claveTradicional(alg, o.claveTrad);
  if(hh.modo==='token'){
    const tb=leerToken(o.token); const kid=await huella(tb);
    if(hh.kid && kid!==hh.kid) throw new Error('🎟️ Ese token no corresponde a este audio (huella '+kid+', se esperaba '+hh.kid+').');
    det.push(['Huella del token', kid],['info de HKDF', infoToken(hh), false]);
    return hkdfN(tb, unb64(hh.sal), infoToken(hh), A.klen);
  }
  if(hh.modo==='clave'){
    if(!o.clave) throw new Error('Escribe la contraseña acordada.');
    const t1=ahora(); const r=await pbkdf2N(o.clave, unb64(hh.sal), hh.iter, A.klen);
    det.push(['PBKDF2', hh.iter.toLocaleString('es-EC')+' iteraciones, '+Math.round(ahora()-t1)+' ms', false]); return r;
  }
  if(hh.modo==='ecdh'){
    const id=cargarId(); if(!id) throw new Error('Este audio se cifró para una clave pública. Necesitas tu identidad (pestaña Mis claves) en este mismo navegador.');
    if(hh.para.e!==id.e) throw new Error('Este audio se cifró para «'+hh.para.n+'» (huella '+hh.para.fp+'), no para tu identidad ('+id.fp+').');
    const priv=await subtle.importKey('jwk', id.privE, ECDH, false, ['deriveBits']);
    const comp=new Uint8Array(await subtle.deriveBits({name:'ECDH', public:await pubECDH(unb64(hh.eph))}, priv, 256));
    det.push(['Clave pública efímera recibida', cortoHex(unb64(hh.eph))],['Secreto ECDH recalculado', hex(comp)]);
    return hkdfN(comp, unb64(hh.sal), infoEcdh(hh), A.klen);
  }
  throw new Error('Modo desconocido: '+hh.modo);
}

/* ---------- descifrar ---------- */
async function descifrar(paq, o){
  const {h, firma} = paq; let {hdrBytes, ct} = paq; const det=[], pasos=[], alg=algDe(h), A=ALGS[alg], tl=tagLen(alg);
  if(o.manip==='ct'){ ct=ct.slice(); ct[Math.floor((ct.length-tl)/2)]^=1; pasos.push('Laboratorio: se invirtió 1 bit en el centro del audio cifrado.'); }
  if(o.manip==='tag'){ ct=ct.slice(); ct[ct.length-1]^=0x80; pasos.push('Laboratorio: se invirtió 1 bit del último byte ('+(tl?'la etiqueta':'el último bloque')+').'); }
  let hh=h;
  if(o.manip==='exp'){ hh=JSON.parse(JSON.stringify(h)); const base=hh.exp?new Date(hh.exp):new Date(); hh.exp=new Date(base.getTime()+30*86400000).toISOString(); hdrBytes=enc.encode(JSON.stringify(hh)); pasos.push('Laboratorio: la caducidad de la cabecera se cambió a '+fecha(hh.exp)+'.'); }
  const aad=concat(MAGIC,hdrBytes);
  if(firma.length){
    if(!hh.de) throw new Error('El archivo trae una firma pero no la clave del firmante.');
    const ok=await subtle.verify({name:'ECDSA',hash:'SHA-256'}, await pubECDSA(unb64(hh.de.s)), firma, concat(aad,ct));
    if(!ok) throw new Error('❌ La firma ECDSA no es válida: el archivo fue modificado después de firmarse. No se descifra.');
    pasos.push('✔ Firma ECDSA válida.'); det.push(['Firma verificada con la clave de', hh.de.n+' · huella '+hh.de.fp, false]);
  }
  if(hh.modo==='token'){
    const vencido = Date.now() > new Date(hh.exp).getTime();
    if(vencido && !o.ignorarExp) throw new Error('⌛ El token caducó el '+fecha(hh.exp)+'; pide al remitente un audio nuevo.');
    if(vencido) pasos.push('⚠ El token había caducado, pero se ignoró la fecha (modo laboratorio).');
  }
  const raw=await claveReceptor(hh, o, det);
  det.unshift(['Algoritmo', A.nombre, false]);
  if(A.grupo!=='trad') det.push(['Clave derivada', hex(raw)]);
  const iv=hh.iv?unb64(hh.iv):null;
  const audio=await descifrarAlg(alg, raw, iv, aad, ct);
  if(A.auth) pasos.push('✔ '+(alg==='AES-256-CBC-HMAC'?'HMAC correcto':'Etiqueta GCM correcta')+': el audio y la cabecera llegaron intactos.');
  else {
    if(o.manip){ // comparar con el original para mostrar el daño que nadie detectó
      let dif=0; try{ const orig=await descifrarAlg(alg, raw, iv, concat(MAGIC,paq.hdrBytes), paq.ct); for(let i=0;i<Math.min(orig.length,audio.length);i++) if(orig[i]!==audio[i]) dif++; }catch(e){}
      pasos.push('⚠ Se descifró SIN detectar la manipulación: '+dif+' byte(s) del audio cambiaron y la app no se enteró.');
    } else pasos.push('⚠ Descifrado, pero este algoritmo no comprueba la integridad: si alguien hubiera alterado el archivo, no lo sabrías.');
  }
  det.push(['Audio descifrado', kb(audio.length)+' · '+hh.mime, false]);
  return {audio, pasos, det, h:hh};
}


/* ---------- ataques (pestaña Recibir → Atacar sin la clave) ---------- */
const FIRMAS=[['WebM',[0x1A,0x45,0xDF,0xA3],0],['Ogg',[0x4F,0x67,0x67,0x53],0],['WAV',[0x52,0x49,0x46,0x46],0],['MP3 con ID3',[0x49,0x44,0x33],0],['MP4/M4A',[0x66,0x74,0x79,0x70],4],['FLAC',[0x66,0x4C,0x61,0x43],0]];
function formatoDe(u){ for(const [n,f,off] of FIRMAS) if(u.length>off+f.length && f.every((b,i)=>u[off+i]===b)) return n; if(u.length>2 && u[0]===0xFF && (u[1]&0xE0)===0xE0) return 'MP3'; return null; }
function cribsPara(mime){
  const hx=t=>t.match(/../g).map(x=>x==='??'?null:parseInt(x,16));
  const l=[];
  if(/webm/.test(mime)) l.push({nombre:'cabecera WebM típica de Chrome/Android', p:hx('1a45dfa39f4286810142f7810142f2810442f381084282847765626d42878104428581021853806701ffffffffffffff1549a966992ad7b1830f42404d80864368726f6d655741864368726f6d651654ae6bbfaebdd7810173c587'+'??'.repeat(7)+'8381028686415f4f50555363a2934f707573486561640101000080bb0000000000e18db584473b80009f8101626481201f43b67501ffffffffffffffe78100a3')},
                         {nombre:'cabecera EBML genérica de WebM', p:hx('1a45dfa39f4286810142f7810142f2810442f381084282847765626d4287810442858102185380')});
  if(/mp4|m4a|aac/.test(mime)) l.push({nombre:'caja ftyp de MP4', p:hx('000000??66747970')});
  if(/ogg/.test(mime)) l.push({nombre:'página inicial de Ogg Opus', p:hx('4f67675300020000000000000000'+'??'.repeat(4)+'00000000'+'??'.repeat(4)+'01134f707573486561640101')});
  if(/wav/.test(mime)) l.push({nombre:'cabecera RIFF/WAVE', p:hx('52494646????????57415645666d74201000000001000100')});
  if(/mpeg|mp3/.test(mime)) l.push({nombre:'etiqueta ID3', p:hx('494433')});
  return l;
}
const esperar = () => new Promise(r=>setTimeout(r,0));
function potencia10(log10){ if(log10<3) return Math.round(10**log10).toLocaleString('es-EC'); const e=Math.floor(log10), m=10**(log10-e); return m.toFixed(1)+' × 10^'+e; }
function tiempoHumano(seg){
  if(seg<1) return Math.max(1,Math.round(seg*1000))+' ms'; if(seg<120) return seg.toFixed(1)+' s'; if(seg<7200) return (seg/60).toFixed(1)+' min';
  if(seg<172800) return (seg/3600).toFixed(1)+' h'; const a=seg/31557600; if(a<2) return (seg/86400).toFixed(0)+' días';
  return potencia10(Math.log10(a))+' años';
}
function estimar(bits, porSeg){
  const lg = (bits-1)*Math.log10(2) - Math.log10(porSeg); // intentos esperados: la mitad del espacio
  const seg = 10**Math.min(lg,300); const anios = lg - Math.log10(31557600);
  const granja = lg - 16 - Math.log10(31557600); // 10^6 GPU × 10^10 claves/s
  return 'Espacio de claves: 2^'+(Math.round(bits*10)/10)+'. A este ritmo, encontrar la clave tomaría en promedio '+(lg<15?tiempoHumano(seg):potencia10(anios)+' años')+
    '. Con un millón de GPU probando 10^10 claves por segundo cada una: '+(granja< -6?'menos de un segundo':granja<0?tiempoHumano(10**(granja)*31557600):potencia10(granja)+' años')+'. (El universo tiene ~1.4 × 10^10 años.)';
}
const DICCIONARIO=['123456','password','12345678','qwerty','123456789','12345','1234','111111','1234567','dragon','123123','abc123','football','monkey','letmein','shadow','master','666666','qwertyuiop','1234567890','superman','654321','000000','qazwsx','123qwe','trustno1','iloveyou','admin','password1','hola123','contraseña','clave','clave123','teamo','ecuador','ecuador2026','quito','quito2026','cenestur','Cenestur2026','cenestur2026','criptografia','seguridad','whatsapp','audio','secreto','freddy','estudiante','docente','barcelona'];

async function atacar(paq, log, prog){
  const h=paq.h, alg=algDe(h), A=ALGS[alg], ct=paq.ct, t0=ahora(), aad=concat(MAGIC,paq.hdrBytes);
  if(paq.firma.length) log('ℹ El archivo está firmado: la firma prueba quién lo envió, pero no oculta nada. El ataque va contra el cifrado.');
  if(alg==='CESAR'){
    log('Ataque de fuerza bruta: hay solo 255 desplazamientos posibles. Para saber cuál es el correcto uso un «texto conocido»: todo archivo '+h.mime+' empieza con una firma fija.');
    for(let k=1;k<=255;k++){
      const pr=new Uint8Array(16); for(let i=0;i<16;i++) pr[i]=(ct[i]-k)&255;
      const f=formatoDe(pr);
      if(f){ log('✔ Desplazamiento '+k+': los primeros bytes quedan '+hex(pr.subarray(0,8))+' = firma de '+f+'. Intentos: '+k+', tiempo: '+Math.round(ahora()-t0)+' ms.');
        return {audio:await descifrarAlg('CESAR', new Uint8Array([k]), null, null, ct), clave:'desplazamiento '+k}; }
    }
    log('✖ Ningún desplazamiento dio una firma conocida.'); return null;
  }
  if(alg==='XOR'){
    log('Ataque de texto conocido. La cabecera del archivo dice que el audio es '+h.mime+', y esos formatos empiezan siempre con los mismos bytes (en WebM, los primeros ~160 bytes casi no cambian entre grabaciones). Como C = P ⊕ K, entonces K = C ⊕ P en cada byte conocido.');
    const cribs=cribsPara(h.mime);
    if(est.audio && est.mime===h.mime) cribs.push({nombre:'mi propia grabación en este navegador', p:Array.from(est.audio.subarray(0,160))});
    for(const cr of cribs){
      const P=cr.p, conocidos=P.filter(x=>x!==null).length; if(conocidos<6) continue;
      for(let p=1;p<=Math.min(32,Math.floor(conocidos/2));p++){
        const cl=new Uint8Array(p); let acuerdo=0, total=0;
        for(let j=0;j<p;j++){ const votos=new Map(); for(let i=j;i<P.length&&i<ct.length;i+=p){ if(P[i]===null) continue; const k=ct[i]^P[i]; votos.set(k,(votos.get(k)||0)+1); total++; }
          let m=0,bv=0; for(const [k,v] of votos) if(v>m){m=v;bv=k;} cl[j]=bv; acuerdo+=m; }
        if(!total || acuerdo/total<0.9) continue;
        const pr=await descifrarAlg('XOR', cl, null, null, ct.subarray(0,16)); const f=formatoDe(pr); if(!f) continue;
        let txt=''; try{ txt=new TextDecoder('utf-8',{fatal:true}).decode(cl); }catch(e){}
        log('Texto conocido usado: '+cr.nombre+' ('+conocidos+' bytes). Para un largo de clave '+p+', el '+(100*acuerdo/total).toFixed(0)+'% de los bytes conocidos coincide en una misma clave.\n✔ Clave recuperada: '+(txt?'«'+txt+'» ':'')+'('+hex(cl)+'). Comprobación: el inicio descifrado es la firma de '+f+'. Tiempo: '+Math.round(ahora()-t0)+' ms.');
        return {audio:await descifrarAlg('XOR', cl, null, null, ct), clave:txt?'«'+txt+'»':hex(cl)};
      }
    }
    log('✖ No encontré la clave. Con este formato hay pocos bytes conocidos: la clave es más larga que la mitad del texto conocido. Graba primero un audio en este navegador (pestaña Enviar) y vuelve a intentar: el atacante usa su propia grabación como texto conocido.'); return null;
  }
  if(alg==='PIN4'){
    log('Fuerza bruta sobre el PIN: 10 000 posibilidades. La etiqueta GCM le dice al atacante si acertó, así que no necesita saber nada del audio.');
    const iv=unb64(h.iv);
    for(let p=0;p<10000;p++){
      const pin=String(p).padStart(4,'0'); const raw=await sha256(enc.encode(pin));
      try{ const audio=await descifrarAlg('PIN4', raw, iv, aad, ct); log('✔ PIN encontrado: '+pin+' tras '+(p+1).toLocaleString('es-EC')+' intentos en '+tiempoHumano((ahora()-t0)/1000)+'.'); prog(1); return {audio, clave:'PIN '+pin}; }
      catch(e){}
      if(p%250===0){ prog(p/10000); await esperar(); }
    }
    log('✖ No apareció ningún PIN.'); return null;
  }
  // Algoritmos modernos: no hay atajo matemático conocido. Medimos y estimamos.
  if(A.grupo==='sinauth') log('⚠ '+A.nombre+': la clave no se puede adivinar, pero el archivo se puede alterar sin que el receptor lo note. Pruébalo en el «Laboratorio»: cambia 1 bit y descifra con la clave correcta.'+(alg==='AES-256-CBC'?' Además, si el receptor revela cuándo falla el relleno, el ataque de oráculo de relleno descifra el audio sin la clave.':''));
  if(h.modo==='clave'){
    log('La clave sale de una contraseña con PBKDF2 ('+h.iter.toLocaleString('es-EC')+' iteraciones). El atacante no ataca AES: ataca la contraseña con un diccionario de '+DICCIONARIO.length+' contraseñas comunes.');
    const sal=unb64(h.sal), iv=h.iv?unb64(h.iv):null;
    for(let i=0;i<DICCIONARIO.length;i++){
      const pw=DICCIONARIO[i]; const raw=await pbkdf2N(pw, sal, h.iter, A.klen);
      try{ const audio=await descifrarAlg(alg, raw, iv, aad, ct); if(!A.auth && !formatoDe(audio)) throw 0;
        log('✔ ¡Contraseña encontrada en el diccionario: «'+pw+'»! Intento '+(i+1)+', '+tiempoHumano((ahora()-t0)/1000)+'.'); prog(1); return {audio, clave:'«'+pw+'»'}; }
      catch(e){}
      prog((i+1)/DICCIONARIO.length); await esperar();
    }
    const porSeg=DICCIONARIO.length/((ahora()-t0)/1000);
    log('✖ No estaba en el diccionario. Este equipo prueba ~'+porSeg.toFixed(1)+' contraseñas/s gracias a PBKDF2 (sin él serían millones). Una contraseña aleatoria de 10 caracteres (letras, números y símbolos, ~65 bits): '+estimar(65,porSeg));
    return null;
  }
  log('La clave AES de '+(A.klen>=32?256:128)+' bits sale de '+(h.modo==='token'?'un token aleatorio de 256 bits':'un secreto ECDH de la curva P-256 (~128 bits de seguridad)')+'. Mido cuántas claves al azar puede probar este equipo en 1 segundo…');
  const iv=h.iv?unb64(h.iv):null, muestra=ct.length>4096 && !A.auth ? ct.subarray(0,4096) : ct;
  let n=0; const fin=ahora()+1000;
  while(ahora()<fin){ try{ await descifrarAlg(alg, rnd(A.klen), iv, aad, muestra); }catch(e){} n++; if(n%50===0){ prog((1000-(fin-ahora()))/1000); await esperar(); } }
  prog(1);
  const bits = h.modo==='ecdh' ? 128 : (A.klen===16?128:256);
  log('Este equipo probó '+n.toLocaleString('es-EC')+' claves en 1 s y ninguna sirvió (como era de esperar). '+estimar(bits, n));
  if(h.modo==='token') log('Conclusión: sin el token, el audio es inaccesible. El punto débil no es AES sino cómo viaja el token: por eso debe ir por otro canal.');
  if(h.modo==='ecdh') log('Conclusión: la seguridad depende del logaritmo discreto en P-256 (~2^128 operaciones). Un computador cuántico grande con el algoritmo de Shor sí lo rompería: por eso existe ML-KEM.');
  return null;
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
function pintarNivel(){
  const alg=$('#sAlg').value, A=ALGS[alg], md=modoActual(), trad=A.grupo==='trad';
  $('#bloqueTrad').classList.toggle('oculto',!trad); $('#bloqueModos').classList.toggle('oculto',trad);
  if(trad){ $('#lTrad').textContent=A.etiqueta+':'; $('#iTrad').placeholder=A.ph; $('#iTrad').inputMode = alg==='XOR'?'text':'numeric'; }
  let bits=A.bits, nota=A.nivel;
  if(!trad && md==='ecdh' && bits>128){ bits=128; nota+=' (ECDH P-256 aporta ~128 bits)'; }
  if(!trad && md==='clave') nota+=' · en la práctica, lo que valga la contraseña';
  const color = A.grupo==='sinauth' ? '#f5b700' : bits>=128 ? '#2bb673' : '#e0452b';
  const i=$('#nivelAlg'); i.style.width=(A.grupo==='sinauth'?55:Math.max(4,bits/256*100))+'%'; i.style.background=color;
  $('#nivelTxt').textContent=(trad?'≈':'')+bits+' bits · '+nota;
  $('#descAlg').textContent=A.desc;
}
$('#sAlg').onchange=()=>{ pintarNivel(); actualizarBotonCifrar(); };
function pintarModos(){
  const md=modoActual(); $$('.modo').forEach(m=>m.classList.toggle('on',m.dataset.modo===md));
  const cs=cargarContactos(), sel=$('#sContacto'), prev=sel.value; sel.innerHTML='';
  cs.forEach((c,i)=>{ const o=document.createElement('option'); o.value=i; o.textContent=c.nombre+' · '+c.fp; sel.append(o); });
  if(prev && prev<cs.length) sel.value=prev;
  sel.classList.toggle('oculto',!cs.length); $('#sinContactos').classList.toggle('oculto',!!cs.length);
  const id=cargarId(); $('#cFirmar').disabled=!id;
  $('#firmaNota').textContent = id ? 'como '+id.nombre : 'primero crea tu identidad en Mis claves';
  if(!id) $('#cFirmar').checked=false;
  pintarNivel(); actualizarBotonCifrar();
}
function actualizarBotonCifrar(){ const md=modoActual(); let ok=!!est.audio; if(md==='ecdh'&&ALGS[$('#sAlg').value].grupo!=='trad'&&!cargarContactos().length) ok=false; $('#bCifrar').disabled=!ok; }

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
    const r=await cifrar({audio:est.audio, mime:est.mime, modo:md, alg:$('#sAlg').value, claveTrad:$('#iTrad').value, minutos:+$('#sValidez').value, clave:$('#iClaveEnv').value, contacto:cargarContactos()[+$('#sContacto').value], firmar:$('#cFirmar').checked});
    est.res=r; pintarResultado(r);
  }catch(e){ mostrar('#errCif', e.message||String(e)); console.error(e); }
  b.textContent=t; b.disabled=false;
};
function nombreBase(){ const d=new Date(), p=n=>String(n).padStart(2,'0'); return 'audio_'+d.getFullYear()+p(d.getMonth()+1)+p(d.getDate())+'_'+p(d.getHours())+p(d.getMinutes()); }
function pintarResultado(r){
  est.nombreArch=nombreBase();
  const desc = r.h.modo==='tradicional' ? 'Se descifra con '+ALGS[r.h.alg].etiqueta.toLowerCase()+'. Pruébalo después con 🔨 Intentar romperlo.' : r.h.modo==='token' ? 'Se descifra con el token de abajo hasta el '+fecha(r.h.exp)+'' : r.h.modo==='ecdh' ? 'Solo <b></b> puede descifrarlo con su clave privada.' : 'Se descifra con la contraseña acordada.';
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
$('#bProbar').onclick=()=>{ cargarPaquete(est.res.archivo); if(est.res.token) $('#iToken').value=est.res.token.texto; if(est.res.h.modo==='clave') $('#iClaveRec').value=$('#iClaveEnv').value; if(est.res.h.modo==='tradicional') $('#iTradRec').value=$('#iTrad').value; document.querySelector('nav button[data-tab=recibir]').click(); };

// recibir
$('#fCifrado').onchange=async e=>{ const f=e.target.files[0]; if(!f) return; cargarPaquete(new Uint8Array(await f.arrayBuffer())); };
$('#bLeerArmado').onclick=()=>cargarPaquete(enc.encode($('#tArmado').value));
function cargarPaquete(bytes){
  mostrar('#errAbrir'); mostrar('#errDesc'); ['#cabRec','#credRec','#resRec','#ataqueRec','#progAtaque'].forEach(s=>$(s).classList.add('oculto')); $('#logAtaque').textContent='';
  let paq; try{ paq=desempaquetar(leerBytesArchivo(bytes)); }catch(e){ mostrar('#errAbrir', e.message); return; }
  est.paq=paq; const h=paq.h;
  const modos={tradicional:'Clave tradicional ('+(ALGS[algDe(h)]||{}).etiqueta+')', token:'Token temporal → HKDF-SHA256', clave:'Contraseña → PBKDF2-SHA256 ('+(h.iter||0).toLocaleString('es-EC')+' it.)', ecdh:'ECDH P-256 → HKDF-SHA256'};
  if(!ALGS[algDe(h)]){ mostrar('#errAbrir','Algoritmo desconocido en el archivo: '+esc(h.alg)); return; }
  const filas=[['Cifrado', ALGS[algDe(h)].nombre+' · nivel: '+ALGS[algDe(h)].nivel, false],['Derivación de clave', modos[h.modo]||h.modo, false],['Creado', fecha(h.creado), false],['Tipo y tamaño del audio', h.mime+' · '+kb(h.tam), false]];
  if(h.modo==='token'){ const v=Date.now()>new Date(h.exp).getTime(); filas.push(['Caducidad', fecha(h.exp)+(v?'  ⌛ CADUCADO':'  (vigente)'), false],['Huella del token esperado', h.kid]); }
  if(h.modo==='ecdh') filas.push(['Destinatario', h.para.n+' · '+h.para.fp, false]);
  if(h.sal||h.iv) filas.push(['Sal / IV', (h.sal||'—')+' / '+(h.iv||'—')]);
  tabla('#tCab', filas);
  const fr=$('#firmaRec');
  if(paq.firma.length){ const c=cargarContactos().find(x=>x.s===h.de.s), yo=cargarId(), soyYo=!!(yo&&yo.s===h.de.s);
    const quien=c?'tu contacto «'+esc(c.nombre)+'»':soyYo?'ti mismo':'alguien que se presenta como «'+esc(h.de.n)+'», pero <b>no está en tus contactos</b>';
    mostrar(fr,'✍️ Archivo firmado por '+quien+'. Huella '+esc(h.de.fp)+'. La firma se comprueba al descifrar.', (c||soyYo)?'info':'ojo'); }
  else mostrar(fr,'Sin firma: no hay prueba de quién lo envió.','ojo');
  $('#credToken').classList.toggle('oculto',h.modo!=='token'); $('#credClave').classList.toggle('oculto',h.modo!=='clave'); $('#credEcdh').classList.toggle('oculto',h.modo!=='ecdh'); $('#credTrad').classList.toggle('oculto',h.modo!=='tradicional');
  if(h.modo==='tradicional'){ const A=ALGS[algDe(h)]; $('#lTradRec').textContent=A.etiqueta+':'; $('#iTradRec').placeholder=A.ph; }
  $('#ataqueRec').classList.remove('oculto');
  if(h.modo==='ecdh'){ const id=cargarId(); $('#credEcdh').textContent = id ? (id.e===h.para.e ? '✔ Este audio es para ti ('+id.nombre+'). Se usará tu clave privada ECDH guardada en este navegador.' : '✖ Este audio es para «'+h.para.n+'», no para tu identidad.') : 'Necesitas tu identidad en Mis claves para descifrarlo.'; }
  $('#cabRec').classList.remove('oculto'); $('#credRec').classList.remove('oculto');
}
$('#bDescifrar').onclick=async()=>{
  mostrar('#errDesc'); $('#resRec').classList.add('oculto'); const b=$('#bDescifrar'); b.disabled=true; const t=b.textContent; b.textContent='⏳ Descifrando…';
  try{
    const r=await descifrar(est.paq,{claveTrad:$('#iTradRec').value, token:$('#iToken').value, clave:$('#iClaveRec').value, manip:$('#sManip').value, ignorarExp:$('#cIgnorarExp').checked});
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

$('#bAtacar').onclick=async()=>{
  const b=$('#bAtacar'), lg=$('#logAtaque'), pb=$('#progAtaque'); b.disabled=true; lg.textContent=''; pb.classList.remove('oculto'); pb.firstElementChild.style.width='0';
  const log=t=>{ lg.textContent+=(lg.textContent?'\n\n':'')+t; };
  const prog=f=>{ pb.firstElementChild.style.width=Math.round(f*100)+'%'; };
  try{
    const r=await atacar(est.paq, log, prog);
    if(r){
      est.audioRec={audio:r.audio, h:est.paq.h}; const a=$('#aRec'); if(a.src) URL.revokeObjectURL(a.src); a.src=URL.createObjectURL(new Blob([r.audio],{type:est.paq.h.mime}));
      mostrar('#resRecTxt','🔓 <b>Roto por el atacante</b>, sin que nadie le diera la clave. Clave recuperada: '+esc(r.clave)+'.','mal');
      tabla('#inspRec',[['Ataque', ALGS[algDe(est.paq.h)].nombre, false],['Clave recuperada', r.clave, false],['Audio recuperado', kb(r.audio.length)+' · '+est.paq.h.mime, false]]);
      $('#resRec').classList.remove('oculto'); $('#resRec').scrollIntoView({behavior:'smooth'});
    }
  }catch(e){ log('Error: '+(e.message||e)); console.error(e); }
  b.disabled=false;
};

// En la PC: arrastrar y soltar un .cifrado (o .txt) en cualquier parte de la ventana.
window.addEventListener('dragover', e=>{ if(e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files')) e.preventDefault(); });
window.addEventListener('drop', async e=>{
  const f=e.dataTransfer && e.dataTransfer.files[0]; if(!f) return; e.preventDefault();
  if(/^audio\//.test(f.type)){ document.querySelector('nav button[data-tab=enviar]').click(); await ponerAudio(new Uint8Array(await f.arrayBuffer()), f.type, f.name); return; }
  recibirBytes(new Uint8Array(await f.arrayBuffer()), 'al soltar '+f.name);
});
// En la app nativa o en el archivo local, el manual se abre desde GitHub Pages.
if(NATIVO || location.protocol==='file:') $('#enlManual').href='https://fleon-hub.github.io/audiocifrado/manual.html';
