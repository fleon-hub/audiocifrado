import { chromium } from '/opt/node22/lib/node_modules/playwright/index.mjs';
import fs from 'fs';
const URL='http://localhost:8123/';
const b = await chromium.launch({executablePath:'/usr/bin/google-chrome', args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--no-sandbox']});
const nuevo = async (nombre) => { const c=await b.newContext({acceptDownloads:true, permissions:['microphone','camera','clipboard-read','clipboard-write'], viewport:{width:412,height:900}}); const p=await c.newPage(); p.on('pageerror',e=>console.log('PAGEERR',nombre,e.message)); p.on('console',m=>{ if(m.type()==='error') console.log('CONSOLE',nombre,m.text()); }); await p.goto(URL); return p; };
const descarga = async (p, sel) => { const [d]=await Promise.all([p.waitForEvent('download'), p.click(sel)]); const f='/tmp/test/'+d.suggestedFilename(); await d.saveAs(f); return f; };
const sha = async (p, expr) => p.evaluate(async e => { const u=eval(e); return hex(new Uint8Array(await crypto.subtle.digest('SHA-256',u))); }, expr);
const ok=(c,m)=>{ console.log((c?'PASS ':'FAIL ')+m); if(!c) process.exitCode=1; };

// ---------- EMISOR: grabar ----------
const A = await nuevo('A');
await A.click('#bGrabar'); await A.waitForTimeout(2500); await A.click('#bParar');
await A.waitForSelector('#audioInfo:not(.oculto)');
console.log('audio:', await A.textContent('#audioDatos'));
const hA = await sha(A,'est.audio');
// token
await A.click('#bCifrar'); await A.waitForSelector('#resEnv:not(.oculto)');
const token = await A.textContent('#tTexto'); console.log('token', token);
ok(/^AT1-[A-Za-z0-9_-]{43}$/.test(token),'token formato');
const fBin = await descarga(A,'#bDescBin'); const fTxt = await descarga(A,'#bDescTxt'); const fQR = await descarga(A,'#bDescQR');
console.log(fBin, fs.statSync(fBin).size, fTxt, fQR);
await A.screenshot({path:'/tmp/test/s1_enviar.png', fullPage:true});

// ---------- RECEPTOR B: token ----------
const B = await nuevo('B');
await B.click('nav button[data-tab=recibir]');
await B.setInputFiles('#fCifrado', fBin);
await B.waitForSelector('#credRec:not(.oculto)');
// token incorrecto
await B.fill('#iToken','AT1-'+'A'.repeat(43)); await B.click('#bDescifrar');
console.log('  token malo ->', await B.textContent('#errDesc'));
ok((await B.textContent('#errDesc')).includes('no corresponde'),'token incorrecto rechazado');
// token por QR desde imagen
await B.fill('#iToken',''); await B.setInputFiles('#fQRTok', fQR); await B.waitForFunction(()=>document.querySelector('#iToken').value||!document.querySelector('#errDesc').classList.contains('oculto')); console.log('  QR ->', await B.inputValue('#iToken'), await B.textContent('#errDesc'));
await B.evaluate(()=>document.querySelectorAll('details').forEach(d=>d.open=true));
ok((await B.inputValue('#iToken'))===token,'QR leído desde imagen = token');
// manipulaciones
for (const m of ['ct','tag','exp']) { await B.selectOption('#sManip', m); await B.click('#bDescifrar'); const t=await B.textContent('#errDesc'); console.log('  manip',m,'->',t.slice(0,80)); ok(t.includes('GCM')||t.includes('etiqueta'),'manipulación '+m+' detectada'); }
await B.selectOption('#sManip',''); await B.click('#bDescifrar'); await B.waitForSelector('#resRec:not(.oculto)');
ok(await sha(B,'est.audioRec.audio')===hA,'token: audio descifrado idéntico');
console.log('  ', await B.textContent('#resRecTxt'));
await B.screenshot({path:'/tmp/test/s2_recibir.png', fullPage:true});
// .txt armadura
await B.setInputFiles('#fCifrado', fTxt); await B.fill('#iToken', token); await B.click('#bDescifrar'); await B.waitForSelector('#resRec:not(.oculto)');
ok(await sha(B,'est.audioRec.audio')===hA,'txt armadura: audio idéntico');
// audio reproducible
const dur = await B.evaluate(async()=>{ const a=document.querySelector('#aRec'); a.muted=true; await a.play().catch(()=>{}); await new Promise(r=>setTimeout(r,600)); return {t:a.currentTime, err:a.error&&a.error.code}; });
console.log('  reproducción', dur); ok(dur.t>0,'el audio descifrado se reproduce');

// caducado
const fExp = await A.evaluate(async()=>{ const r=await cifrar({audio:est.audio,mime:est.mime,modo:'token',minutos:-5}); return {arm:armadura(r.archivo), tok:r.token.texto}; });
await B.fill('#tArmado', fExp.arm); await B.click('#bLeerArmado'); await B.fill('#iToken', fExp.tok); await B.click('#bDescifrar');
const te=await B.textContent('#errDesc'); console.log('  caducado ->', te); ok(te.includes('caducó'),'token caducado rechazado');
await B.check('#cIgnorarExp'); await B.click('#bDescifrar'); await B.waitForSelector('#resRec:not(.oculto)'); ok(true,'ignorar caducidad descifra (demo)'); await B.uncheck('#cIgnorarExp');

// ---------- ECDH + firma ----------
for (const [p,n] of [[A,'Ana'],[B,'Beto']]) { await p.click('nav button[data-tab=claves]'); await p.fill('#iNombre', n); await p.click('#bGenId'); await p.waitForSelector('#conId:not(.oculto)'); }
const qrB = await descarga(B,'#bDescQRId');
const cardA = await A.textContent('#idTarjeta');
await A.setInputFiles('#fQRId', qrB); await A.waitForFunction(()=>!document.querySelector('#msgCont').classList.contains('oculto')); console.log('  A agrega B por QR ->', await A.textContent('#msgCont'));
await B.fill('#tTarjeta', cardA); await B.click('#bAgregar'); console.log('  B agrega A por texto ->', await B.textContent('#msgCont'));
await A.screenshot({path:'/tmp/test/s3_claves.png', fullPage:true});
await A.click('nav button[data-tab=enviar]'); await A.click('.modo[data-modo=ecdh]'); await A.check('#cFirmar');
await A.click('#bCifrar'); await A.waitForSelector('#cajaToken.oculto', {state:'attached'});
const fE = await descarga(A,'#bDescBin');
await B.click('nav button[data-tab=recibir]'); await B.setInputFiles('#fCifrado', fE);
console.log('  firma ->', await B.textContent('#firmaRec')); console.log('  ecdh ->', await B.textContent('#credEcdh'));
await B.click('#bDescifrar'); await B.waitForSelector('#resRec:not(.oculto)');
ok(await sha(B,'est.audioRec.audio')===hA,'ECDH+firma: audio idéntico'); console.log('  ', await B.textContent('#resRecTxt'));
await B.screenshot({path:'/tmp/test/s4_ecdh.png', fullPage:true});
await B.selectOption('#sManip','ct'); await B.click('#bDescifrar'); const tf=await B.textContent('#errDesc'); console.log('  manip firmada ->',tf); ok(tf.includes('firma'),'firma detecta manipulación'); await B.selectOption('#sManip','');
// tercero C no puede
const C = await nuevo('C'); await C.click('nav button[data-tab=claves]'); await C.fill('#iNombre','Carla'); await C.click('#bGenId');
await C.click('nav button[data-tab=recibir]'); await C.setInputFiles('#fCifrado', fE); await C.click('#bDescifrar'); console.log('  tercero ->', await C.textContent('#errDesc')); ok((await C.textContent('#errDesc')).includes('no para tu identidad'),'tercero no descifra');

// ---------- contraseña ----------
await A.click('.modo[data-modo=clave]'); await A.fill('#iClaveEnv','Cenestur-2026!'); await A.uncheck('#cFirmar'); await A.click('#bCifrar'); await A.waitForFunction(()=>est.res&&est.res.h.modo==='clave');
const fP0 = await descarga(A,'#bDescBin'); const fP='/tmp/test/clave.cifrado'; fs.copyFileSync(fP0,fP); console.log('  fP modo', JSON.stringify(await A.evaluate(()=>est.res.h.modo)));
await B.setInputFiles('#fCifrado', fP); await B.fill('#iClaveRec','otra'); await B.click('#bDescifrar'); await B.waitForFunction(()=>!document.querySelector('#errDesc').classList.contains('oculto'));
ok((await B.textContent('#errDesc')).includes('GCM'),'contraseña incorrecta rechazada');
await B.fill('#iClaveRec','Cenestur-2026!'); await B.click('#bDescifrar'); await B.waitForSelector('#resRec:not(.oculto)');
ok(await sha(B,'est.audioRec.audio')===hA,'contraseña: audio idéntico'); console.log('  insp:', (await B.textContent('#inspRec')).slice(0,120));
// canShare check
console.log('canShare .cifrado:', await A.evaluate(()=>!!(navigator.canShare&&navigator.canShare({files:[new File([new Uint8Array(4)],'a.cifrado',{type:'application/octet-stream'})]}))));
await A.click('nav button[data-tab=aprende]'); await A.screenshot({path:'/tmp/test/s5_aprende.png', fullPage:true});
await b.close();
