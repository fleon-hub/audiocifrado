import { chromium } from '/opt/node22/lib/node_modules/playwright/index.mjs';
import fs from 'fs';
const U='http://localhost:8124/';
const b = await chromium.launch({executablePath:'/usr/bin/google-chrome', args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--no-sandbox']});
const ok=(c,m)=>{ console.log((c?'PASS ':'FAIL ')+m); if(!c) process.exitCode=1; };
const ctx=async()=>{const c=await b.newContext({viewport:{width:412,height:900}}); const p=await c.newPage(); p.on('pageerror',e=>console.log('PAGEERR',e.message)); await p.goto(U); return p;};
const A=await ctx();
await A.click('#bGrabar'); await A.waitForTimeout(10000); await A.click('#bParar'); await A.waitForSelector('#audioInfo:not(.oculto)');
console.log('audio 10 s:', await A.textContent('#audioDatos'));
await A.click('#bCifrar'); await A.waitForSelector('#resEnv:not(.oculto)');
console.log('nota:', await A.textContent('#notaEnlace')); ok(!(await A.isDisabled('#bEnlace')),'botón enlace activo para 10 s');
const {link,tok,h}=await A.evaluate(()=>({link:location.origin+location.pathname+'#a='+b64u(est.res.archivo), tok:est.res.token.texto, h:hex(est.audio.slice(0,32))}));
console.log('largo enlace', link.length);
const B=await ctx(); await B.goto(link); await B.waitForSelector('#credRec:not(.oculto)');
console.log('B:', await B.textContent('#errAbrir')); ok(!(await B.url()).includes('#a='),'el fragmento se borra de la barra');
await B.fill('#iToken',tok); await B.click('#bDescifrar'); await B.waitForSelector('#resRec:not(.oculto)');
ok(await B.evaluate(()=>hex(est.audioRec.audio.slice(0,32)))===h,'enlace: audio descifrado correcto');
// base64 estándar (como el atajo de iPhone)
const std=await A.evaluate(()=>location.origin+location.pathname+'#a='+b64(est.res.archivo));
const C=await ctx(); await C.goto(U+'?x'); await C.goto(std); await C.waitForSelector('#credRec:not(.oculto)'); ok(true,'enlace con Base64 estándar (atajo iPhone) se abre');
// share target (Android PWA)
const D=await ctx(); await D.evaluate(()=>navigator.serviceWorker.ready); await D.reload(); await D.evaluate(()=>navigator.serviceWorker.ready);
const arch=await A.evaluate(()=>Array.from(est.res.archivo));
await D.evaluate(async a=>{ const fd=new FormData(); fd.append('archivo', new File([new Uint8Array(a)],'x.cifrado')); const r=await fetch('./?compartido=1',{method:'POST',body:fd}); location.href=r.url; }, arch);
await D.waitForSelector('#credRec:not(.oculto)',{timeout:10000}); console.log('D:', await D.textContent('#errAbrir')); ok(true,'share_target entrega el archivo a la app');
await D.fill('#iToken',tok); await D.click('#bDescifrar'); await D.waitForSelector('#resRec:not(.oculto)'); ok(true,'share_target: descifra');
// audio largo
await A.click('#bGrabar'); await A.waitForTimeout(30000); await A.click('#bParar'); await A.waitForTimeout(500); await A.click('#bCifrar'); await A.waitForSelector('#resEnv:not(.oculto)');
console.log('30 s ->', await A.textContent('#notaEnlace'), 'desactivado:', await A.isDisabled('#bEnlace'));
await b.close();
