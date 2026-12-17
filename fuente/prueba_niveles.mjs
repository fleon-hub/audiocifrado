import { chromium } from '/opt/node22/lib/node_modules/playwright/index.mjs';
const U='http://localhost:8124/';
const b = await chromium.launch({executablePath:'/usr/bin/google-chrome', args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--no-sandbox']});
const ok=(c,m)=>{ console.log((c?'PASS ':'FAIL ')+m); if(!c) process.exitCode=1; };
const c=await b.newContext({viewport:{width:412,height:900}}); const A=await c.newPage(); A.on('pageerror',e=>console.log('PAGEERR',e.message));
await A.goto(U);
await A.click('#bGrabar'); await A.waitForTimeout(6000); await A.click('#bParar'); await A.waitForSelector('#audioInfo:not(.oculto)');
const casos=[['CESAR','13'],['XOR','abc'],['XOR','cenestur'],['XOR','Criptologia2026'],['PIN4','4821'],['AES-256-CBC',null],['AES-256-CTR',null],['AES-128-GCM',null],['AES-256-CBC-HMAC',null],['AES-256-GCM',null]];
for(const [alg,k] of casos){
  await A.click('nav button[data-tab=enviar]');
  await A.selectOption('#sAlg', alg); if(k) await A.fill('#iTrad', k); else await A.click('.modo[data-modo=token]');
  console.log('--', alg, k||'', '|', await A.textContent('#nivelTxt'));
  await A.click('#bCifrar'); await A.waitForTimeout(300); const ec=await A.textContent('#errCif'); if(await A.isVisible('#errCif')) console.log('errCif',ec); await A.waitForFunction(a=>est.res&&est.res.h.alg===a, alg);
  await A.click('#bProbar'); await A.waitForSelector('#credRec:not(.oculto)');
  await A.click('#bDescifrar'); await A.waitForSelector('#resRec:not(.oculto)');
  ok(await A.evaluate(()=>iguales(est.audioRec.audio, est.audio)), alg+' descifra con la clave correcta');
  // atacar
  await A.click('#bAtacar'); await A.waitForFunction(()=>!document.querySelector('#bAtacar').disabled, null, {timeout:120000});
  const log=await A.textContent('#logAtaque'); const roto=log.includes('✔');
  console.log('   ataque:', log.split('\n\n').pop().slice(0,230));
  ok(roto === !!['CESAR','XOR','PIN4'].includes(alg), alg+(roto?' roto':' resiste'));
  if(roto) ok(await A.evaluate(()=>iguales(est.audioRec.audio, est.audio)), alg+' audio recuperado por el atacante idéntico');
  if(alg==='AES-256-CTR'||alg==='AES-256-CBC'){ await A.evaluate(()=>document.querySelectorAll('details').forEach(d=>d.open=true)); await A.selectOption('#sManip','ct'); await A.click('#bDescifrar'); await A.waitForTimeout(500);
    const t=(await A.textContent('#resRecTxt'))+(await A.textContent('#errDesc')); console.log('   manip:', t.slice(0,160)); ok(t.includes('SIN detectar'), alg+' manipulación no detectada'); await A.selectOption('#sManip',''); }
}
// contraseña débil
await A.click('nav button[data-tab=enviar]'); await A.selectOption('#sAlg','AES-256-GCM'); await A.click('.modo[data-modo=clave]'); await A.fill('#iClaveEnv','cenestur2026');
await A.click('#bCifrar'); await A.waitForFunction(()=>est.res&&est.res.h.modo==='clave'); await A.click('#bProbar'); await A.waitForSelector('#credRec:not(.oculto)');
await A.click('#bAtacar'); await A.waitForFunction(()=>!document.querySelector('#bAtacar').disabled, null, {timeout:180000});
const l2=await A.textContent('#logAtaque'); console.log('   dicc:', l2.split('\n\n').pop()); ok(l2.includes('cenestur2026'),'diccionario rompe contraseña débil');
await A.click('nav button[data-tab=enviar]'); await A.screenshot({path:'/tmp/test/s6_niveles.png'});
await b.close();
