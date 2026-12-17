import { chromium } from '/opt/node22/lib/node_modules/playwright/index.mjs';
import fs from 'fs';
const U='http://localhost:8124/';
const b = await chromium.launch({executablePath:'/usr/bin/google-chrome', args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--no-sandbox']});
const ok=(c,m)=>{ console.log((c?'PASS ':'FAIL ')+m); if(!c) process.exitCode=1; };
const ctx=await b.newContext({viewport:{width:412,height:900},acceptDownloads:true});
const X=await ctx.newPage(); X.on('pageerror',e=>console.log('PAGEERR',e.message)); await X.goto(U+'atacante.html'); await X.evaluate(()=>document.querySelectorAll('details').forEach(d=>d.open=true));
const run=async()=>{ await X.click('#bEjecutar'); await X.waitForFunction(()=>!document.querySelector('#bEjecutar').disabled,null,{timeout:120000}); return await X.textContent('#logInter'); };
for(const op of ['CESAR','XOR','PIN4','clave','AES-256-CTR','AES-256-GCM']){
  await X.selectOption('#sPractica',op); await X.click('#bPractica'); await X.waitForFunction(o=>!document.querySelector('#bPractica').disabled && st.nombre==='practica_'+o+'.cifrado', op);
  await X.click('.modo[data-at=auto]'); const l=await run(); const roto=l.includes('✔');
  console.log(op, '| hist:', (await X.textContent('#txtHist')).slice(0,40), '|', l.split('\n').filter(Boolean).pop().slice(0,150));
  ok(roto===['CESAR','XOR','PIN4','clave'].includes(op), op+(roto?' roto':' resiste'));
}
// manipulación sobre CTR: archivo alterado y comprobación en la app con la clave
const A=await ctx.newPage(); await A.goto(U); await A.click('#bGrabar'); await A.waitForTimeout(3000); await A.click('#bParar'); await A.waitForSelector('#audioInfo:not(.oculto)');
for(const alg of ['AES-256-CTR','AES-256-GCM']){
  await A.click('nav button[data-tab=enviar]'); await A.selectOption('#sAlg',alg); await A.click('.modo[data-modo=token]'); await A.click('#bCifrar'); await A.waitForFunction(a=>est.res&&est.res.h.alg===a,alg);
  const {arm,tok}=await A.evaluate(()=>({arm:armadura(est.res.archivo), tok:est.res.token.texto}));
  await X.fill('#tInter',arm); await X.click('#bLeerInter'); await X.click('.modo[data-at=flip]'); await run();
  const [d]=await Promise.all([X.waitForEvent('download'), X.click('#bGuardarAlterado')]); const f='/tmp/test/alt_'+alg+'.cifrado'; await d.saveAs(f);
  await A.click('nav button[data-tab=recibir]'); await A.setInputFiles('#fCifrado', f); await A.fill('#iToken',tok); await A.click('#bDescifrar'); await A.waitForTimeout(800);
  const t=(await A.isVisible('#resRec'))?await A.textContent('#resRecTxt'):await A.textContent('#errDesc');
  console.log(alg,'receptor:',t.slice(0,120)); ok(alg==='AES-256-GCM'? t.includes('rechazó') : (await A.isVisible('#resRec')), alg+' manipulación '+(alg==='AES-256-GCM'?'detectada':'pasa inadvertida'));
}
// dicc propio y xor con referencia (grabación webm)
await A.click('nav button[data-tab=enviar]'); await A.selectOption('#sAlg','XOR'); await A.fill('#iTrad','unaclavelargaparaprobar'); await A.click('#bCifrar'); await A.waitForFunction(()=>est.res&&est.res.h.alg==='XOR');
fs.writeFileSync('/tmp/test/ref.webm', Buffer.from(await A.evaluate(()=>Array.from(est.audio))));
await X.fill('#tInter', await A.evaluate(()=>armadura(est.res.archivo))); await X.click('#bLeerInter'); await X.click('.modo[data-at=crib]'); await X.setInputFiles('#fCrib','/tmp/test/ref.webm');
ok((await run()).includes('unaclavelargaparaprobar'),'XOR con audio de referencia');
await A.click('nav button[data-tab=enviar]'); await A.selectOption('#sAlg','AES-256-GCM'); await A.click('.modo[data-modo=clave]'); await A.fill('#iClaveEnv','Amarillo-77'); await A.click('#bCifrar'); await A.waitForFunction(()=>est.res&&est.res.h.modo==='clave');
await X.fill('#tInter', await A.evaluate(()=>armadura(est.res.archivo))); await X.click('#bLeerInter'); await X.click('.modo[data-at=dicc]'); await X.fill('#tDicc','hola\nAmarillo-77\nchao');
ok((await run()).includes('Amarillo-77'),'diccionario propio');
const [d]=await Promise.all([X.waitForEvent('download'), X.click('#bCSV')]); await d.saveAs('/tmp/test/informe.csv'); console.log(fs.readFileSync('/tmp/test/informe.csv','utf8').split('\n').slice(0,4).join('\n'));
await X.evaluate(()=>window.scrollTo(0,0)); await X.screenshot({path:'/tmp/test/s8_atacante.png', fullPage:true});
await b.close();
