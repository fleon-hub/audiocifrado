/* Laboratorio del atacante: usa el mismo núcleo que AudioCifrado (core.js). */
const st={paq:null, nombre:'', audio:null, alterado:null, cancelar:false, informe:[]};

// pestaña de opciones de ataque
$$('.modo').forEach(m=>m.addEventListener('click',()=>{ m.querySelector('input[type=radio]').checked=true; $$('.modo').forEach(x=>x.classList.toggle('on',x===m)); }));
$('#rPos').oninput=()=>$('#posTxt').textContent=$('#rPos').value+'%';

/* ---------- interceptar ---------- */
function interceptar(bytes, nombre){
  mostrar('#errInter'); ['#cRes'].forEach(s=>$(s).classList.add('oculto')); $('#logInter').textContent='';
  let paq; try{ paq=desempaquetar(leerBytesArchivo(bytes)); }catch(e){ mostrar('#errInter', esc(e.message)); return; }
  const alg=algDe(paq.h); if(!ALGS[alg]){ mostrar('#errInter','Algoritmo desconocido: '+esc(paq.h.alg)); return; }
  st.paq=paq; st.nombre=nombre||'archivo interceptado'; pintarVista(); $('#cVista').classList.remove('oculto'); $('#cAtaque').classList.remove('oculto');
  $('#cVista').scrollIntoView({behavior:'smooth'});
}
$('#fInter').onchange=async e=>{ const f=e.target.files[0]; if(f) interceptar(new Uint8Array(await f.arrayBuffer()), f.name); e.target.value=''; };
$('#bLeerInter').onclick=()=>{
  const t=$('#tInter').value.trim(); const m=t.match(/#(?:a|archivo)=([A-Za-z0-9_\-+\/=%]+)/);
  if(m){ try{ interceptar(unb64u(decodeURIComponent(m[1])), 'enlace'); }catch(e){ mostrar('#errInter','El enlace está incompleto.'); } return; }
  interceptar(enc.encode(t), 'texto pegado');
};
window.addEventListener('dragover', e=>e.preventDefault());
window.addEventListener('drop', async e=>{ const f=e.dataTransfer&&e.dataTransfer.files[0]; if(!f) return; e.preventDefault(); interceptar(new Uint8Array(await f.arrayBuffer()), f.name); });
if(/^#(a|archivo)=/.test(location.hash)){ try{ interceptar(unb64u(decodeURIComponent(location.hash.replace(/^#(a|archivo)=/,''))), 'enlace'); }catch(e){} history.replaceState(null,'',location.pathname); }

/* ---------- archivo de práctica ---------- */
function wavSintetico(seg=2){
  const sr=8000, n=sr*seg, buf=new Uint8Array(44+n*2), dv=new DataView(buf.buffer);
  const w=(o,s)=>{ for(let i=0;i<s.length;i++) buf[o+i]=s.charCodeAt(i); };
  w(0,'RIFF'); dv.setUint32(4,36+n*2,true); w(8,'WAVEfmt '); dv.setUint32(16,16,true); dv.setUint16(20,1,true); dv.setUint16(22,1,true);
  dv.setUint32(24,sr,true); dv.setUint32(28,sr*2,true); dv.setUint16(32,2,true); dv.setUint16(34,16,true); w(36,'data'); dv.setUint32(40,n*2,true);
  for(let i=0;i<n;i++){ const t=i/sr, f=t<seg/2?440:660, env=Math.min(1,(seg/2-Math.abs(t%(seg/2)-seg/4))*8); dv.setInt16(44+i*2, Math.round(Math.sin(2*Math.PI*f*t)*9000*env), true); }
  return buf;
}
$('#bPractica').onclick=async()=>{
  const op=$('#sPractica').value, audio=wavSintetico(), palabras=['clave','cenestur','quito','audio','secreto','ecuador'];
  const o={audio, mime:'audio/wav', minutos:60};
  if(op==='CESAR'){ o.alg='CESAR'; o.claveTrad=String(1+Math.floor(Math.random()*255)); }
  else if(op==='XOR'){ o.alg='XOR'; o.claveTrad=palabras[Math.floor(Math.random()*palabras.length)]; }
  else if(op==='PIN4'){ o.alg='PIN4'; o.claveTrad=String(Math.floor(Math.random()*10000)).padStart(4,'0'); }
  else if(op==='clave'){ o.alg='AES-256-GCM'; o.modo='clave'; o.clave=DICCIONARIO[30+Math.floor(Math.random()*(DICCIONARIO.length-30))]; }
  else { o.alg=op; o.modo='token'; }
  $('#bPractica').disabled=true; const r=await cifrar(o); $('#bPractica').disabled=false;
  interceptar(r.archivo, 'practica_'+op+'.cifrado');
};

/* ---------- vista del atacante ---------- */
function entropia(u){ const h=new Uint32Array(256); for(const b of u) h[b]++; let e=0; for(const c of h) if(c){ const p=c/u.length; e-=p*Math.log2(p);} return {e,h}; }
function pintarVista(){
  const {h, firma, ct, hdrBytes}=st.paq, alg=algDe(h), A=ALGS[alg], tl=tagLen(alg);
  const filas=[['Algoritmo (visible en la cabecera)', A.nombre, false],['Origen de la clave', {tradicional:'clave tradicional: '+A.etiqueta, token:'token temporal (HKDF)', clave:'contraseña (PBKDF2, '+(h.iter||0).toLocaleString('es-EC')+' it.)', ecdh:'clave pública ECDH'}[h.modo]||h.modo, false],
    ['Tipo de audio y tamaño', h.mime+' · '+kb(h.tam), false],['Creado', fecha(h.creado), false]];
  if(h.exp) filas.push(['Caduca', fecha(h.exp), false]);
  if(h.de) filas.push(['Firmado por', h.de.n+' · huella '+h.de.fp, false]);
  if(h.para) filas.push(['Destinatario', h.para.n+' · huella '+h.para.fp, false]);
  filas.push(['Primeros bytes del cifrado', cortoHex(ct,16)]);
  tabla('#tVista', filas);
  const partes=[['Firma mágica',8,'#6b7280'],['Largos',8,'#9ca3af'],['Cabecera',hdrBytes.length,'#2563eb'],['Firma ECDSA',firma.length,'#9333ea'],['Audio cifrado',ct.length-tl,'#16a34a'],[tl===32?'HMAC':'Etiqueta GCM',tl,'#dc2626']].filter(p=>p[1]);
  const tot=partes.reduce((s,p)=>s+p[1],0), mapa=$('#mapaInter'), ley=$('#leyInter'); mapa.innerHTML=''; ley.innerHTML='';
  for(const [n,l,c] of partes){ const d=document.createElement('div'); d.style.background=c; d.style.flex=Math.max(l/tot,0.035)+' 0 0'; d.textContent=l/tot>0.12?n:''; mapa.append(d); const s=document.createElement('span'); s.style.setProperty('--c',c); s.textContent=n+' '+l+' B'; ley.append(s); }
  const cuerpo=ct.subarray(0,ct.length-tl), {e,h:hist}=entropia(cuerpo);
  const cv=$('#cvHist'), c=cv.getContext('2d'), W=cv.width, H=cv.height, mx=Math.max(...hist);
  c.clearRect(0,0,W,H); c.fillStyle='#f6f8fb'; c.fillRect(0,0,W,H);
  const esperado=cuerpo.length/256; c.strokeStyle='#9ca3af'; c.setLineDash([4,4]); c.beginPath(); c.moveTo(0,H-6-esperado/mx*(H-16)); c.lineTo(W,H-6-esperado/mx*(H-16)); c.stroke(); c.setLineDash([]);
  c.fillStyle= e>7.9?'#16a34a':e>7?'#d97706':'#dc2626';
  for(let v=0;v<256;v++){ const bh=hist[v]/mx*(H-16); c.fillRect(v*3,H-6-bh,2,bh); }
  c.fillStyle='#374151'; c.font='12px system-ui'; c.fillText('0x00',2,H-1); c.fillText('0xFF',W-30,H-1);
  $('#txtHist').innerHTML='Entropía: <b>'+e.toFixed(3)+' bits por byte</b> (el máximo es 8). '+(e>7.95?'Los 256 valores aparecen casi por igual, como ruido: no hay patrones que aprovechar.':e>7?'Hay algo de estructura: el cifrado conserva rastros del audio original.':'Distribución muy desigual: el cifrado conserva la forma del audio original. Un César solo desplaza esta forma; un XOR corto deja picos repetidos.')+' La línea punteada marca lo que daría un cifrado perfecto.';
  const reco={CESAR:'Fuerza bruta de los 255 desplazamientos, reconociendo la firma del formato.', XOR:'Texto conocido: la cabecera del formato revela la palabra clave.', PIN4:'Fuerza bruta de los 10 000 PIN; la etiqueta GCM confirma el acierto.'}[alg]
    || (h.modo==='clave'?'Diccionario de contraseñas comunes contra PBKDF2.':'No hay atajo: se mide la velocidad del equipo y se estima el tiempo de una fuerza bruta.');
  $('#recoTxt').textContent=reco;
}

/* ---------- ejecutar ---------- */
const lg=t=>{ const l=$('#logInter'); l.textContent+=(l.textContent?'\n\n':'')+t; };
const pg=f=>{ $('#progInter').firstElementChild.style.width=Math.round(f*100)+'%'; };
$('#bDetener').onclick=()=>{ st.cancelar=true; };
$('#fDicc').onchange=async e=>{ const f=e.target.files[0]; if(f) $('#tDicc').value=await f.text(); };
$('#bEjecutar').onclick=async()=>{
  if(!st.paq) return; const tipo=document.querySelector('input[name=at]:checked').value, h=st.paq.h, alg=algDe(h);
  $('#logInter').textContent=''; $('#progInter').classList.remove('oculto'); pg(0); $('#cRes').classList.add('oculto');
  ['#aInter','#bGuardarAudio','#bGuardarAlterado'].forEach(s=>$(s).classList.add('oculto'));
  st.cancelar=false; $('#bEjecutar').disabled=true; $('#bDetener').disabled=false; const t0=ahora();
  let r=null, nombreAt={auto:'Recomendado', dicc:'Diccionario propio', crib:'Texto conocido (referencia)', flip:'Manipulación de bits'}[tipo], resultado='';
  try{
    if(tipo==='flip'){ r=manipular(); resultado=r; }
    else{
      const opc={cancelado:()=>st.cancelar};
      if(tipo==='dicc'){ if(h.modo!=='clave') throw new Error('Este archivo no usa contraseña: el diccionario no aplica. Origen de la clave: '+h.modo+'.');
        opc.diccionario=$('#tDicc').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean); if(!opc.diccionario.length) throw new Error('Escribe al menos una contraseña en el diccionario.'); }
      if(tipo==='crib'){ if(alg!=='XOR') throw new Error('El texto conocido de este laboratorio sirve contra XOR. Este archivo usa '+ALGS[alg].nombre+'.');
        const f=$('#fCrib').files[0]; if(!f) throw new Error('Carga un audio de referencia sin cifrar.'); opc.crib=new Uint8Array(await f.arrayBuffer()); opc.cribNombre='el audio de referencia «'+f.name+'»'; }
      const x=await atacar(st.paq, lg, pg, opc);
      if(x){ st.audio=x.audio; resultado='ROTO · clave '+x.clave; mostrarAudio(x); }
      else resultado=st.cancelar?'Detenido':'Resistió';
    }
  }catch(e){ lg('✖ '+e.message); resultado='Error: '+e.message; }
  registrar(nombreAt, resultado, ahora()-t0);
  $('#bEjecutar').disabled=false; $('#bDetener').disabled=true;
};
function mostrarAudio(x){
  const a=$('#aInter'); if(a.src) URL.revokeObjectURL(a.src); a.src=URL.createObjectURL(new Blob([x.audio],{type:st.paq.h.mime})); a.classList.remove('oculto');
  $('#bGuardarAudio').classList.remove('oculto');
  mostrar('#resTxt','🔓 <b>Audio recuperado sin la clave.</b> Clave encontrada: '+esc(x.clave)+'.','mal'); $('#cRes').classList.remove('oculto'); $('#cRes').scrollIntoView({behavior:'smooth'});
}
function manipular(){
  const {h, hdrBytes, firma}=st.paq, alg=algDe(h), A=ALGS[alg], tl=tagLen(alg), ct=st.paq.ct.slice();
  const n=+$('#sFlipN').value, largo=ct.length-tl, ini=Math.min(largo-n, Math.floor(largo*$('#rPos').value/100));
  for(let i=0;i<n;i++) ct[ini+i]^=0x5A;
  st.alterado=empaquetar(hdrBytes, firma, ct);
  lg('Se aplicó XOR 0x5A a '+n+' byte(s) del audio cifrado, desde la posición '+ini+' de '+largo+'. La cabecera, la firma y la etiqueta quedan iguales. El atacante no necesitó ninguna clave.');
  let pred;
  if(firma.length) pred='El archivo está firmado con ECDSA: AudioCifrado verificará la firma y lo rechazará antes de descifrar.';
  else if(A.auth) pred=(alg==='AES-256-CBC-HMAC'?'El HMAC':'La etiqueta GCM')+' no coincidirá: AudioCifrado rechazará el archivo y no entregará ni un byte.';
  else if(alg==='AES-256-CTR'||alg==='XOR') pred='No hay autenticación y el cifrado es de flujo: exactamente esos '+n+' byte(s) del audio cambiarán, y el receptor no recibirá ningún aviso.';
  else if(alg==='AES-256-CBC') pred='Sin autenticación: el bloque alterado saldrá como basura y el siguiente con los mismos bits cambiados. El receptor no recibirá ningún aviso (salvo que toque el último bloque y falle el relleno).';
  else pred='Sin autenticación: el audio cambiará y el receptor no recibirá ningún aviso.';
  lg('Predicción: '+pred+'\n\nDescarga el archivo alterado, ábrelo en AudioCifrado con la clave correcta y comprueba.');
  $('#bGuardarAlterado').classList.remove('oculto'); mostrar('#resTxt','✂️ Archivo alterado listo. '+esc(pred),'ojo'); $('#cRes').classList.remove('oculto');
  return A.auth||firma.length ? 'Alterado (será detectado)' : 'Alterado (NO será detectado)';
}
$('#bGuardarAudio').onclick=()=>{ const m=st.paq.h.mime; const ext=m.includes('mp4')?'m4a':m.includes('ogg')?'ogg':m.includes('wav')?'wav':m.includes('mpeg')?'mp3':'webm'; descargar(new Blob([st.audio],{type:m}),'audio_recuperado.'+ext); };
$('#bGuardarAlterado').onclick=()=>descargar(st.alterado, 'alterado_'+st.nombre.replace(/\.(cifrado|txt)$/,'')+'.cifrado');

/* ---------- informe ---------- */
const ALM_INF='audiocifrado_informe_atacante';
try{ st.informe=JSON.parse(localStorage.getItem(ALM_INF))||[]; }catch(e){}
function registrar(ataque, resultado, ms){
  st.informe.push({hora:new Date().toLocaleString('es-EC'), archivo:st.nombre, alg:ALGS[algDe(st.paq.h)].nombre+(st.paq.h.modo==='clave'?' (contraseña)':st.paq.h.modo==='token'?' (token)':''), ataque, resultado, tiempo:tiempoHumano(ms/1000)});
  localStorage.setItem(ALM_INF, JSON.stringify(st.informe)); pintarInforme();
}
function pintarInforme(){
  const t=$('#tInforme'); while(t.rows.length>1) t.deleteRow(1);
  for(const r of st.informe){ const tr=t.insertRow(); for(const k of ['hora','archivo','alg','ataque','resultado','tiempo']){ const td=tr.insertCell(); td.textContent=r[k]; } }
}
$('#bCSV').onclick=()=>{ const c=v=>'"'+String(v).replace(/"/g,'""')+'"'; const csv='\ufeffHora,Archivo,Algoritmo,Ataque,Resultado,Tiempo\n'+st.informe.map(r=>[r.hora,r.archivo,r.alg,r.ataque,r.resultado,r.tiempo].map(c).join(',')).join('\n'); descargar(new Blob([csv],{type:'text/csv'}),'informe_ataques.csv'); };
$('#bBorrarInf').onclick=()=>{ st.informe=[]; localStorage.removeItem(ALM_INF); pintarInforme(); };
pintarInforme();
