import {ribbon} from './wave.js';
import {view,csv} from './series.js';
import {rangeStart,day,iso} from './calendar.js';

const $=id=>document.getElementById(id);
const $$=sel=>[...document.querySelectorAll(sel)];
const number=new Intl.NumberFormat('de-DE',{maximumFractionDigits:1}).format;
const format=options=>new Intl.DateTimeFormat('de-DE',{timeZone:'UTC',...options});
const long=format({day:'numeric',month:'long',year:'numeric'});
const short=format({day:'numeric',month:'short'});
const compact=format({day:'numeric',month:'short',year:'numeric'});
const date=(s,fmt=long)=>fmt.format(new Date(s));
const text=(id,value)=>$(id).textContent=value;
const sum=(list,k)=>list.reduce((s,d)=>s+d[k],0);
const on=id=>$(id).getAttribute('aria-pressed')==='true';
const setOn=(el,v)=>el.setAttribute('aria-pressed',String(v));
const clamp=(x,min,max)=>Math.max(min,Math.min(x,max));
const line=(points)=>'M'+points.map(pt=>pt.map(n=>n.toFixed(2)).join(',')).join('L');
const label={nvd:'NVD',open:'OpenCVE',wid:'BSI / WID',kev:'CISA KEV'};
const keys=Object.keys(label);
let range='6',source='all',rows=[],layout,index=0,data=null,worker=null;
let state={},now=Date.now(),months=6,available={},working=false,interim=true;
let tableDirty=true,generation=0,base=null,retryTimer;
const prefKey='CVEPuls/2/remember';
const cacheDefault=$('cacheNote').textContent;
const stamp=t=>date(t,compact)+' · '+new Date(t).toISOString().slice(11,19)+' UTC';
function preference(){
  try{return localStorage.getItem(prefKey)==='yes'}catch{return false}
}
function displayCache(enabled,message,error=false){
  $('remember').checked=enabled;
  $('forget').hidden=!enabled&&!error;
  $('cacheNote').classList.toggle('warning',error);
  const label=message||(enabled?'Cache aktiv · gespeicherte Daten werden geprüft':cacheDefault);
  if($('cacheNote').textContent!==label) text('cacheNote',label);
}
function changeCache(value){
  if(!worker) return displayCache(false,'Cache in diesem Browser nicht verfügbar.',true);
  try{
    if(value) localStorage.setItem(prefKey,'yes');
    else{
      localStorage.removeItem(prefKey);
      localStorage.removeItem('CVEPuls/1/public-index');
    }
  }catch{
    if(value) return displayCache(false,'Der Browser blockiert die Speicherung.',true);
  }
  displayCache(value,value?'Speicherung wird aktiviert …':'Cache wird gelöscht …');
  worker.postMessage({type:'cache',value});
}
$('remember').onchange=e=>changeCache(e.target.checked);
$('forget').onclick=()=>changeCache(false);
window.addEventListener('storage',e=>{
  if((e.key===prefKey||e.key===null)&&worker){
    const value=preference();
    displayCache(value);
    worker.postMessage({type:'cache',value});
  }
});
const periodLabel=(start,stop)=>date(start,start.slice(0,4)===stop.slice(0,4)?short:compact)+' – '+date(stop,compact);
function drawTable(){
  if(!tableDirty||!on('tabular')) return;
  const scroll=$('list').scrollTop;
  $('list').innerHTML='<table><thead><tr><th>Datum (UTC)</th><th>Tageswert</th><th>7-Tage-Mittel</th><th>Davon KEV</th></tr></thead><tbody>'+
    rows.toReversed().map(d=>`<tr><td>${date(d.date,compact)}</td><td>${number(d.value)}</td><td>${d.mean==null?'–':number(d.mean)}</td><td>${available.kev?number(d.exploited):'–'}</td></tr>`).join('')+'</tbody></table>';
  $('list').scrollTop=scroll;
  tableDirty=false;
}
function refresh(){
  const previousDate=rows[index]?.date;
  const inspecting=!$('tip').hidden;
  rows=data?view(data,range,source):[];
  tableDirty=true;
  const total=sum(rows,'value');
  const stop=iso(now),start=rangeStart(stop,range);
  const loaded=rows.length>0;
  const first=loaded?rows[0].date:start,last=loaded?rows.at(-1).date:iso(Date.parse(stop)-day);
  const expected=(Date.parse(stop)-Date.parse(start))/day;
  const done=rows.length===expected;
  interim=!done||working||keys.some(k=>['failed','stopped'].includes(state[k]?.phase));
  text('range',periodLabel(first,last));
  $('waiting').hidden=loaded;
  $('plot').hidden=!loaded||on('tabular');
  $('list').hidden=!loaded||!on('tabular');
  for(const id of ['csv','tabular','daily','rolling']) $(id).disabled=!loaded;
  $('source').disabled=!loaded;
  for(const key of keys){
    $('source').querySelector('[value='+key+']').disabled=!available[key];
    text(key+'Count',loaded&&available[key]?number(sum(rows,key)):'–');
  }
  $('bar').style.width=(100*rows.length/expected)+'%';
  $('bar').parentElement.setAttribute('aria-label',rows.length+' von '+expected+' Tagen geladen');
  const incomplete=keys.some(k=>['failed','stopped'].includes(state[k]?.phase));
  const subtitle=working?base?'Aktualisiere Daten':'Abgleich läuft':incomplete?'Abruf mit Lücken':'Abruf abgeschlossen';
  text('headline',loaded?subtitle+' · '+rows.length+' von '+expected+' Tagen':working?'Browser ruft die Quellen ab …':'Keine Tageswerte verfügbar');
  text('unique',source==='all'?(done?'Ohne Mehrfachzählungen':'Zwischenstand'):label[source]);
  text('days',loaded?'Über '+rows.length+' Tage':'Kalendertage in UTC');
  text('kevLabel',available.kev?'Im CISA-KEV-Katalog':state.kev?.phase==='loading'?'Katalog wird geladen':'Kein KEV-Abgleich');
  const today=data&&data.stop===stop?'Heute bisher '+number(data.today[source])+' CVEs · laufender UTC-Tag':'Datenstand vom '+date(data?.stop||stop,compact);
  text('today',loaded?today:'Kalendertage in UTC');
  text('quality',working?'Abruf verfolgen':incomplete?'Lücken und Quellen anzeigen':'Datenstand und Abdeckung');
  text('overlap',loaded?number(sum(rows,'multiple'))+' von '+number(sum(rows,'all'))+' CVEs im geladenen Zeitraum wurden auch in weiteren Quellen gefunden. Jede ID zählt nur einmal.':'Jede CVE-ID zählt nur einmal. Die Zuordnungen zu den weiteren Quellen können sich überschneiden.');
  if(!loaded){
    for(const id of ['total','average','max','exploited']) text(id,'–');
    text('maxDate','Pro Kalendertag');
    $$('.spark').forEach(svg=>svg.replaceChildren());
    $('chart').replaceChildren();$('list').replaceChildren();
    const fetching=state.nvd?.phase==='loading';
    $('waiting').querySelector('i').hidden=!fetching;
    text('waitText',fetching?'Veröffentlichungen werden geladen …':'Keine NVD-Tageswerte');
    text('waitNote',fetching?'Die Kurve erscheint mit den ersten vollständigen Tagen.':'Prüfe die Internetverbindung und den Abrufstatus. Über „Daten aktualisieren“ kannst du es erneut versuchen.');
    hide();
    return;
  }
  const max=rows.reduce((a,b)=>a.value>b.value?a:b);
  text('total',number(total));
  text('average',number(total/rows.length));
  text('max',number(max.value));
  text('maxDate',max.value?'Am '+date(max.date):'Keine Einträge');
  text('exploited',available.kev?number(sum(rows,'exploited')):'–');
  const series=['value','mean','value','exploited'];
  $$('.spark').forEach((el,i)=>{
    const values=rows.map(r=>r[series[i]]).filter(v=>v!=null);
    if((i===3&&!available.kev)||values.length<3) el.replaceChildren();
    else spark(el,values,i);
  });
  const retained=rows.findIndex(r=>r.date===previousDate);
  index=retained<0?rows.length-1:retained;
  $('plot').setAttribute('aria-valuemax',String(rows.length));
  $('rolling').disabled=rows.length===0||rows.at(-1).mean===null;
  if($('rolling').disabled) setOn($('daily'),true);
  drawTable();draw();
  if(inspecting&&!$('plot').hidden) inspect(index);
}
function spark(svg,values,idx) {
  const count=Math.min(28,values.length);
  const a=Array.from({length:count},(_,i)=>{
    const part=values.slice(Math.floor(i*values.length/count),Math.floor((i+1)*values.length/count));
    return idx===2 ? Math.max(...part) : part.reduce((s,v)=>s+v,0)/part.length;
  });
  const min=Math.min(...a),max=Math.max(...a);
  const p=a.map((v,i)=>[100*i/(a.length-1),38-31*(v-min)/(max-min||1)]);
  const id='fill'+idx;
  svg.setAttribute('viewBox','0 0 100 46');
  svg.setAttribute('preserveAspectRatio','none');
  svg.innerHTML=`<defs><linearGradient id="${id}" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".2"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>
  <path d="${line(p)}L100,46H0Z" fill="url(#${id})"/><path d="${line(p)}" fill="none" stroke="currentColor" vector-effect="non-scaling-stroke" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>`;
}
function draw() {
  hide();
  if($('plot').hidden||rows.length===0) return;
  const width=$('plot').clientWidth,h=$('plot').clientHeight;
  const mobile=width<550,left=mobile?35:49,right=mobile?14:22,top=23,bottom=h-36;
  const daily=on('daily'),mean=on('rolling');
  const max=Math.max(1,...rows.map(d=>Math.max(daily?d.value:0,mean?d.mean:0)));
  const scale=10**Math.floor(Math.log10(max/5));
  const step=Math.max(1,([1,1.5,2,2.5,3,4,5,6,8,10].find(s=>max<=s*scale*6)||10)*scale);
  const ticks=Math.ceil(max/step),limit=ticks*step;
  const x=i=>rows.length===1?(left+width-right)/2:left+(width-right-left)*i/(rows.length-1);
  const y=v=>bottom-(bottom-top)*v/limit;
  layout={x,y,width,top,bottom,left,right};
  let svg=`<defs><linearGradient id="area" x2="0" y2="1"><stop stop-color="var(--graph)" stop-opacity=".37"/><stop offset="1" stop-color="var(--graph)" stop-opacity=".035"/></linearGradient></defs>`;
  for(let i=0;i<=ticks;i++){
    const v=i*step;
    svg+=`<text x="${left-(mobile?8:14)}" y="${y(v)+4}" text-anchor="end">${number(v)}</text><path d="M${left} ${y(v)}H${width-right}" stroke="var(--grid)" stroke-dasharray="${i?'4 5':'none'}"/>`;
  }
  const labels=Math.min(rows.length,clamp(Math.floor(width/(mobile?75:98)),4,12));
  for(let n=0;n<labels;n++) {
    const i=Math.round(n*(rows.length-1)/Math.max(1,labels-1));
    svg+=`<text x="${Math.min(x(i),width-(mobile?21:24))}" y="${h-7}" text-anchor="middle">${date(rows[i].date,short)}</text>`;
  }
  const path=(key,color,stroke)=>`<path d="${line(rows.flatMap((d,i)=>d[key]==null?[]:[[x(i),y(d[key])]]))}" fill="none" stroke="${color}" stroke-linecap="round" stroke-linejoin="round" stroke-width="${stroke}"/>`;
  if(daily) {
    const curve=line(rows.map((d,i)=>[x(i),y(d.value)]));
    svg+=`<path d="${curve}V${bottom}H${left}Z" fill="url(#area)"/>`+path('value','var(--graph)',mobile?1.55:2.1);
  }
  if(mean&&rows.at(-1).mean!=null) svg+=path('mean','var(--mean)',mobile?1.9:2.65);
  if(daily&&rows.some(r=>r.value>0)){
    const peak=Math.max(...rows.map(d=>d.value)),i=rows.findLastIndex(d=>d.value===peak);
    const px=x(i),py=y(peak),label=number(peak);
    const w=label.length*7+18;
    const loc=clamp(px,left+w/2,width-right-w/2);
    svg+=`<g id="high"><circle cx="${px}" cy="${py}" r="8" fill="var(--graph)" opacity=".15"/><circle cx="${px}" cy="${py}" r="4.3" fill="var(--graph)" stroke="var(--paper)" stroke-width="2"/><rect x="${loc-w/2}" y="${py-31}" width="${w}" height="21" rx="6" fill="var(--glow)"/><text x="${loc}" y="${py-16}" text-anchor="middle" fill="var(--violet)" font-weight="800">${label}</text></g>`;
  }
  $('chart').innerHTML=svg;
  describe();
}
function describe() {
  const row=rows[index];
  if(!row) return;
  $('plot').setAttribute('aria-valuenow',String(index+1));
  $('plot').setAttribute('aria-valuetext',date(row.date)+', '+number(row.value)+' CVEs, 7-Tage-Mittel '+(row.mean==null?'noch offen':number(row.mean)));
}
function inspect(i) {
  if(!rows.length||!layout) return;
  index=clamp(i,0,rows.length-1);
  const row=rows[index],{x,y,top,bottom,width}=layout;
  const cx=x(index);
  const cursor=$('cursor'),tip=$('tip');
  tip.hidden=cursor.hidden=false;
  if($('high')) $('high').style.visibility='hidden';
  Object.assign(cursor.style,{top:top+'px',height:(bottom-top)+'px',left:cx+'px'});
  tip.firstElementChild.textContent=date(row.date);
  ['daily','rolling'].forEach((key,j)=>{
    const v=j?row.mean:row.value;
    const item=tip.children[j+1],dot=cursor.children[j];
    item.hidden=dot.hidden=!on(key)||v==null;
    item.innerHTML=(j?'7-Tage-Mittel':'Tageswert')+'<strong>'+number(v)+'</strong>';
    dot.style.top=(y(v)-top)+'px';
  });
  tip.style.left=clamp(cx+tip.offsetWidth+20>width?cx-tip.offsetWidth-15:cx+15,0,width-tip.offsetWidth)+'px';
  tip.style.top=Math.max(0,Math.min(y(on('daily')?row.value:row.mean)-tip.offsetHeight/2,bottom-tip.offsetHeight))+'px';
  describe();
}
function hide(){
  $('tip').hidden=$('cursor').hidden=true;
  if($('high')) $('high').style.visibility='';
}
function point(e) {
  if(!layout||!rows.length) return;
  const x=e.clientX-$('plot').getBoundingClientRect().left;
  inspect(Math.round((x-layout.left)/(layout.width-layout.left-layout.right)*(rows.length-1)));
}
$('plot').onpointermove=$('plot').onpointerdown=point;
$('plot').onpointerleave=e=>{if(e.pointerType!=='touch') hide()};
$('plot').onpointercancel=hide;
$('plot').onfocus=()=>inspect(index);
$('plot').onblur=hide;
$('plot').onkeydown=e=>{
  const keys={ArrowLeft:index-1,ArrowRight:index+1,ArrowDown:index-1,ArrowUp:index+1,Home:0,End:rows.length-1};
  if(e.key==='Escape') hide();
  if(Object.hasOwn(keys,e.key)){e.preventDefault();inspect(keys[e.key]);}
};
document.addEventListener('pointerdown',e=>{if(!$('plot').contains(e.target)) hide()});
$('source').onchange=e=>{source=e.target.value;refresh()};
$$('[data-range]').forEach(btn=>btn.onclick=()=>{
  range=btn.dataset.range;
  if(range==='12'&&months!==12){
    if(!worker||keys.some(k=>state[k]?.phase==='stopped')) load();
    else worker.postMessage({type:'extend'});
  }
  $$('[data-range]').forEach(b=>setOn(b,b===btn));
  refresh();
});
for(const key of ['daily','rolling']) $(key).onclick=()=>{
  setOn($(key),!on(key));
  if($('rolling').disabled) setOn($('daily'),true);
  if(!on('daily')&&!on('rolling')) setOn($(key==='daily'?'rolling':'daily'),true);
  draw();
};
$('tabular').onclick=()=>{
  const table=!on('tabular');
  setOn($('tabular'),table);
  $('tabular').querySelector('span').textContent=table?'Diagramm':'Tabelle';
  $('tabular').querySelector('use').setAttribute('href',table?'#activity':'#table');
  $('plot').hidden=table;$('list').hidden=!table;
  drawTable();
  document.querySelector('.legend').style.visibility=table?'hidden':'';
  draw();
};
$('csv').onclick=()=>{
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([csv(rows,source,available,interim)],{type:'text/csv;charset=utf-8'}));
  a.download='CVE-Puls-'+(interim?'Zwischenstand-':'')+source+'-'+rows[0].date+'-'+rows.at(-1).date+'.csv';
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);
};
$('theme').onclick=()=>{
  const dark=document.documentElement.classList.toggle('dark');
  $('theme').querySelector('use').setAttribute('href',dark?'#sun':'#moon');
  $('theme').title=dark?'Helle Ansicht':'Dunkle Ansicht';
  $('theme').setAttribute('aria-label',$('theme').title);
  ribbon($('wave'));
};
const dialogs=$$('dialog');
const targetId=()=>location.hash.slice(1);
function route() {
  const id=targetId();
  const target=dialogs.find(el=>el.id===(id==='datenfluesse'?'datenschutz':id));
  for(const dialog of dialogs) if(dialog.open && dialog!==target) dialog.close();
  if(target) {
    if(!target.open) target.showModal();
    target.scrollTop=id==='datenfluesse'?$(id).offsetTop-80:0;
  }
  $$('nav a').forEach(a=>a.classList.toggle('current',a.hash===(['quellen','methodik'].includes(id)?location.hash:'#oben')));
}
for(const dialog of dialogs){
  dialog.querySelector('.dismiss').onclick=()=>dialog.close();
  dialog.onclick=e=>{
    if(e.target!==dialog) return;
    const r=dialog.getBoundingClientRect();
    if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom) dialog.close();
  };
  dialog.onclose=()=>{
    if(!dialogs.some(d=>d.open)&&(dialog.id===targetId() || targetId()==='datenfluesse')){
      history.replaceState(null,'',location.pathname+location.search);
      route();
    }
  };
}
window.addEventListener('hashchange',route);
function describeSource(key,s,details=false){
  if(!s) return 'Wartet';
  const n=number(s.count||0);
  const dateText=s.latest?date(s.latest,compact):'';
  if(s.phase==='failed') return (s.count?n+' · ':'')+(details?s.error:s.error.includes('GitHub-Limit')?'GitHub-Limit':'Abruffehler');
  if(s.phase==='stopped') return (s.count?n+' · ':'')+'gestoppt';
  if(s.hint){
    const seconds=Math.ceil((s.retryAt-Date.now())/1000);
    return seconds>0?s.hint.replace(/in [0-9]+ s/,'in '+seconds+' s'):'Erneuter Versuch …';
  }
  if(s.cachedAt&&!s.fresh&&s.phase==='loading') return n+' · prüfe Änderungen';
  if(!s.count&&s.phase==='loading') return 'Verbindung …';
  if(key==='nvd') return n+' Einträge'+(details&&s.from?' ab '+date(s.from,compact):'');
  if(key==='wid') return n+' Meldungen'+(details?' · '+number(s.ids)+' verschiedene CVE-IDs · letzte Änderung '+dateText+(s.skipped?' · '+number(s.skipped)+(s.skipped===1?' anderer Eintrag':' andere Einträge')+' übersprungen':''):'');
  if(key==='kev') return n+' IDs'+(details?' · Katalog vom '+dateText:'');
  if(key==='open') return details?n+' Dateinamen · '+s.years.join(', ')+(s.truncated.length?' · Liste gekürzt für '+s.truncated.join(', '):''):'Teilauswahl · '+n;
}
function showSource(k){
  const s=state[k];
  const task=$('task-'+k);
  task.dataset.state=s?.phase||'';
  task.querySelector('span').textContent=describeSource(k,s);
  const responses=s?.responses?' · '+number(s.responses)+(s.responses===1?' Antwort':' Antworten'):'';
  const delta=s?.changed==null?'':s.changed===0?' · unverändert':' · '+number(s.changed)+' geändert';
  const received=s?.cachedAt&&!s.fresh?' · letzter Stand vom '+stamp(s.cachedAt):s?.at?' · gelesen um '+s.at.slice(11,19)+' UTC':'';
  text('state-'+k,describeSource(k,s,true)+delta+responses+received);
}
function showState(){
  working=keys.some(k=>state[k]?.phase==='loading');
  const failures=keys.filter(k=>['failed','stopped'].includes(state[k]?.phase));
  const timestamp=new Date().toISOString().slice(11,19)+' UTC';
  $('status').classList.toggle('busy',working);
  $('status').classList.toggle('stale',failures.length>0);
  $('stopLoad').hidden=!working;
  $('retry').hidden=!(failures.length&&worker&&iso(now)===iso(Date.now()));
  document.querySelector('.syncbox').classList.toggle('working',working);
  text('updated',working?'Datenabruf läuft':failures.length?'Teilstand · '+timestamp:'Berechnet · '+timestamp);
  available={all:!!data};
  for(const k of keys){
    const s=state[k];
    available[k]=k==='nvd'?!!data:!!s?.count;
    showSource(k);
  }
  clearInterval(retryTimer);
  const waiting=keys.filter(k=>state[k]?.hint);
  if(waiting.length) retryTimer=setInterval(()=>waiting.forEach(showSource),1000);
  if(!available[source]) source=$('source').value='all';
  const warning=failures.length?'Ohne vollständige Daten von '+failures.map(k=>label[k]).join(', ')+'. ':'';
  let note=working?'Die Kurve wächst mit jedem vollständigen Tagesabschnitt. Der Abruf kann mehrere Minuten dauern.':'BSI und OpenCVE zeigen die gefundenen Teilmengen. Der Gesamtwert basiert auf der NVD.';
  if(working&&base) note='Letzter Stand aus dem '+base.kind+' vom '+stamp(base.at)+'. Der Browser prüft Änderungen und ergänzt fehlende Tage.';
  if(!working&&!data) note='Der Browser hat keine auswertbaren Veröffentlichungsdaten empfangen.';
  if(!working&&data&&state.nvd?.phase!=='done') note='Es sind nur die vollständig geladenen Tage enthalten.';
  if(!working&&data&&failures.length) note='Unter „Details“ kannst du den Abruf fortsetzen. Bereits geladene Tage bleiben erhalten.';
  if(data&&base&&!state.nvd?.fresh&&state.nvd?.phase==='failed') note='Die Kurve zeigt den letzten NVD-Stand vom '+stamp(base.at)+'. Du kannst den Abruf unter „Details“ fortsetzen.';
  if(!working&&data&&!failures.length&&state.nvd?.changed!=null) note=(state.nvd.changed?number(state.nvd.changed)+(state.nvd.changed===1?' NVD-Zuordnung':' NVD-Zuordnungen')+' aktualisiert. ':'NVD-Stand bestätigt. ')+'BSI und OpenCVE zeigen Teilmengen.';
  text('runNote',warning+note);
  text('progress',working?'Die Quellen werden direkt in deinem Browser abgerufen.':warning+'Letzter Abruf in diesem Tab um '+timestamp+'.');
  refresh();
}
function load(){
  generation++;
  base=null;
  const cache=preference();
  if(!worker) displayCache(cache);
  now=Date.now();
  months=range==='12'?12:6;
  state=Object.fromEntries(keys.map(k=>[k,{...state[k],phase:'loading',hint:'',retryAt:0}]));
  showState();
  const fail=()=>{
    worker?.terminate();worker=null;
    for(const k of keys) state[k]={phase:'failed',error:'Browser konnte den Hintergrundprozess nicht starten'};
    showState();
  };
  try{
    if(!worker){
      const url=URL.createObjectURL(new Blob([$('workerCode').textContent],{type:'text/javascript'}));
      worker=new Worker(url);
      URL.revokeObjectURL(url);
      worker.onerror=fail;
      worker.onmessage=({data:msg})=>{
        if(msg.type==='cache'){
          if(!msg.enabled) try{localStorage.removeItem(prefKey)}catch{}
          displayCache(msg.enabled,msg.message,msg.error);
          return;
        }
        if(msg.type!=='status'||msg.generation!==generation) return;
        base=msg.base;
        now=msg.now;
        months=msg.months;
        if(msg.data) data=msg.data;
        else if(!msg.from) data=null;
        state=msg.status;
        showState();
      };
    }
    worker.postMessage({type:'start',months,generation,cache});
  }catch{fail()}
}
$$('.again').forEach(btn=>btn.onclick=()=>load());
$('stopLoad').onclick=()=>worker?.postMessage({type:'cancel'});
$('retry').onclick=()=>{
  if(iso(now)!==iso(Date.now())) return load();
  worker?.postMessage({type:'retry'});
};
route();
if(['datenschutz','datenfluesse','lizenzen','methodik'].includes(targetId())){
  refresh();
  text('progress','Beim Schließen der Hinweise startet der Abruf.');
  const startAfter=()=>{
    if(dialogs.some(d=>d.open)) return;
    for(const dialog of dialogs) dialog.removeEventListener('close',startAfter);
    if(!worker) load();
  };
  for(const dialog of dialogs) dialog.addEventListener('close',startAfter);
}else load();
new ResizeObserver(draw).observe($('plot'));
new ResizeObserver(()=>ribbon($('wave'))).observe($('wave'));
