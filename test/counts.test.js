import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {aggregate,insert,kevIds,openIds,publicAdvisory,publication,validId} from '../src/aggregate.js';
import {rangeStart,day,iso,period} from '../src/calendar.js';
import {loadWid,loadOpen,loadNvd,loadKev,nvdWindow,createRun} from '../src/live.js';
import {view,csv} from '../src/series.js';

// These are generated test cases, never records from an advisory.
const now=Date.UTC(2099,11,18,10,20), start=Date.UTC(2099,11,12);
const key=i=>['CVE',2099,String(i).padStart(5,'0')].join('-');
const row=(i,t)=>({cve:{id:key(i),published:iso(t)+'T12:00:00.000',vulnStatus:'New'}});
const id=key(1);
const dummy=()=>{};
function notice(i=1){
  return {document:{distribution:{tlp:{label:'WHITE'}},publisher:{namespace:'https://www.bsi.bund.de'},
    tracking:{id:['WID','SEC','W',2099,i].join('-'),current_release_date:iso(now)}},
    vulnerabilities:[{cve:key(i)},{cve:key(i).toLowerCase()}]};
}
test('Keine CVE-Daten oder persistenten Ablagen in der ausgelieferten HTML-Datei',()=>{
  const text=readFileSync('docs/index.html','utf8');
  assert.doesNotMatch(text,/CVE-\d{4}-\d{4,}|daily\.json|application\/json" id="data"|localStorage|indexedDB|sessionStorage|public-index/i);
  assert.match(text,/Daten aktualisieren/);
  assert.match(text,/vulnerability\.circl\.lu/);
});
test('Normalisierung, Abweisung ungültiger Kennungen und Daten',()=>{
  assert.equal(validId(' '+id.toLowerCase()),id);
  assert.equal(validId('ohne Kennung'),null);
  assert.throws(()=>publication({id,published:'2099-02-29'}));
});
test('Wiederholungen, auch in vier Quellen und an einem anderen Tag, zählen einmal',()=>{
  const ids=new Map(),refs=new Set([id]);
  for(const [k,t] of [[id,start+day],[id.toLowerCase(),start],[id,start]]) insert(ids,publication({id:k,published:iso(t)}));
  const d=aggregate(now,iso(start),ids,{open:refs,wid:refs,kev:refs});
  assert.equal(d.rows.reduce((s,d)=>s+d.all,0),1);
  assert.deepEqual(d.rows[0],{date:iso(start),all:1,nvd:1,open:1,wid:1,kev:1,multiple:1,kevIn:{all:1,nvd:1,wid:1,open:1,kev:1}});
});
test('Zurückgewiesene Einträge bleiben ausgeschlossen',()=>{
  const m=new Map();
  for(const status of ['New','Rejected','New']) insert(m,publication({id,published:iso(start),vulnStatus:status}));
  assert.equal(m.get(id),null);
  assert.equal(aggregate(now,iso(start),m,{}).rows[0].all,0);
});
test('Monatsende und Schaltjahr',()=>{
  assert.equal(rangeStart('2024-02-29',12),'2023-02-28');
  assert.equal(rangeStart('2024-08-31',6),'2024-02-29');
  assert.equal(rangeStart('2024-03-01',30),'2024-01-31');
});
test('Getrennter heutiger Wert, echter Vorlauf und fehlende Mittelwerte',()=>{
  const m=new Map([[id,iso(start)],[key(2),iso(now)]]);
  const d=aggregate(now,iso(start),m,{});
  assert.equal(d.today.all,1);
  assert.equal(d.rows.at(-1).date,iso(now-day));
  assert.equal(view(d,'6','all')[0].mean,null);
  assert.equal(view(aggregate(now,iso(start-day),m,{}),'6','all').at(-1).mean,1/7);
});
test('Nur öffentliche WID-Meldungen des BSI werden zugeordnet',()=>{
  assert.equal(publicAdvisory(notice()).ids.size,1);
  for(const reject of [n=>n.distribution.tlp.label='GREEN',n=>n.publisher.namespace='https://invalid.example',n=>n.tracking.id='other',n=>n.tracking.current_release_date='invalid']){
    const entry=notice();reject(entry.document);assert.equal(publicAdvisory(entry),null);
  }
  assert.equal(publicAdvisory({}),null);
});
test('CIRCL fordert begrenzte Zeiträume an und dedupliziert über Seitengrenzen',async()=>{
  const run=createRun(now);
  const pages=[];
  await loadWid(run,async url=>{
    const params=new URL(url).searchParams;
    assert.equal(params.get('source'),'csaf_certbund');
    assert.equal(params.get('since'),period(now,6).from);
    const page=Number(params.get('page'));pages.push(page);
    return page===1 ? Array.from({length:100},(_,i)=>notice(i+1)) : [notice(100),notice(101)];
  },dummy);
  assert.deepEqual(pages,[1,2]);assert.equal(run.refs.wid.size,101);
  run.months=12;
  await loadWid(run,async url=>{
    const params=new URL(url).searchParams;
    assert.equal(params.get('since'),period(now,12).from);
    assert.equal(params.get('page'),'2');
    return [notice(101),notice(102)];
  },dummy);
  assert.equal(run.refs.wid.size,102);
});
test('CIRCL liefert dieselbe Seite erneut, keine Endlosschleife',async()=>{
  const page=Array.from({length:100},(_,i)=>notice(i+1));
  await assert.rejects(loadWid(createRun(now),async()=>page,dummy),/CIRCL-Seite fehlt/);
});
test('KEV-Datensatz und OpenCVE-Verzeichnisse werden überprüft',async()=>{
  assert.throws(()=>kevIds({count:2,vulnerabilities:[]}));
  assert.throws(()=>openIds({tree:[]}));
  const run=createRun(now);
  await loadKev(run,async()=>({dateReleased:iso(now),count:2,vulnerabilities:[{cveID:id},{cveID:id}]}),dummy);
  assert.equal(run.refs.kev.size,1);
  await loadOpen(run,async url=>({tree:[{type:'blob',path:id+'.json'},{type:'tree',path:'x'}],truncated:url.endsWith(String(new Date(now).getUTCFullYear()))}),dummy);
  assert.equal(run.refs.open.size,1);assert.equal(run.truncated.length,1);
});
test('NVD-Seiten vom neuesten Rand zum älteren Teil, jeweils lückenlos und einmal',async()=>{
  for(const count of [0,1,1999,2000,2001,3999,4000,4001,7654]){
    const all=Array.from({length:count},(_,i)=>row(i,start+Math.floor(i/1500)*day));
    const seen=new Set(),merged=new Map();
    await nvdWindow(start,now,async url=>{
      const offset=Number(new URL(url).searchParams.get('startIndex'));
      assert(!seen.has(offset));seen.add(offset);
      return {totalResults:count,startIndex:offset,vulnerabilities:all.slice(offset,offset+2000)};
    },(from,group)=>{
      for(const [k,d] of group) merged.set(k,d);
      const n=all.filter(r=>r.cve.published.slice(0,10)>=from).length;
      assert.equal([...merged.values()].filter(d=>d>=from).length,n);
    });
    assert.equal(merged.size,count);
    assert.equal(seen.size,Math.max(1,Math.ceil(count/2000)));
  }
});
test('Eine leere NVD-Zwischenseite erzeugt keine falschen Nulltage',async()=>{
  await assert.rejects(nvdWindow(start,now,async()=>({totalResults:5,startIndex:0,vulnerabilities:[]}),dummy),/NVD-Seite/);
});
test('Sechs Monate, danach älteres Halbjahr ohne doppelten Abruf',async()=>{
  const run=createRun(now);
  let edge=now+1;
  async function get(url){
    const p=new URL(url).searchParams;
    const a=Date.parse(p.get('pubStartDate')+'Z'),b=Date.parse(p.get('pubEndDate')+'Z');
    assert.equal(b,edge-1);assert(b-a<91*day);
    edge=a;
    return {startIndex:0,totalResults:1,vulnerabilities:[row(Math.floor(a/day),a)]};
  }
  await loadNvd(run,get,dummy);
  assert.equal(run.from,period(now,6).from);
  run.months=12;
  await loadNvd(run,get,dummy);
  assert.equal(run.from,period(now,12).from);
});
test('Filter, CSV und fehlende Quellen bleiben konsistent',()=>{
  const d=aggregate(now,period(now,12).from,new Map([[id,iso(start)]]),{kev:new Set([id])});
  for(const k of ['all','nvd','kev','wid','open']) for(const range of ['30','3','6','12']){
    const rows=view(d,range,k);
    assert.equal(rows.length,(Date.parse(iso(now))-Date.parse(rangeStart(iso(now),range)))/day);
    const lines=csv(rows,k,{kev:true},true).trim().split('\r\n').slice(1);
    assert.equal(lines.length,rows.length);
    assert(lines.every((l,i)=>Number(l.split(';')[1])===rows[i].value&&l.split(';')[7]===''));
  }
});

test('Ein vollständig leer gemeldeter langer Zeitraum wird nicht als Nullserie gezeigt',async()=>{
  await assert.rejects(nvdWindow(start-8*day,now,async()=>({totalResults:0,startIndex:0,vulnerabilities:[]}),dummy),/keine Einträge/);
});
test('Nach einer Unterbrechung werden bereits geladene Jahreslisten übersprungen',async()=>{
  const run=createRun(now);
  const called=[];
  const get=async url=>{
    called.push(url.slice(-4));
    if(called.length===2) throw Error('Abrufgrenze');
    return {tree:[{type:'blob',path:id+'.json'}],truncated:false};
  };
  await assert.rejects(loadOpen(run,get,dummy),/Abrufgrenze/);
  await loadOpen(run,get,dummy);
  assert.deepEqual(called,['2099','2098','2098','2097']);
  assert.deepEqual(run.openYears,[2099,2098,2097]);
  assert.equal(run.refs.open.size,1);
});
