import {day,iso,period} from './calendar.js';
import {publication,insert,publicAdvisory} from './aggregate.js';
import {indexWid} from './cache.js';
export {loadOpen,loadKev} from './catalogues.js';

export const endpoints={
  nvd:'https://services.nvd.nist.gov/rest/json/cves/2.0',
  wid:'https://vulnerability.circl.lu/api/vulnerability/',
  kev:'https://raw.githubusercontent.com/cisagov/kev-data/',
  open:'https://api.github.com/repos/opencve/opencve-kb/'
};
const size=2000;
const time=ms=>new Date(ms).toISOString().slice(0,-1);
export async function nvdWindow(start,end,get,complete){
  // Read page 0 for the exact count, then build a contiguous tail from the
  // newest page backwards. Never expose a day split across two pages.
  let total,offset=0,tail=null;
  const pending=new Map();
  for(;;){
    const params=new URLSearchParams({pubStartDate:time(start),pubEndDate:time(end),resultsPerPage:String(size),startIndex:String(offset)});
    const page=await get(endpoints.nvd+'?'+params);
    if(!Number.isSafeInteger(page.totalResults)||page.totalResults<0||page.startIndex!==offset||
       !Array.isArray(page.vulnerabilities)||page.vulnerabilities.length!==Math.min(size,page.totalResults-offset))
       throw Error('Unvollständige NVD-Seite');
    if(page.totalResults===0&&end-start>=7*day) throw Error('NVD hat für den gesamten Zeitraum keine Einträge geliefert');
    total??=page.totalResults;
    if(total!==page.totalResults) throw Error('NVD-Zahl während des Abrufs geändert');
    let first=null,last=null;
    const batch=new Map();
    for(const entry of page.vulnerabilities){
      const row=publication(entry.cve);
      if(row.date<iso(start)||row.date>iso(end)||(last&&row.date<last)) throw Error('NVD-Zeitraum fehlerhaft');
      first??=row.date;
      last=row.date;
      insert(batch,row);
    }
    if(offset===0&&total>size) {
      for(const [id,d] of batch) pending.set(id,d);
      offset=Math.floor((total-1)/size)*size;
      continue;
    }
    if(tail && last>tail) throw Error('NVD-Reihenfolge fehlerhaft');
    tail=first;
    if(offset<=size){
      for(const [id,date] of pending) insert(batch,{id,date,rejected:!date});
      complete(iso(start),batch,total,total);
      return;
    }
    complete(iso(Date.parse(first)+day),batch,total-offset,total);
    offset-=size;
  }
}
// Merge modifications only after every page in the time range was validated.
// Leave the previous cursor untouched on network errors. Updates may change
// the publication date, reject an ID, or reinstate a previously rejected ID.
export async function nvdDelta(run,get){
  const start=Math.max(0,run.nvdAt-10*60000);
  const changes=new Map();
  let total,offset=0;
  do{
    const params=new URLSearchParams({lastModStartDate:time(start),lastModEndDate:time(run.now),resultsPerPage:String(size),startIndex:String(offset)});
    const page=await get(endpoints.nvd+'?'+params);
    if(!Number.isSafeInteger(page.totalResults)||page.totalResults<0||page.startIndex!==offset||
       !Array.isArray(page.vulnerabilities)||page.vulnerabilities.length!==Math.min(size,page.totalResults-offset))
      throw Error('Unvollständige NVD-Änderungsliste');
    total??=page.totalResults;
    if(total!==page.totalResults) throw Error('Änderungsliste während des Abrufs geändert');
    for(const entry of page.vulnerabilities){
      const row=publication(entry.cve);
      if(row.date>iso(run.now)) throw Error('Ungültiger NVD-Zähltag');
      changes.set(row.id,row.rejected||row.date<run.from?null:row.date);
    }
    offset+=page.vulnerabilities.length;
  }while(offset<total);
  let difference=0;
  for(const [id,date] of changes){
    if(date==null){
      if(run.ids.delete(id)) difference++;
    }else if(run.ids.get(id)!==date){
      run.ids.set(id,date);
      difference++;
    }
  }
  run.nvdAt=run.now;
  return difference;
}
function accepted(run){
  let count=0;
  for(const date of run.ids.values()) if(date&&date>=run.from) count++;
  return count;
}
export async function loadNvd(run,get,emit){
  if(run.from&&run.nvdAt&&run.nvdAt<run.now){
    const changed=await nvdDelta(run,get);
    emit({from:run.from,count:accepted(run),changed});
  }
  const {stop}=period(run.now);
  let edge=run.from?Date.parse(run.from):run.now+1;
  let amount=0;
  while(edge>Date.parse(period(run.now,run.months).from)){
    const target=Date.parse(period(run.now,run.months).from);
    const start=!run.from?Date.parse(stop)-2*day:Math.max(target,edge-90*day);
    await nvdWindow(start,edge-1,get,(from,rows,n,total)=>{
      for(const [id,date] of rows) insert(run.ids,{id,date,rejected:date===null});
      if(from>stop) return;
      run.from=from;
      run.nvdAt=run.now;
      emit({from,count:accepted(run),windowCount:n,windowTotal:total});
    });
    edge=start;
    amount++;
    if(amount>8) throw Error('Unerwartetes Zeitfenster');
  }
}
const cap=100;
async function widPage(since,page,get,lastPage){
  const params=new URLSearchParams({source:'csaf_certbund',since,per_page:String(cap),page:String(page),date_sort:'updated',sort_order:'desc'});
  const result=await get(endpoints.wid+'?'+params);
  const list=Array.isArray(result)?result:result?.data;
  if(!Array.isArray(list)||list.length>cap) throw Error('CIRCL-Antwort unvollständig');
  const items=list.map(publicAdvisory).filter(Boolean);
  const signature=items.map(item=>item.id).join(',');
  if(list.length===cap&&(!signature||signature===lastPage)) throw Error('CIRCL-Seite fehlt');
  return {items,signature,skipped:list.length-items.length,done:list.length<cap};
}
function applyWid(run,items){
  let changed=0;
  for(const item of items){
    const older=run.wid.items.get(item.id);
    if(older&&(older.stamp>item.stamp||(older.stamp===item.stamp&&older.ids.size===item.ids.size&&[...item.ids].every(id=>older.ids.has(id))))) continue;
    run.wid.items.set(item.id,{stamp:item.stamp,ids:item.ids});
    run.wid.updated=Math.max(run.wid.updated,item.stamp);
    changed++;
  }
  if(changed) indexWid(run);
  return changed;
}
export async function loadWid(run,get,emit){
  const wid=run.wid;
  function report(extra={}){
    emit({count:wid.items.size,ids:run.refs.wid.size,from:wid.since,latest:iso(wid.updated),skipped:wid.skipped,...extra});
  }
  // With a saved cursor, fetch just new or revised advisories plus one UTC
  // day of overlap. Replace each changed advisory's reference set atomically.
  if(wid.at&&wid.at<run.now){
    const since=iso(wid.at-day);
    const updated=[];
    let page=1,signature=null;
    for(;;){
      const batch=await widPage(since,page++,get,signature);
      updated.push(...batch.items);
      signature=batch.signature;
      if(batch.done) break;
    }
    const changed=applyWid(run,updated);
    wid.at=run.now;
    report({changed});
  }
  for(;;){
    const target=period(run.now,run.months).from;
    if(wid.complete&&wid.since<=target) return;
    if(!wid.since||wid.since>target){
      wid.page=Math.max(1,wid.page-1);
      wid.since=target;
      wid.lastPage=null;
      wid.complete=false;
    }
    const result=await widPage(wid.since,wid.page,get,wid.lastPage);
    applyWid(run,result.items);
    if(!wid.items.size) throw Error('CIRCL-Seite fehlt');
    wid.lastPage=result.signature;
    wid.skipped+=result.skipped;
    wid.page++;
    wid.at=run.now;
    wid.complete=result.done;
    report();
  }
}
export function createRun(now,months=6) {
  return {now,months,status:{},ids:new Map(),refs:{wid:new Set(),kev:new Set(),open:new Set()},
    wid:{page:1,items:new Map(),updated:0,skipped:0,complete:false},openYears:[],truncated:[],trees:{}};
}
