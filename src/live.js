import {day,iso,period} from './calendar.js';
import {publication,insert,kevIds,publicAdvisory,openIds} from './aggregate.js';

export const endpoints={
  nvd:'https://services.nvd.nist.gov/rest/json/cves/2.0',
  wid:'https://vulnerability.circl.lu/api/vulnerability/',
  kev:'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
  open:'https://api.github.com/repos/opencve/opencve-kb/git/trees/main:'
};
const waitFor={nvd:6600,wid:3300,open:1100,kev:1000};
const nextRequest={};
const abortError=()=>new DOMException('Abgebrochen','AbortError');
function pause(ms,signal){
  if(signal.aborted) throw abortError();
  if(ms<=0) return;
  return new Promise((resolve,reject)=>{
    const stop=()=>{clearTimeout(timer);reject(abortError())};
    const timer=setTimeout(()=>{signal.removeEventListener('abort',stop);resolve()},ms);
    signal.addEventListener('abort',stop,{once:true});
  });
}
export async function request(source,url,signal,notify){
  for(let attempt=0;;attempt++){
    await pause((nextRequest[source]||0)-Date.now(),signal);
    if(signal.aborted) throw abortError();
    nextRequest[source]=Date.now()+waitFor[source];
    const controller=new AbortController();
    const abort=()=>controller.abort();
    signal.addEventListener('abort',abort,{once:true});
    const timer=setTimeout(abort,60000);
    try{
      const response=await fetch(url,{signal:controller.signal,credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',redirect:'error'});
      if(response.ok) {
        const payload=await response.json();
        if(signal.aborted) throw abortError();
        return payload;
      }
      const code=response.status;
      await response.body?.cancel();
      if(source==='open'&&code===403) {
        const reset=Number(response.headers.get('x-ratelimit-reset'))*1000;
        const stamp=reset>Date.now()?new Date(reset).toISOString().slice(11,19)+' UTC':'später';
        throw Error('GitHub-Limit · '+(stamp==='später'?'später erneut versuchen':'erneut ab '+stamp));
      }
      if(code===429||code===403){
        const seconds=Number(response.headers.get('retry-after'))||60;
        nextRequest[source]=Date.now()+Math.max(31,seconds+1)*1000;
        if(attempt<1&&seconds<=90) {
          notify('Abrufgrenze · warte '+Math.max(31,seconds+1)+' s');
          continue;
        }
      }
      if(code>=500 && attempt===0){
        nextRequest[source]=Date.now()+10000;
        notify('Server beschäftigt · zweiter Versuch');
        continue;
      }
      throw Error('HTTP '+code);
    }catch(error){
      if(signal.aborted) throw abortError();
      if(error instanceof TypeError || error.name==='AbortError') {
        if(attempt===0) {
          nextRequest[source]=Math.max(nextRequest[source],Date.now()+3000);
          notify('Verbindung prüfen · zweiter Versuch');
          continue;
        }
        throw Error('Verbindung fehlgeschlagen');
      }
      throw error;
    }finally{
      clearTimeout(timer);
      signal.removeEventListener('abort',abort);
    }
  }
}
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
export async function loadNvd(run,get,emit){
  const {stop}=period(run.now);
  let edge=run.from?Date.parse(run.from):run.now+1;
  let amount=0;
  while(edge>Date.parse(period(run.now,run.months).from)){
    const target=Date.parse(period(run.now,run.months).from);
    const start=!run.from?Date.parse(stop)-2*day:Math.max(target,edge-90*day);
    await nvdWindow(start,edge-1,get,(from,rows,n,total)=>{
      for(const [id,date] of rows) insert(run.ids,{id,date,rejected:date===null});
      run.from=from;
      emit({from,count:run.ids.size,windowCount:n,windowTotal:total});
    });
    edge=start;
    amount++;
    if(amount>8) throw Error('Unerwartetes Zeitfenster');
  }
}
export async function loadWid(run,get,emit){
  // CIRCL documents since= for time-limited first sync. Only public WID
  // advisories are used; full advisory text never leaves this worker.
  const cap=100;
  const wid=run.wid;
  while(true){
    const since=period(run.now,run.months).from;
    if(since!==wid.since){
      // A longer interval adds older pages to the descending result. Reread
      // the boundary page and use advisory IDs to reject overlap.
      wid.page=Math.max(1,wid.page-1);
      wid.since=since;
      wid.lastPage=null;
    }
    const params=new URLSearchParams({source:'csaf_certbund',since,per_page:String(cap),page:String(wid.page),date_sort:'updated',sort_order:'desc'});
    const result=await get(endpoints.wid+'?'+params);
    const list=Array.isArray(result)?result:result?.data;
    if(!Array.isArray(list)||list.length>cap) throw Error('CIRCL-Antwort unvollständig');
    const pageIds=[];
    for(const raw of list){
      const item=publicAdvisory(raw);
      if(!item) {wid.skipped++;continue}
      pageIds.push(item.id);
      if(wid.seen.has(item.id)) continue;
      wid.seen.add(item.id);
      wid.updated=Math.max(wid.updated,item.stamp);
      for(const id of item.ids) run.refs.wid.add(id);
    }
    const signature=pageIds.join(',');
    if(!wid.seen.size || (list.length===cap&&signature===wid.lastPage)) throw Error('CIRCL-Seite fehlt');
    wid.lastPage=signature;
    wid.page++;
    emit({count:wid.seen.size,ids:run.refs.wid.size,from:since,latest:iso(wid.updated),skipped:wid.skipped});
    if(list.length<cap && since===period(run.now,run.months).from) return;
  }
}
export async function loadOpen(run,get,emit){
  const endYear=Number(iso(run.now).slice(0,4));
  // Filename indexes only. GitHub may truncate very large year directories.
  for(let year=endYear;year>=endYear-2;year--){
    if(run.openYears.includes(year)) continue;
    const result=await get(endpoints.open+year);
    const ids=openIds(result);
    for(const id of ids) run.refs.open.add(id);
    run.openYears.push(year);
    if(result.truncated) run.truncated.push(year);
    emit({count:run.refs.open.size,years:[...run.openYears],truncated:[...run.truncated]});
  }
}
export async function loadKev(run,get,emit){
  const result=await get(endpoints.kev);
  run.refs.kev=kevIds(result);
  emit({count:run.refs.kev.size,latest:iso(result.dateReleased)});
}
export function createRun(now,months=6) {
  return {now,months,ids:new Map(),refs:{wid:new Set(),kev:new Set(),open:new Set()},
    wid:{page:1,seen:new Set(),updated:0,skipped:0},openYears:[],truncated:[]};
}
