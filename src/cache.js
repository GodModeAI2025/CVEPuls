import {day,iso,period} from './calendar.js';

const name='CVE-Puls/Browser/2';
const version=2;
export const lifetime=30*day;
let connection;
function open(){
  if(!connection){
    connection=new Promise((resolve,reject)=>{
      const req=indexedDB.open(name,1);
      req.onupgradeneeded=()=>req.result.createObjectStore('sources');
      req.onerror=()=>reject(req.error);
      req.onblocked=()=>reject(Error('Speicher blockiert'));
      req.onsuccess=()=>{
        const db=req.result;
        db.onversionchange=()=>{db.close();connection=null};
        resolve(db);
      };
    }).catch(error=>{connection=null;throw error});
  }
  return connection;
}
async function transaction(mode,work){
  const db=await open();
  return new Promise((resolve,reject)=>{
    const tx=db.transaction('sources',mode);
    const store=tx.objectStore('sources');
    let value;
    tx.oncomplete=()=>resolve(value);
    tx.onabort=()=>reject(tx.error||Error('Speichern unterbrochen'));
    work(store,result=>{value=result});
  });
}
export async function enableCache(){
  await transaction('readwrite',store=>store.put(true,'enabled'));
}
export async function clearCache(){
  await transaction('readwrite',store=>store.clear());
}
export async function readCache(){
  return transaction('readonly',(store,done)=>{
    const enabled=store.get('enabled');
    enabled.onsuccess=()=>{
      if(!enabled.result) return done(null);
      const all=store.getAll();
      all.onsuccess=()=>done(all.result.filter(obj=>obj?.key));
    };
  });
}
export function canReplace(old,saved){
  if(!old||saved.at-old.at>lifetime) return true;
  if(old.at>saved.at) return false;
  if(old.at===saved.at&&old.progress>saved.progress) return false;
  // A second tab starting from scratch must not replace a broader, valid
  // NVD interval with only its first couple of days.
  if(saved.key==='nvd'&&old.progress>saved.progress){
    return saved.from<=period(saved.at,12).from;
  }
  return true;
}
export async function writeCache(saved){
  return transaction('readwrite',(store,done)=>{
    const check=store.get('enabled');
    check.onsuccess=()=>{
      if(!check.result) return done(false);
      const prior=store.get('clock-'+saved.key);
      prior.onsuccess=()=>{
        const old=prior.result;
        if(!canReplace(old,saved)) return done(false);
        store.put({at:saved.at,progress:saved.progress},'clock-'+saved.key);
        store.put(saved,saved.key);
        done(true);
      };
    };
  });
}
export async function expire(key,at){
  await transaction('readwrite',store=>{
    const prior=store.get('clock-'+key);
    prior.onsuccess=()=>{
      if(prior.result?.at===at){
        store.delete(key);
        store.delete('clock-'+key);
      }
    };
  });
}

// Persist only normalized identifiers, dates and synchronization cursors.
// No raw API responses, advisories, product names or descriptive text.
export function snapshot(run,key){
  const base={key,version};
  if(key==='nvd'&&run.from&&run.nvdAt&&run.from<=iso(run.nvdAt)){
    return {...base,at:run.nvdAt,from:run.from,progress:-Date.parse(run.from),ids:run.ids};
  }
  if(key==='wid'&&run.wid.at&&run.wid.items.size){
    return {...base,at:run.wid.at,progress:run.wid.items.size,wid:run.wid};
  }
  if(key==='open'&&run.openAt&&run.openYears.length){
    return {...base,at:run.openAt,progress:run.openYears.length,ids:run.refs.open,years:run.openYears,
      truncated:run.truncated,revision:run.revision,trees:run.trees};
  }
  if(key==='kev'&&run.kevAt&&run.refs.kev.size){
    return {...base,at:run.kevAt,progress:1,ids:run.refs.kev,revision:run.kevRevision,latest:run.kevDate};
  }
}
export function indexWid(run){
  const refs=new Set();
  for(const item of run.wid.items.values()) for(const id of item.ids) refs.add(id);
  run.refs.wid=refs;
}
export function restore(run,entry){
  if(!entry||entry.version!==version||!Number.isFinite(entry.at)||entry.at>run.now||run.now-entry.at>lifetime) return false;
  const {key,at,ids}=entry;
  const earliest=period(run.now,12).from;
  let stats;
  if(key==='nvd'){
    if(!(ids instanceof Map)||!/^\d{4}-\d{2}-\d{2}$/.test(entry.from)||!Number.isFinite(Date.parse(entry.from))||entry.from>iso(at)) return false;
    run.from=entry.from<earliest?earliest:entry.from;
    run.nvdAt=at;
    const through=iso(at);
    for(const [id,d] of ids) if(d&&d>=run.from&&d<=through) run.ids.set(id,d);
    stats={count:run.ids.size,from:run.from};
  }else if(key==='wid'){
    if(!(entry.wid?.items instanceof Map)||!entry.wid.items.size||!entry.wid.since) return false;
    run.wid={...entry.wid,items:new Map(entry.wid.items)};
    for(const [id,item] of run.wid.items) if(item.stamp<Date.parse(earliest)) run.wid.items.delete(id);
    run.wid.lastPage=null;
    if(!run.wid.complete) run.wid.page=Math.max(1,run.wid.page-1);
    indexWid(run);
    stats={count:run.wid.items.size,ids:run.refs.wid.size,from:run.wid.since,latest:iso(run.wid.updated),skipped:run.wid.skipped};
  }else if(key==='open'){
    if(!(ids instanceof Set)||!ids.size||!Array.isArray(entry.years)||!entry.years.length||!Array.isArray(entry.truncated)) return false;
    run.refs.open=new Set(ids);
    run.openAt=at;
    run.openYears=entry.years.slice();
    run.truncated=entry.truncated.slice();
    run.revision=entry.revision;
    run.trees=entry.trees;
    stats={count:ids.size,years:run.openYears,truncated:run.truncated};
  }else if(key==='kev'){
    if(!(ids instanceof Set)||!ids.size||!entry.latest) return false;
    run.refs.kev=new Set(ids);
    run.kevDate=entry.latest;
    run.kevRevision=entry.revision;
    run.kevAt=at;
    stats={count:ids.size,latest:run.kevDate};
  }else return false;
  run.status[key]={...stats,phase:'loading',cachedAt:at,at:new Date(at).toISOString()};
  return true;
}
