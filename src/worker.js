import {aggregate} from './aggregate.js';
import {createRun,loadNvd,loadWid,loadOpen,loadKev} from './live.js';
import {request} from './network.js';
import {snapshot,restore,readCache,writeCache,clearCache,enableCache,expire,lifetime} from './cache.js';
import {period,iso} from './calendar.js';

const loaders={nvd:loadNvd,wid:loadWid,open:loadOpen,kev:loadKev};
const keys=Object.keys(loaders);
let active,storage=false,storageEpoch=0;
function storageMessage(message,error=false){
  postMessage({type:'cache',enabled:storage,message,error});
}
function storeFailure(){
  storage=false;
  storageMessage('Speichern nicht möglich. Die Auswertung läuft in diesem Tab weiter.',true);
}
async function remember(run,key){
  if(!storage||run!==active) return;
  const epoch=storageEpoch;
  try{
    const entry=snapshot(run,key);
    if(!entry) return;
    const saved=await writeCache(entry);
    if(storage&&epoch===storageEpoch&&run===active&&saved&&key==='nvd')
      storageMessage('NVD-Stand gespeichert · '+new Date(entry.at).toISOString().slice(11,19)+' UTC');
  }catch{if(epoch===storageEpoch) storeFailure()}
}
async function configure(value){
  const epoch=++storageEpoch;
  storage=false;
  try{
    if(!value){
      await clearCache();
      if(epoch===storageEpoch) storageMessage('Cache gelöscht. Daten bleiben nur in diesem Tab.');
      return;
    }
    await enableCache();
    if(epoch!==storageEpoch) return;
    storage=true;
    storageMessage('Cache aktiv · speichert geladene Abschnitte');
    if(active) for(const key of keys) remember(active,key);
  }catch{
    if(epoch!==storageEpoch) return;
    if(value) storeFailure();
    else storageMessage('Löschen fehlgeschlagen. Bitte die Websitedaten im Browser prüfen.',true);
  }
}
function publish(run,recount=false){
  if(run!==active) return;
  const state={type:'status',generation:run.generation,now:run.now,status:run.status,months:run.months,from:run.from,base:run.base};
  if(recount&&run.from){
    // Keep an older snapshot dated to its actual day until the changes have
    // arrived. Never turn intervening days into artificial zeroes.
    state.data=aggregate(run.nvdAt||run.now,run.from,run.ids,run.refs);
    state.data.anchor=iso(run.now);
  }
  postMessage(state);
}
async function launch(run,key){
  const state=run.status[key]={...run.status[key],phase:'loading',hint:'',error:'',retryAt:0};
  const signal=run.controller.signal;
  const notify=(msg,retryAt)=>{
    if(signal.aborted) return;
    state.hint=msg;
    state.retryAt=retryAt;
    publish(run);
  };
  const emit=fields=>{
    if(signal.aborted) return;
    Object.assign(state,fields,{hint:'',retryAt:0,at:new Date().toISOString(),fresh:true});
    remember(run,key);
    publish(run,true);
  };
  try{
    const get=async url=>{
      const result=await request(key,url,signal,notify);
      if(signal.aborted) throw new DOMException('Abgebrochen','AbortError');
      state.responses=(state.responses||0)+1;
      return result;
    };
    await loaders[key](run,get,emit);
    if(signal.aborted) return;
    state.phase=key==='open'||key==='wid'?'partial':'done';
  }catch(error){
    if(signal.aborted) return;
    state.phase='failed';
    state.error=error.message||'Keine Verbindung';
  }
  state.hint='';
  state.retryAt=0;
  publish(run,true);
}
async function start(months,generation,permitted){
  const previous=active;
  previous?.controller.abort();
  const run=active=createRun(Date.now(),months);
  run.generation=generation;
  run.controller=new AbortController();
  run.status=Object.fromEntries(keys.map(key=>[key,{phase:'loading'}]));
  const epoch=storageEpoch;
  let entries=[];
  const fromTab=previous?.ready;
  if(fromTab) entries=keys.map(key=>snapshot(previous,key)).filter(Boolean);
  else if(permitted){
    try{
      const cached=await readCache();
      if(epoch===storageEpoch&&run===active){
        storage=Boolean(cached);
        if(storage) entries=cached;
        else storageMessage('Kein gespeicherter Stand. Cache bei Bedarf erneut aktivieren.');
      }
    }catch{if(epoch===storageEpoch) storeFailure()}
  }
  if(active!==run||run.controller.signal.aborted) return;
  for(const entry of entries){
    try{
      if(!restore(run,entry)&&storage&&run.now-entry.at>lifetime) expire(entry.key,entry.at).catch(()=>{});
    }catch{
      // One damaged source must not prevent the others from loading.
      if(storage) expire(entry.key,entry.at).catch(()=>{});
    }
  }
  if(run.nvdAt){
    run.base={at:run.nvdAt,kind:fromTab?'Tab':'Cache'};
    if(storage) storageMessage('Cache aktiv · gespeicherter Stand geladen');
  }else if(storage) storageMessage('Cache aktiv · wartet auf Tageswerte');
  run.ready=true;
  publish(run,true);
  for(const key of keys) launch(run,key);
}
self.onmessage=({data})=>{
  if(data.type==='start') return start(data.months===12?12:6,data.generation,data.cache);
  if(data.type==='cache') return configure(data.value);
  if(!active) return;
  if(data.type==='retry'){
    if(active.controller.signal.aborted) active.controller=new AbortController();
    for(const key of keys) if(['stopped','failed'].includes(active.status[key]?.phase)) launch(active,key);
    publish(active,true);
    return;
  }
  if(data.type==='cancel'){
    active.controller.abort();
    for(const state of Object.values(active.status)){
      if(state.phase==='loading') Object.assign(state,{phase:'stopped',hint:'',retryAt:0});
    }
    publish(active,true);
    return;
  }
  if(data.type==='extend'&&active.months===6){
    if(active.controller.signal.aborted) return start(12,active.generation,storage);
    active.months=12;
    if(active.status.nvd.phase==='done'&&active.from>period(active.now,12).from) launch(active,'nvd');
    if(['done','partial'].includes(active.status.wid.phase)) launch(active,'wid');
    publish(active,true);
  }
};
