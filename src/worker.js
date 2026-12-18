import {aggregate} from './aggregate.js';
import {createRun,request,loadNvd,loadWid,loadOpen,loadKev} from './live.js';
import {period} from './calendar.js';

const loaders={nvd:loadNvd, wid:loadWid, open:loadOpen, kev:loadKev};
let active;
function publish(run,recount=false){
  if(run!==active) return;
  const state={type:'status',generation:run.generation,now:run.now,status:run.status,months:run.months,from:run.from};
  if(recount&&run.from) state.data=aggregate(run.now,run.from,run.ids,run.refs);
  postMessage(state);
}
async function launch(run,key){
  const original=run.status[key];
  const state=run.status[key]={...original,phase:'loading',hint:'',error:''};
  const signal=run.controller.signal;
  const notify=msg=>{
    if(signal.aborted) return;
    state.hint=msg;
    publish(run);
  };
  const emit=fields=>{
    if(signal.aborted) return;
    Object.assign(state,fields,{hint:'',at:new Date().toISOString()});
    publish(run,true);
  };
  try{
    const get=async url=>{
      const result=await request(key,url,signal,notify);
      if(!signal.aborted) state.responses=(state.responses||0)+1;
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
  publish(run,true);
}
function start(months,generation) {
  active?.controller.abort();
  const run=active=createRun(Date.now(),months);
  run.generation=generation;
  run.controller=new AbortController();
  run.status={};
  for(const key of Object.keys(loaders)) launch(run,key);
  publish(run);
}
self.onmessage=({data})=>{
  if(data.type==='start') return start(data.months===12?12:6,data.generation);
  if(!active) return;
  if(data.type==='retry'){
    if(active.controller.signal.aborted) active.controller=new AbortController();
    for(const key of Object.keys(loaders)){
      if(['stopped','failed'].includes(active.status[key]?.phase)) launch(active,key);
    }
    publish(active,true);
    return;
  }
  if(data.type==='cancel'){
    active.controller.abort();
    for(const state of Object.values(active.status)){
      if(state.phase==='loading') state.phase='stopped';
    }
    publish(active,true);
  }
  if(data.type==='extend'&&active.months===6){
    if(active.controller.signal.aborted) return start(12,active.generation);
    active.months=12;
    if(active.status.nvd.phase==='done'&&active.from>period(active.now,12).from) launch(active,'nvd');
    if(['done','partial'].includes(active.status.wid.phase)) launch(active,'wid');
    publish(active,true);
  }
};
