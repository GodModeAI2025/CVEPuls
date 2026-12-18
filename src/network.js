const waitFor={nvd:6800,wid:3300,open:1100,kev:1100};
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

// Keep the minimum gap even if another tab on this origin starts a request.
// Deliver the response immediately, then keep the lock for the remaining gap.
function spaced(source,signal,task){
  if(!globalThis.navigator?.locks?.request||!['nvd','wid'].includes(source)) return task();
  return new Promise((resolve,reject)=>{
    navigator.locks.request('CVEPuls/request/'+source,{signal},async()=>{
      const until=Date.now()+waitFor[source];
      try{resolve(await task())}catch(error){reject(error)}
      await new Promise(done=>setTimeout(done,Math.max(0,until-Date.now())));
    }).catch(reject);
  });
}
export function delayFor(source,attempt,retryAfter){
  const schedule=source==='nvd'?[35,65,100]:[8,35];
  if(attempt>=schedule.length) return null;
  let seconds=Number(retryAfter);
  if(!Number.isFinite(seconds)) seconds=Math.ceil((Date.parse(retryAfter)-Date.now())/1000);
  return Math.max(schedule[attempt],Number.isFinite(seconds)?seconds+1:0);
}
async function fetchJSON(url,signal){
  const controller=new AbortController();
  const abort=()=>controller.abort();
  signal.addEventListener('abort',abort,{once:true});
  const timer=setTimeout(abort,60000);
  try{
    const response=await fetch(url,{signal:controller.signal,credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',redirect:'error'});
    if(response.ok) return await response.json();
    const error=Error('HTTP '+response.status);
    error.status=response.status;
    error.retryAfter=response.headers.get('retry-after');
    error.reset=Number(response.headers.get('x-ratelimit-reset'))*1000;
    await response.body?.cancel();
    throw error;
  }finally{
    clearTimeout(timer);
    signal.removeEventListener('abort',abort);
  }
}
export async function request(source,url,signal,notify){
  for(let attempt=0;;attempt++){
    await pause((nextRequest[source]||0)-Date.now(),signal);
    if(signal.aborted) throw abortError();
    try{
      const payload=await spaced(source,signal,()=>{
        nextRequest[source]=Date.now()+waitFor[source];
        return fetchJSON(url,signal);
      });
      if(signal.aborted) throw abortError();
      return payload;
    }catch(error){
      if(signal.aborted) throw abortError();
      const code=error.status;
      if(['open','kev'].includes(source)&&[403,429].includes(code)){
        const when=error.reset>Date.now()?'erneut ab '+new Date(error.reset).toISOString().slice(11,19)+' UTC':'später erneut versuchen';
        throw Error('GitHub-Limit · '+when);
      }
      const limited=code===403||code===429;
      const unavailable=error instanceof TypeError||error.name==='AbortError'||error.name==='SyntaxError';
      if(!(unavailable||limited||code>=500||code===408)) throw error;
      const reason=limited?'Abrufgrenze':code?'HTTP '+code:error.name==='AbortError'?'Zeitüberschreitung':'Keine lesbare Antwort';
      const seconds=delayFor(source,attempt,error.retryAfter||(limited?'60':'0'));
      if(seconds==null||seconds>180) throw Error(reason+' · später fortsetzen');
      nextRequest[source]=Date.now()+seconds*1000;
      notify(reason+' · neuer Versuch in '+seconds+' s',nextRequest[source]);
    }
  }
}
