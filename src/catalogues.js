import {iso} from './calendar.js';
import {validId,kevIds,openIds} from './aggregate.js';
const kb='https://api.github.com/repos/opencve/opencve-kb/';
const kevFile='known_exploited_vulnerabilities.json';
export const kevVersion='https://api.github.com/repos/cisagov/kev-data/commits?path='+kevFile+'&per_page=1';
const revision=x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x);
export async function loadKev(run,get,emit){
  let sha;
  try{
    const latest=await get(kevVersion);
    sha=latest?.[0]?.sha;
    if(!revision(sha)) throw Error('KEV-Version fehlt');
  }catch(error){
    if(run.kevAt||error.name==='AbortError') throw error;
    // The public file can still be available when GitHub's metadata API is limited.
    sha=null;
  }
  const old=run.refs.kev;
  if(!run.kevAt||!sha||sha!==run.kevRevision){
    const result=await get('https://raw.githubusercontent.com/cisagov/kev-data/'+(sha||'HEAD')+'/'+kevFile);
    run.refs.kev=kevIds(result);
    run.kevDate=iso(result.dateReleased);
  }
  const changed=run.kevAt?[...run.refs.kev].filter(id=>!old.has(id)).length+[...old].filter(id=>!run.refs.kev.has(id)).length:undefined;
  run.kevRevision=sha;
  run.kevAt=run.now;
  emit({count:run.refs.kev.size,latest:run.kevDate,changed});
}
function fileId(path,years){
  const match=/^(\d{4})\/(CVE-\d{4}-\d{4,})\.json$/i.exec(path||'');
  return match&&years.includes(Number(match[1]))?validId(match[2]):null;
}
export function mergeChanges(set,comparison,years){
  if(comparison?.status!=='ahead'||!Array.isArray(comparison.files)||comparison.files.length>=300) return null;
  let changed=0;
  for(const f of comparison.files){
    const before=fileId(f.previous_filename,years),after=fileId(f.filename,years);
    if(f.status==='renamed'&&before&&set.delete(before)) changed++;
    if(!after) continue;
    if(f.status==='removed'){
      if(set.delete(after)) changed++;
    }else if(!set.has(after)){
      set.add(after);
      changed++;
    }
  }
  return changed;
}
export async function loadOpen(run,get,emit){
  const year=Number(iso(run.now).slice(0,4)),years=[year,year-1,year-2];
  const head=(await get(kb+'commits?per_page=1'))?.[0];
  const sha=head?.sha;
  if(!revision(sha)) throw Error('OpenCVE-Version fehlt');
  function report(changed){
    run.openAt=run.now;
    emit({count:run.refs.open.size,years:[...run.openYears],truncated:[...run.truncated],changed});
  }
  const sameRange=years.every(y=>run.openYears.includes(y));
  if(sameRange&&run.revision===sha) return report(0);
  if(sameRange&&revision(run.revision)){
    let comparison;
    try{comparison=await get(kb+'compare/'+run.revision+'...'+sha+'?per_page=1')}
    catch(error){if(![404,409,422].includes(error.status)) throw error}
    const changed=mergeChanges(run.refs.open,comparison,years);
    if(changed!=null){
      run.revision=sha;
      return report(changed);
    }
  }
  // Initial population, interrupted load, year rollover, or a comparison
  // that hit the 300-file ceiling. Reuse unchanged year directories.
  const root=await get(kb+'git/trees/'+sha);
  if(!Array.isArray(root?.tree)||root.truncated) throw Error('OpenCVE-Verzeichnis unvollständig');
  const trees=Object.fromEntries(root.tree.filter(x=>x.type==='tree'&&revision(x.sha)).map(x=>[x.path,x.sha]));
  const present=years.filter(y=>trees[y]);
  if(!present.length) throw Error('Keine OpenCVE-Jahrgänge gefunden');
  for(const y of present){
    if(run.trees[y]===trees[y]&&run.openYears.includes(y)) continue;
    const result=await get(kb+'git/trees/'+trees[y]);
    const ids=openIds(result);
    // Remove only this year's previous list after its replacement was validated.
    if(run.openYears.includes(y)) for(const id of run.refs.open) if(id.startsWith('CVE-'+y+'-')) run.refs.open.delete(id);
    for(const id of ids) run.refs.open.add(id);
    run.trees[y]=trees[y];
    run.revision=null;
    if(!run.openYears.includes(y)) run.openYears.push(y);
    run.truncated=run.truncated.filter(value=>value!==y);
    if(result.truncated) run.truncated.push(y);
    report();
  }
  for(const id of run.refs.open) if(!present.includes(Number(id.slice(4,8)))) run.refs.open.delete(id);
  run.truncated=run.truncated.filter(y=>present.includes(y));
  run.openYears=present;
  run.revision=sha;
  report();
}
