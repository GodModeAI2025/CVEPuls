import {day,iso} from './calendar.js';

export function validId(raw) {
  const id=String(raw).trim().toUpperCase();
  return /^CVE-\d{4}-\d{4,}$/.test(id) ? id : null;
}
export function publication(cve) {
  const id=validId(cve?.id);
  const date=cve?.published?.slice(0,10);
  if(!id||!/^\d{4}-\d\d-\d\d$/.test(date)||!Number.isFinite(Date.parse(date))||iso(date)!==date)
    throw Error('Ungültiger NVD-Eintrag');
  return {id,date,rejected:cve.vulnStatus==='Rejected'};
}
export function insert(ids,row) {
  if(row.rejected) ids.set(row.id,null);
  else if(!ids.has(row.id)||row.date<ids.get(row.id)) ids.set(row.id,row.date);
}
export function kevIds(kev) {
  if(!Number.isInteger(kev?.count)||!kev.count||kev.count!==kev.vulnerabilities?.length||!Number.isFinite(Date.parse(kev.dateReleased))) throw Error('Unvollständiger KEV-Katalog');
  const ids=new Set();
  for(const entry of kev.vulnerabilities) {
    const id=validId(entry.cveID);
    if(!id) throw Error('Ungültige Kennung im KEV-Katalog');
    ids.add(id);
  }
  return ids;
}
export function publicAdvisory(entry) {
  const doc=entry?.document;
  const id=doc?.tracking?.id;
  const tlp=doc?.distribution?.tlp?.label;
  const stamp=Date.parse(doc?.tracking?.current_release_date);
  if(!/^WID-SEC-W-\d{4}-\d+$/i.test(id)||!['WHITE','CLEAR'].includes(tlp)||
     !/^https:\/\/(?:www\.)?bsi\.bund\.de\/?$/i.test(doc?.publisher?.namespace)||
     !Number.isFinite(stamp)) return null;
  const ids=new Set();
  for(const item of entry.vulnerabilities||[]){
    const cve=validId(item?.cve);
    if(cve) ids.add(cve);
  }
  return {id:id.toUpperCase(),stamp,ids};
}
export function openIds(tree) {
  if(!Array.isArray(tree?.tree)||typeof tree.truncated!=='boolean') throw Error('Unvollständiges OpenCVE-Verzeichnis');
  const ids=new Set();
  for(const entry of tree.tree){
    if(entry.type!=='blob'||!entry.path?.endsWith('.json')) continue;
    const id=validId(entry.path.slice(0,-5));
    if(id) ids.add(id);
  }
  if(!ids.size) throw Error('OpenCVE ohne Kennungen');
  return ids;
}
// The primary axis is the NVD publication day. An advisory/catalogue association
// annotates one existing ID; no secondary source can make a CVE count twice.
export function aggregate(now,from,ids,refs) {
  const stop=iso(now);
  const dates=new Map();
  for(let t=Date.parse(from); t<=Date.parse(stop); t+=day) {
    dates.set(iso(t),{date:iso(t),all:0,nvd:0,open:0,wid:0,kev:0,multiple:0,kevIn:{all:0,nvd:0,open:0,wid:0,kev:0}});
  }
  for(const [id,date] of ids) {
    const row=dates.get(date);
    if(!row) continue;
    row.all++;
    row.nvd++;
    const open=refs.open?.has(id),wid=refs.wid?.has(id),kev=refs.kev?.has(id);
    if(open) row.open++;
    if(wid) row.wid++;
    if(open||wid||kev) row.multiple++;
    if(kev){
      row.kev++;
      row.kevIn.all++;row.kevIn.nvd++;row.kevIn.kev++;
      if(open) row.kevIn.open++;
      if(wid) row.kevIn.wid++;
    }
  }
  const today=dates.get(stop);
  dates.delete(stop);
  return {from,stop,created:new Date(now).toISOString(),today,rows:[...dates.values()]};
}
