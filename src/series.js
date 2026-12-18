import {rangeStart} from './calendar.js';

export function view(data,range,key) {
  const first=rangeStart(data.anchor||data.stop,range);
  const rows=[];
  let sum=0;
  data.rows.forEach((row,i)=>{
    sum+=row[key];
    if(i>=7) sum-=data.rows[i-7][key];
    if(row.date>=first) rows.push({...row,value:row[key],mean:i>=6?sum/7:null,exploited:row.kevIn[key]});
  });
  return rows;
}
export function csv(rows,key,available,partial) {
  const label={all:'Gesamt',wid:'BSI WID',nvd:'NVD',open:'OpenCVE',kev:'CISA KEV'}[key];
  const head=['Datum (UTC)','Tageswert ('+label+')','7-Tage-Mittel','Davon in CISA KEV','Alle eindeutigen CVEs','NVD','OpenCVE (Teilmenge)','BSI WID über CIRCL (Teilmenge)','CISA KEV','Abdeckung'];
  return '\ufeff'+head.join(';')+'\r\n'+rows.map(r=>[
    r.date,r.value,r.mean==null?'':r.mean.toFixed(2).replace('.',','),
    available.kev?r.exploited:'',r.all,r.nvd,available.open?r.open:'',available.wid?r.wid:'',available.kev?r.kev:'',
    partial?'Zwischenstand':'NVD-Zeitraum vollständig'
  ].join(';')).join('\r\n')+'\r\n';
}
