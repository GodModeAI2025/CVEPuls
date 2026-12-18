import {chromium} from 'playwright-core';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {readFile} from 'node:fs/promises';
import {day,iso,rangeStart} from '../src/calendar.js';
import {endpoints} from '../src/live.js';
import {kevVersion} from '../src/catalogues.js';

// Intercept every HTTPS request. No source material or API credentials are used.
const browser=await chromium.launch({channel:'chrome',headless:true});
const page=await browser.newPage({viewport:{width:1366,height:980},acceptDownloads:true});
const url=pathToFileURL(resolve('docs/index.html')).href;
const errors=[],requests=[],addresses=[];
const today=iso(Date.now());
const year=Number(today.slice(0,4));
const makeId=t=>['CVE',year,'999999'+String(Math.floor(t/day))].join('-');
const yesterday=makeId(Date.parse(today)-day);
let failure=false,interruptOpen=false;
page.on('pageerror',e=>errors.push(e.message));
await page.route('https://**/*',async route=>{
  const address=route.request().url();
  const source=address===kevVersion?'kev':Object.keys(endpoints).find(key=>address.startsWith(endpoints[key]));
  if(!source){
    errors.push(address);
    return route.abort();
  }
  requests.push(source);addresses.push(address);
  const headers={'access-control-allow-origin':'*'};
  if(failure) return route.fulfill({status:400,headers,body:'disabled'});
  if(interruptOpen&&source==='open'&&address.endsWith(String(Number(today.slice(0,4))-1))){
    interruptOpen=false;
    return route.fulfill({status:403,headers,body:'limited'});
  }
  let json;
  if(source==='nvd'){
    const q=new URL(address).searchParams;
    const start=Date.parse(q.get('pubStartDate')+'Z');
    const end=Date.parse(q.get('pubEndDate')+'Z');
    const items=[];
    for(let t=start;t<=end;t+=day){
      const cve={id:makeId(t),published:iso(t),vulnStatus:'New'};
      items.push({cve},{cve:{...cve,id:cve.id.toLowerCase()}});
    }
    json={totalResults:items.length,startIndex:0,vulnerabilities:items};
  }else if(address===kevVersion||address.includes('commits?')){
    json=[{sha:'a'.repeat(40)}];
  }else if(source==='kev'){
    json={dateReleased:today,count:1,vulnerabilities:[{cveID:yesterday}]};
  }else if(source==='open'&&address.endsWith('a'.repeat(40))){
    json={truncated:false,tree:[year,year-1,year-2].map(n=>({type:'tree',path:String(n),sha:String(n).repeat(10)}))};
  }else if(source==='open'){
    json={truncated:true,tree:[{type:'blob',path:yesterday+'.json'}]};
  }else{
    json=[{document:{distribution:{tlp:{label:'CLEAR'}},publisher:{namespace:'https://www.bsi.bund.de'},
      tracking:{id:['WID','SEC','W',2099,1].join('-'),current_release_date:today}},
      vulnerabilities:[{cve:yesterday},{cve:yesterday}]}];
  }
  await route.fulfill({headers,json});
});
const ready=()=>page.waitForSelector('#status:not(.busy)',{timeout:80000});
const text=async s=>page.locator(s).innerText();
try{
  await page.goto(url+'#datenschutz');
  await page.waitForSelector('#datenschutz[open]');
  assert.equal(requests.length,0);
  assert.equal(await text('#total'),'–');
  await page.keyboard.press('Escape');
  await page.waitForSelector('#plot:visible');
  assert.equal(await text('#total'),'2');
  assert.equal(await page.locator('.seg [aria-pressed=true]').textContent(),'6 Monate');
  assert(await page.locator('#stopLoad').isVisible());
  assert(await page.locator('#reload').isVisible());
  await page.click('#stopLoad');
  await ready();
  assert.equal(await text('#total'),'2');
  assert.match(await text('#headline'),/Lücken/);
  await page.click('#status');
  await page.click('#retry');
  await page.keyboard.press('Escape');
  await page.waitForSelector('#status.busy');
  assert.equal(await text('#total'),'2');
  await page.click('#stopLoad');
  await ready();
  const count=requests.length;
  interruptOpen=true;
  await page.click('#reload');
  assert.equal(await text('#total'),'2');
  await ready();
  for(const key of Object.keys(endpoints)) assert(requests.slice(count).includes(key),key);
  assert.match(await text('#state-open'),/GitHub-Limit/);
  const completed=requests.length;
  await page.click('#status');
  await page.click('#retry');
  await page.waitForFunction(()=>document.querySelector('#task-open').dataset.state==='partial');
  await page.keyboard.press('Escape');
  assert.deepEqual(requests.slice(completed),['open','open','open','open']);
  assert.match(await text('#state-open'),/gekürzt/);
  assert.match(await text('#state-open'),/Antworten/);
  assert.match(await text('#state-wid'),/Meldung/);
  assert.equal(await text('#widCount'),'1');
  await page.click('#tabular');
  for(const range of ['30','3','6','12']){
    await page.click('[data-range="'+range+'"]');
    const n=(Date.parse(today)-Date.parse(rangeStart(today,range)))/day;
    await page.waitForFunction(n=>document.querySelectorAll('tbody tr').length===n,n,{timeout:80000});
    await ready();
    for(const key of ['wid','kev','nvd','open','all']){
      await page.selectOption('#source',key);
      const values=await page.locator('tbody td:nth-child(2)').allTextContents();
      const total=Number(await text('#total'));
      assert.equal(total,values.reduce((sum,value)=>sum+Number(value),0));
      assert.equal(total,['nvd','all'].includes(key)?n:1);
      assert((await text('#overlap')).includes('1 von '+n+' CVEs'));
      assert.equal(await text('#exploited'),'1');
    }
  }
  const dl=page.waitForEvent('download');
  await page.click('#csv');
  const contents=await readFile(await (await dl).path(),'utf8');
  assert.equal(contents.trim().split('\r\n').length,1+await page.locator('tbody tr').count());
  assert(!contents.includes(yesterday));
  await page.click('#tabular');
  assert(!/NaN|Infinity/.test(await page.locator('#chart').innerHTML()));
  await page.click('#rolling');
  assert.equal(await page.locator('#rolling').getAttribute('aria-pressed'),'false');
  await page.click('#daily');
  assert.equal(await page.locator('#rolling').getAttribute('aria-pressed'),'true');
  await page.click('#daily');
  await page.focus('#plot');
  await page.keyboard.press('Home');
  await page.keyboard.press('ArrowRight');
  assert.equal(await page.locator('#plot').getAttribute('aria-valuenow'),'2');
  await page.click('#theme');
  assert(await page.locator('html.dark').count());
  for(const hash of ['methodik','datenfluesse','lizenzen','datenstand']){
    await page.locator('a[href="#'+hash+'"]:visible').first().click();
    await page.waitForSelector('dialog[open]');
    assert.equal(await page.locator('dialog[open]').getAttribute('id'),hash==='datenfluesse'?'datenschutz':hash);
    await page.keyboard.press('Escape');
  }
  for(const width of [1440,1152,1024,981,880,768,620,414,390,375,350,320]){
    await page.setViewportSize({width,height:820});
    await page.waitForTimeout(70);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth),0,'Überlauf bei '+width);
    assert.equal(await page.evaluate(()=>Array.from(document.querySelectorAll('.card')).filter(c=>c.scrollWidth>c.clientWidth+1).length),0,'Karten bei '+width);
  }
  assert.equal(await page.evaluate(()=>localStorage.length),0);
  assert.equal(await page.evaluate(async()=>(await indexedDB.databases()).length),0);
  await page.check('#remember');
  await page.waitForFunction(()=>document.querySelector('#cacheNote').textContent.includes('NVD-Stand gespeichert'),null,{timeout:10000});
  const baseline=addresses.length;
  await page.reload();
  await ready();
  const recent=addresses.slice(baseline);
  assert.equal(recent.filter(url=>url.includes('lastModStartDate=')).length,1);
  assert.equal(recent.filter(url=>url.includes('pubStartDate=')).length,0);
  assert.equal(recent.filter(url=>url.startsWith(endpoints.kev)||url.includes('git/trees/')).length,0);
  assert.equal(recent.filter(url=>url.startsWith(endpoints.wid)).length,1);
  const six=await text('#total');
  assert(Number(six)>=181);
  assert(await page.isChecked('#remember'));
  await page.click('[data-range="12"]');
  await ready();
  assert(Number(await text('#total'))>=365);
  failure=true;
  await page.goto(url+'?stale');
  await ready();
  assert.equal(await text('#total'),six);
  assert.match(await text('#runNote'),/letzten NVD-Stand/);
  await page.click('#forget');
  await page.waitForFunction(()=>document.querySelector('#cacheNote').textContent.includes('gelöscht'));
  assert.equal(await page.evaluate(()=>localStorage.length),0);
  assert.equal(await page.evaluate(()=>new Promise(resolve=>{
    const db=indexedDB.open('CVE-Puls/Browser/2');
    db.onsuccess=()=>{const r=db.result.transaction('sources').objectStore('sources').count();r.onsuccess=()=>resolve(r.result)};
  })),0);
  await page.goto(url+'?offline');
  await ready();
  assert.match(await text('#headline'),/Keine Tageswerte/);
  assert.equal(await text('#total'),'–');
  assert(await page.locator('#csv').isDisabled());
  assert.deepEqual(errors,[]);
  console.log('OK · Leerstart, Stoppen, Aktualisieren, 20 Filter, 12 Breiten, CSV, Tabelle, Diagramm, Tastatur, Dialoge, Cache, Delta, Löschen und Ausfall');
} finally {await browser.close()}
