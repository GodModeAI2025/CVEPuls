import {readFileSync as read, writeFileSync, mkdirSync} from 'node:fs';
import {build} from 'esbuild';
const get=path=>read(path,'utf8');
const escape=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const bundle=async file=>(await build({entryPoints:['src/'+file],bundle:true,format:'iife',minify:true,target:'es2022',write:false,legalComments:'none'})).outputFiles[0].text;
const js=await bundle('app.js'),worker=await bundle('worker.js');
const font=name=>read('node_modules/@fontsource-variable/'+name+'/files/'+name+'-latin-wght-normal.woff2').toString('base64');
const licenses=[
  ['CVE™ · The MITRE Corporation','CVE-LICENSE.txt'],
  ['CVE Puls · MIT','LICENSE'],['Three.js · MIT','node_modules/three/LICENSE'],
  ['Manrope · SIL OFL 1.1','node_modules/@fontsource-variable/manrope/LICENSE'],
  ['JetBrains Mono · SIL OFL 1.1','node_modules/@fontsource-variable/jetbrains-mono/LICENSE']
].map(([label,file])=>'<details><summary>'+label+'</summary><pre>'+escape(get(file))+'</pre></details>').join('');
const logo='<path fill="#7047f5" d="M19.2 1.5a5 5 0 0 1 3.6 0L38 7.6q2.5 1 2.5 4c0 17-5.9 26.4-17.8 32.7q-1.7.9-3.4 0C7.4 38 1.5 28.6 1.5 11.6q0-3 2.5-4Z"/><path d="M7.5 22h7l4-10 5 19 3.8-12 2.1 3H35" stroke="white" fill="none" stroke-width="3.1" stroke-linecap="round" stroke-linejoin="round"/>';
const html=get('src/index.html')
  .replace('%%DIALOGS%%',()=>get('src/dialogs.html').replaceAll('<a href="https','<a rel="noopener noreferrer" target="_blank" href="https'))
  .replace(/@([a-z]+)\b/g,(_,id)=>'<svg class="icon" aria-hidden="true"><use href="#'+id+'"/></svg>')
  .replace('%%LICENSES%%',()=>licenses)
  .replace('%%BRAND%%',logo)
  .replace('%%FAVICON%%',encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 42 46">'+logo+'</svg>'))
  .replace('%%CSS%%',()=>get('src/style.css').replace('%%MANROPE%%',font('manrope')).replace('%%MONO%%',font('jetbrains-mono')))
  .replace('%%WORKER%%',()=>worker)
  .replace('%%SCRIPT%%',()=>js);
if(/%%[A-Z]+%%/.test(html)) throw Error('Platzhalter übrig');
mkdirSync('docs',{recursive:true});
writeFileSync('docs/index.html',html);
console.log('docs/index.html',Buffer.byteLength(html),'Bytes');
