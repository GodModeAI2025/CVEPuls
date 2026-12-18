import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
const port=Number(process.env.PORT||4173);
createServer(async(req,res)=>{
  if(!['/','/index.html'].includes(req.url.split('?')[0])) return res.writeHead(404).end();
  try{
    const page=await readFile(new URL('../docs/index.html',import.meta.url));
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});
    res.end(page);
  }catch{res.writeHead(500).end('Bitte npm run build ausführen.')}
}).listen(port,'127.0.0.1',()=>console.log('http://127.0.0.1:'+port));
