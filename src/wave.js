import {PerspectiveCamera} from 'three/src/cameras/PerspectiveCamera.js';
import {Vector3} from 'three/src/math/Vector3.js';

// Project the ribbon once per size/theme change. No WebGL context or frame loop.
export function ribbon(canvas) {
  const box=canvas.getBoundingClientRect();
  const w=box.width, h=box.height, dpr=Math.min(devicePixelRatio||1,2);
  if(!w||!h) return;
  canvas.width=w*dpr; canvas.height=h*dpr;
  const ctx=canvas.getContext('2d');
  if(!ctx) return;
  ctx.scale(dpr,dpr);
  const camera=new PerspectiveCamera(35, w/h, 0.1,100);
  camera.position.z=4;
  camera.updateMatrixWorld();
  const width=8*Math.tan(35*Math.PI/360)*w/h;
  const p=new Vector3(), dark=document.documentElement.classList.contains('dark');
  const points=[];
  function project(t,v) {
    const x=t*width;
    const phase=t*9.8+1.6*v;
    const y=0.1 + 0.47*Math.sin(phase+2.6) + 0.23*Math.cos(t*18-1.6+v*1.6) +
        v*0.49*Math.sin(4.5*t+1.7) + .18*Math.cos(23*t+v*1.5);
    const z=0.44*Math.cos(phase-1.2)+0.4*v;
    p.set(x*(1-z/4),y,z).project(camera);
    return [(1+p.x)*w/2,(1-p.y)*h/2];
  }
  const gradient=ctx.createLinearGradient(0,0,w,0);
  [dark?['#647dff','#b99bff','#7a74ff','#a687ff','#558cff']:['#a6bcff','#916aff','#6847f4','#9371ff','#509dff']][0].forEach((c,i)=>gradient.addColorStop(i/4,c));
  ctx.strokeStyle=ctx.fillStyle=gradient;
  const cols=135,lines=38;
  for(let j=0;j<lines;j++){
    const row=[];
    ctx.beginPath();
    for(let i=0;i<=cols;i++){
      const pt=project(i/cols-.5,j/(lines-1)*2-1);
      row.push(pt);
      ctx.lineTo(...pt);
    }
    points.push(row);
    ctx.globalAlpha=(dark?.57:.61)*(.58+.42*Math.cos(j*.17));
    ctx.lineWidth=j%8===0?1.15:.7;
    ctx.stroke();
  }
  ctx.globalAlpha=.14;ctx.lineWidth=.6;
  for(let i=0;i<=cols;i+=2){
    ctx.beginPath();
    for(let j=0;j<lines;j++) ctx.lineTo(...points[j][i]);
    ctx.stroke();
  }
  let seed=213;
  const rand=()=>((seed=seed*16807%2147483647)/2147483647);
  for(let i=0;i<200;i++){
    const x=rand()*w,y=rand()*h;
    ctx.globalAlpha=rand()*.45+.06;
    ctx.beginPath();ctx.arc(x,y,rand()*1.25+.3,0,Math.PI*2);ctx.fill();
  }
  for(const [i,j] of [[34,2],[49,23],[66,36],[79,6],[91,28],[102,3],[115,30],[128,1]]){
    const [x,y]=points[j][i];
    ctx.globalAlpha=.13;
    ctx.beginPath();ctx.arc(x,y,8,0,7);ctx.fill();
    ctx.globalAlpha=.95;
    ctx.beginPath();ctx.arc(x,y,3.8,0,7);ctx.fill();
    ctx.save();ctx.strokeStyle=dark?'#25253d':'#fff';ctx.lineWidth=1.6;ctx.stroke();ctx.restore();
  }
}
