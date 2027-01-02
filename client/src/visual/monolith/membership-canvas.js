import { createMonolithMotion } from './monolith-motion.mjs';
import { createHeroSurface } from './hero-surface.js';

// Canvas fallback projects the same bevelled, fractured solids and suspension
// state as WebGL. It is also used to capture the route's no-canvas posters.
const mix=(a,b,t)=>a+(b-a)*t;
const noise=n=>{const x=Math.sin(n*127.1+311.7)*43758.5453;return x-Math.floor(x);};
const palette=['#29c7ff','#ff4164','#b86aff'];
function grain(doc) {
  const canvas=doc.createElement('canvas');canvas.width=128;canvas.height=256;
  const ctx=canvas.getContext('2d'), data=ctx.createImageData(128,256);
  for(let i=0;i<data.data.length;i+=4){const n=noise(i);data.data[i]=100+n*80;data.data[i+1]=115+n*80;data.data[i+2]=140+n*65;data.data[i+3]=n>.91?35:10;}
  ctx.putImageData(data,0,0);return canvas;
}
export function createMembershipCanvas(canvas, { heroDetail = false } = {}) {
  const ctx=canvas.getContext('2d',{alpha:true});if(!ctx)return null;
  const mineral=grain(canvas.ownerDocument);
  const relief=heroDetail?createHeroSurface(canvas.ownerDocument,4096,true):null;
  let width=1,height=1,dpr=1,field=[],motion,dead=false,revision=0,lastKey;
  function polygon(points){ctx.beginPath();points.forEach(([x,y],i)=>i?ctx.lineTo(x,y):ctx.moveTo(x,y));ctx.closePath();}
  function surface(points, opacity) {
    if(!relief)return;
    ctx.save();polygon(points);ctx.clip();
    const [origin,right,,bottom]=points;
    ctx.transform((right[0]-origin[0])/relief.width,(right[1]-origin[1])/relief.width,(bottom[0]-origin[0])/relief.height,(bottom[1]-origin[1])/relief.height,...origin);
    ctx.globalCompositeOperation='soft-light';ctx.globalAlpha=opacity;
    ctx.drawImage(relief,0,0);ctx.restore();
  }
  function draw(item,state) {
    const rawA=Array.isArray(state.groupAssembly)?(state.groupAssembly[item.group]??1):1;
    const a=Math.max(0,Math.min(1,rawA));
    if(a<=0.001)return;
    const e=1-Math.pow(1-a,3);
    const pose=motion.pose(item.index);item.pose=pose;
    // Annual uses the same bounded energy range as the WebGL material. Keep
    // monthly drawing identical and retain rail phase while its light eases up.
    const annual=heroDetail?0:Math.max(0,Math.min(1,((state.energy??.28)-.28)/.3));
    const charge=1+annual*.34;
    const scale=canvas.width/width, w=item.width*scale*e,h=item.height*scale*e;
    const cx=item.x*canvas.width+pose.x*scale+state.pointer.x*2,cy=item.y*canvas.height+pose.y*scale+state.pointer.y*2;
    const yaw=item.yaw+Math.sin(state.time*.12+item.phase)*.025,roll=item.tilt+pose.roll;
    const rotate=([x,y,z=0])=>{
      const rx=x*w*Math.cos(yaw)+z*w*item.thickness*Math.sin(yaw),rz=-x*w*Math.sin(yaw)+z*w*item.thickness*Math.cos(yaw);
      const ry=-y*h, px=rx*Math.cos(roll)-ry*Math.sin(roll),py=rx*Math.sin(roll)+ry*Math.cos(roll);
      const perspective=1/(1-rz/(canvas.height*1.25));return [cx+px*perspective,cy+py*perspective];
    };
    const outline=item.outline||[[-.48,-.32],[-.26,-.5],[.34,-.38],[.49,.26],[.19,.5],[-.46,.35]];
    const front=outline.map(([x,y])=>rotate([x*.96,y*.97,.5])),edge=outline.map(([x,y])=>rotate([x,y,.47])),back=outline.map(([x,y])=>rotate([x,y,-.5]));
    const color=state.spectrum?palette[item.group%3]:`rgb(${state.accent.map(v=>Math.round(v*255)).join(',')})`;
    ctx.save();ctx.lineJoin='round';
    // Extruded side faces precede the front, then a narrow chamfer catches light.
    for(let i=0;i<outline.length;i++){
      const j=(i+1)%outline.length;polygon([edge[i],back[i],back[j],edge[j]]);
      const side=ctx.createLinearGradient(cx-w*.6,cy,cx+w*.6,cy);side.addColorStop(0,heroDetail?'#293440':'#3a4654');side.addColorStop(.35,heroDetail?'#0b1019':'#121721');side.addColorStop(1,heroDetail?'#141b26':'#090c12');ctx.fillStyle=side;ctx.fill();
      ctx.strokeStyle=heroDetail?'#78899b16':'#78899b42';ctx.lineWidth=.6*dpr;ctx.stroke();
      if(heroDetail)surface([edge[i],back[i],back[j],edge[j]],.38);
    }
    polygon(front);const face=ctx.createLinearGradient(cx-w*.5,cy-h*.5,cx+w*.6,cy+h*.5);
    if(heroDetail){
      face.addColorStop(0,'#1b2732');face.addColorStop(.22,'#111923');face.addColorStop(.6,'#080d15');face.addColorStop(.88,'#131925');face.addColorStop(1,'#0c111b');
    }else{
      face.addColorStop(0,'#424d5b');face.addColorStop(.2,'#202733');face.addColorStop(.52,'#0b111b');face.addColorStop(.8,'#242733');face.addColorStop(1,'#0b0e16');
    }
    ctx.fillStyle=face;ctx.fill();
    ctx.save();polygon(front);ctx.clip();
    ctx.globalAlpha=heroDetail?.22:.65;ctx.drawImage(mineral,cx-w,cy-h,w*2,h*2);ctx.globalAlpha=1;
    if(heroDetail){
      // Project a soft studio panel onto the same face. Its narrow shoulder and
      // broad rolloff reveal the polish without adding manufactured facets.
      const reflection=ctx.createLinearGradient(...rotate([-.5,.1,.512]),...rotate([.5,-.05,.512]));
      reflection.addColorStop(0,'#c6d8ec00');reflection.addColorStop(.12,'#c6d8ec0a');reflection.addColorStop(.24,'#c6d8ec50');reflection.addColorStop(.34,'#c6d8ec48');reflection.addColorStop(.52,'#c6d8ec09');reflection.addColorStop(.68,'#c6d8ec00');reflection.addColorStop(1,'#c6d8ec07');
      ctx.fillStyle=reflection;ctx.fillRect(cx-w,cy-h,w*2,h*2);
      surface([[-.5,.5],[.5,.5],[.5,-.5],[-.5,-.5]].map(p=>rotate([...p,.51])),.82);
    }
    const tint=ctx.createLinearGradient(cx-w*.5,cy,cx+w*.5,cy);
    if(state.spectrum){tint.addColorStop(0,'#29c7ff26');tint.addColorStop(.5,'#ff416417');tint.addColorStop(1,'#b86aff35');}
    else {tint.addColorStop(0,color);tint.addColorStop(1,'transparent');}
    ctx.globalAlpha=state.spectrum?(heroDetail?.6:1):.1;ctx.fillStyle=tint;ctx.fillRect(cx-w,cy-h,w*2,h*2);ctx.globalAlpha=1;
    // Mineral cleavage is fixed to each face; only the energy travels.
    for(let vein=0;vein<12;vein++){
      const x=noise(item.seed+vein*4)-.5,y=noise(item.seed+vein*7)-.5;
      const points=[[x,y],[x+.08,y-.09],[x+.025,y-.18]].map(p=>rotate([...p,.51]));
      ctx.beginPath();points.forEach((p,i)=>i?ctx.lineTo(...p):ctx.moveTo(...p));ctx.strokeStyle=heroDetail?'#adbedb0c':'#adbedb1a';ctx.lineWidth=.6*dpr;ctx.stroke();
    }
    const lanes=state.spectrum?3:1;
    for(let lane=0;lane<lanes;lane++){
      const accent=state.spectrum?palette[lane]:color,center=state.spectrum?[-.27,0,.27][lane]:0;
      const path=Array.from({length:15},(_,i)=>{
        const y=-.55+i/14*1.1;
        const x=center+Math.sin(y*8+item.phase)*.024+Math.sin(y*17+item.seed)*.014;
        return rotate([x,y,.512]);
      });
      ctx.beginPath();path.forEach((p,i)=>i?ctx.lineTo(...p):ctx.moveTo(...p));
      if(heroDetail){
        ctx.strokeStyle='#02050b';ctx.globalAlpha=.58;ctx.lineWidth=Math.max(1.3*dpr,w*.023);ctx.stroke();
        ctx.strokeStyle=accent;
        for(const [radius,opacity] of [[.18,.025],[.11,.035],[.065,.06],[.035,.12],[.008,.85]]){
          ctx.globalAlpha=opacity;ctx.lineWidth=Math.max(.5*dpr,w*radius);ctx.stroke();
        }
      }else{
        ctx.strokeStyle=accent;ctx.globalAlpha=.1*charge;ctx.lineWidth=Math.max(3*dpr,w*.19);ctx.stroke();ctx.globalAlpha=.2*charge;ctx.lineWidth=Math.max(1.5*dpr,w*.045);ctx.stroke();
        ctx.globalAlpha=.85+annual*.1;ctx.lineWidth=Math.max(.5*dpr,w*.008);ctx.stroke();
      }
      if(heroDetail && state.spectrum) {
        const channel=[0,2,1][lane], power=state.tierCharge?.[channel]||0;
        if(power>.002) {
          // One continuous scene-height wave crosses all three broken pieces.
          // Clip to the face above, so the fallback light stays in the mineral.
          const front=((state.tierPulse??-1)-.26)/.74;
          const wave=state.tierPulse>=.26 && state.tierPulse<=1.06;
          const alphaAt=y=>{
            const relative=(1-y/canvas.height-.10)/.87;
            const t=Math.max(0,Math.min(1,(front-relative+.065)/.083));
            const filled=state.tierPulse<0?1:t*t*(3-2*t);
            const surge=wave?Math.exp(-Math.pow((relative-front)/.045,2)):0;
            return Math.min(1,power*(.10+filled*.62+surge*.85));
          };
          const light=ctx.createLinearGradient(0,0,0,canvas.height);
          for(let stop=0;stop<=24;stop++) {
            const alpha=Math.round(alphaAt(stop/24*canvas.height)*255).toString(16).padStart(2,'0');
            light.addColorStop(stop/24,accent+alpha);
          }
          ctx.save();ctx.globalCompositeOperation='lighter';ctx.strokeStyle=light;
          for(const [radius,opacity] of [[.22,.12],[.12,.22],[.045,.55],[.012,.95]]) {
            ctx.globalAlpha=opacity;ctx.lineWidth=Math.max(.65*dpr,w*radius);ctx.stroke();
          }
          // White-hot centers are strongest at the advancing head; a broad
          // colored shoulder keeps each channel's identity in Unlimited.
          ctx.strokeStyle='#dcf3ff';ctx.lineWidth=Math.max(.38*dpr,w*.004);
          ctx.globalAlpha=Math.min(.65,power*.24)*alphaAt(cy);ctx.stroke();ctx.restore();
        }
      }
      const travel=(state.time*.17+lane*.31+item.phase*.13)%1,at=travel*14,i=Math.floor(at),t=at-i;
      const p=[mix(path[i][0],path[Math.min(i+1,14)][0],t),mix(path[i][1],path[Math.min(i+1,14)][1],t)];
      const glow=ctx.createRadialGradient(...p,0,...p,Math.max(4*dpr,w*.14));glow.addColorStop(0,accent);glow.addColorStop(1,'transparent');
      ctx.globalAlpha=.7+annual*.2;ctx.fillStyle=glow;ctx.fillRect(p[0]-w*.2,p[1]-w*.2,w*.4,w*.4);ctx.globalAlpha=1;
      ctx.fillStyle='#e9e9ff';ctx.fillRect(p[0]-.45*dpr,p[1]-1.7*dpr,.9*dpr,3.4*dpr);
    }
    if(item.kind==='slab'&&w>32){
      ctx.font=`${Math.max(2.5*dpr,w*.034)}px monospace`;ctx.textAlign='center';
      for(let i=0;i<42;i++){const x=noise(item.seed+i*3)-.5,y=noise(item.seed+i*5)-.5,p=rotate([x,y,.515]);ctx.globalAlpha=.08+noise(i+Math.floor(state.time*.4))*.18;ctx.fillStyle=state.spectrum?palette[i%3]:color;ctx.fillText('01:·'[i%4],...p);}
    }
    ctx.restore();ctx.globalAlpha=1;
    for(let i=0;i<outline.length;i++){
      const j=(i+1)%outline.length;polygon([front[i],edge[i],edge[j],front[j]]);
      if(heroDetail){
        const dx=front[j][0]-front[i][0],dy=front[j][1]-front[i][1];
        const incidence=Math.max(0,(-dy*.6+dx*.8)/(Math.hypot(dx,dy)||1));
        const bevel=ctx.createLinearGradient((front[i][0]+front[j][0])*.5,(front[i][1]+front[j][1])*.5,(edge[i][0]+edge[j][0])*.5,(edge[i][1]+edge[j][1])*.5);
        bevel.addColorStop(0,`rgba(154,179,205,${.08+incidence*.14})`);bevel.addColorStop(.32,`rgba(178,199,218,${.12+incidence*.32})`);bevel.addColorStop(1,'#0b111be6');ctx.fillStyle=bevel;
      }else ctx.fillStyle=i>3?'#a5bdce65':'#71869945';
      ctx.fill();ctx.strokeStyle=(state.spectrum?palette[i%3]:color);ctx.globalAlpha=heroDetail?.055:.25;ctx.lineWidth=.6*dpr;ctx.stroke();ctx.globalAlpha=1;
      if(heroDetail){
        const light=ctx.createLinearGradient(...front[i],...front[j]);light.addColorStop(0,'#d1e1ef08');light.addColorStop(.35,'#d1e1ef50');light.addColorStop(.7,'#9db6d51a');light.addColorStop(1,'#d1e1ef04');
        ctx.beginPath();ctx.moveTo(...front[i]);ctx.lineTo(...front[j]);ctx.strokeStyle=light;ctx.lineWidth=.38*dpr;ctx.stroke();
      }
    }
    ctx.restore();
  }
  return {
    resize(w,h,ratio,q,items){width=w;height=h;canvas.width=Math.round(w*ratio);canvas.height=Math.round(h*ratio);dpr=canvas.width/(canvas.clientWidth||canvas.width);field=items;motion=createMonolithMotion(items,h,w);lastKey=null;},
    render(state){if(dead)return false;const key=JSON.stringify([state.time,state.pointer,state.accent,state.spectrum,state.energy,state.excitement,state.tierCharge,state.tierPulse,state.groupAssembly]);if(key===lastKey)return true;
      motion.step(state.dt||0,{excitement:state.excitement});ctx.clearRect(0,0,canvas.width,canvas.height);
      for(const item of field)draw(item,state);lastKey=key;revision++;canvas.dataset.renderer='canvas2d';return true;},
    frameState:()=>({status:revision?'painted':'loading',revision}),
    destroy(){dead=true;},
  };
}

