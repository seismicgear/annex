// Fractured, bevelled solids and fine code vapour. Native WebGL, four draws,
// shared static geometry and two small mipmapped atlases and a low-resolution light buffer.
import { createMonolithMotion } from './monolith-motion.mjs';
import { createHeroSurface } from './hero-surface.js';
const TAU = Math.PI * 2;
const fract = n => n - Math.floor(n);
const noise = n => fract(Math.sin(n * 127.1 + 311.7) * 43758.5453123);
const TAN = Math.tan(50 * Math.PI / 360);
const normal = v => { const n = Math.hypot(...v) || 1; return v.map(x => x / n); };

export function createMonolithField(width, height) {
  const mobile = width < 680, groups = mobile ? 8 : 18;
  const scale = Math.min(1.25, Math.max(.75, height / 1000)), field = [];
  let index = 0;
  for (let group = 0; group < groups; group++) {
    const seed = group * 31 + 41, side = group % 2 ? 1 : -1;
    // Three depth bands make an inhabited space, including distant architecture
    // through the reading column. Quietness comes from depth and contrast.
    const layer = group % 3;
    const depth = layer === 0 ? .83 + noise(seed + 2) * .16 : layer === 1 ? .5 + noise(seed + 2) * .22 : .24 + noise(seed + 2) * .16;
    const x = .5 + side * (layer === 0 ? .37 + noise(seed) * .12 : layer === 1 ? .23 + noise(seed) * .18 : .06 + noise(seed) * .3);
    const y = -.12 + noise(seed + 1) * 1.25;
    const pieces = group % 3 === 0 ? 3 : 2;
    const bodyWidth = (48 + depth * 72 + noise(seed + 3) * 34) * scale * (mobile ? .6 : 1);
    const bodyHeight = (230 + depth * 340) * (.77 + noise(seed + 12) * .38) * scale;
    for (let part = 0; part < pieces; part++) {
      const partSeed = seed + part * 117;
      field.push({ index: index++, group, kind: 'slab', side, seed: partSeed, depth, layer,
        distance: 5.3 + (1 - depth) * 22,
        x: x + side * noise(partSeed + 3) * .018,
        y: y + (part - (pieces - 1) * .5) * (bodyHeight / pieces + 28 + noise(partSeed + 4) * 22) / height,
        width: bodyWidth * (.84 + noise(partSeed + 5) * .14),
        height: bodyHeight / pieces * (.66 + noise(partSeed + 6) * .38),
        thickness: .2 + noise(partSeed + 7) * .18,
        tilt: side * (.045 + noise(seed + 5) * .1) + (noise(partSeed + 7) - .5) * .035,
        yaw: side * (.26 + noise(seed + 6) * .35),
        speed: .55 + noise(seed + 7) * .5, phase: noise(seed + 8) * TAU,
        direction: 1, drift: 1, fracture: noise(partSeed + 9) });
    }
    const fragments = mobile ? 3 : 4;
    for (let piece = 0; piece < fragments; piece++) {
      const seedPiece = seed + 430 + piece * 29, size = (7 + noise(seedPiece) * 27) * scale * (mobile ? .72 : 1);
      field.push({ index: index++, group, kind: 'fragment', side, seed: seedPiece, layer,
        depth: Math.min(1, depth + .04), distance: 5.2 + (1 - depth) * 22,
        x: x + (noise(seedPiece+1)-.5)*.17,
        y: y + (noise(seedPiece + 2) - .5) * bodyHeight * 1.45 / height,
        width: size, height: size * (.7 + noise(seedPiece + 3) * 1.8),
        thickness: .3 + noise(seedPiece + 4) * .5,
        tilt: (noise(seedPiece + 5) - .5) * 1.5, yaw: side * (.35 + noise(seedPiece + 6) * .9),
        speed: .6 + noise(seedPiece + 7) * .8, phase: noise(seedPiece + 8) * TAU,
        direction: 1, drift: 1.8, fracture: noise(seedPiece + 9) });
    }
  }
  return field.sort((a, b) => a.depth - b.depth);
}

export function slabAnchor(item, width, height, quiet, time = 0, pointer = { x: 0, y: 0 }, excitement = .35) {
  const compositionShift = (quiet.x - .5) * .55;
  const pose = item.pose || { x: 0, y: 0, z: 0 };
  const scale = item.distance / (item.distance - (pose.z || 0) * 2 * item.distance * TAN / height);
  return {
    x: ((item.x + compositionShift - .5) * width + pose.x) * scale + width * .5 + pointer.x * 8 * item.depth,
    y: ((item.y - .5) * height + pose.y) * scale + height * .5 + pointer.y * 6 * item.depth,
  };
}

const VERTEX = `
precision highp float;
attribute vec3 aPosition, aNormal, aCenter, aSize;
attribute vec2 aUV, aSurface;
attribute vec4 aMotion, aPose;
attribute float aScale;
uniform vec2 uViewport, uPointer;
uniform float uTime, uMix, uEnergy, uExcitement;
uniform vec4 uAudio;
uniform float uOnset;
varying vec2 vUV;
varying vec3 vNormal, vWorld;
varying float vSeed, vDepth, vBevel, vFace;
mat3 ry(float a){float c=cos(a),s=sin(a);return mat3(c,0.,-s,0.,1.,0.,s,0.,c);}
mat3 rz(float a){float c=cos(a),s=sin(a);return mat3(c,s,0.,-s,c,0.,0.,0.,1.);}
void main(){
 float phase=aMotion.x, depth=aMotion.w;
 mat3 rotation=rz(aMotion.y+aPose.w)*ry(aMotion.z+sin(uTime*.12+phase)*.025);
 vec3 p=rotation*(aPosition*aSize*aScale)+aCenter+aPose.xyz;
 float approach=(1.-uMix)*(1.-uMix);
 p.xy+=vec2(sign(aCenter.x)*approach*.8, approach*sin(phase)*.45);
 p.x+=uPointer.x*.045*depth;p.y+=uPointer.y*.035*depth;
 vNormal=rotation*aNormal;vWorld=p;vUV=aUV;vSeed=phase;vDepth=depth;
 vBevel=aSurface.x;vFace=aSurface.y;
 float z=-p.z; if (aScale <= 0.001) { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); return; }
 gl_Position=vec4(p.x/(${TAN.toFixed(7)}*(uViewport.x/uViewport.y)),p.y/${TAN.toFixed(7)},1.002*z-.2002,z);
}`;

const FRAGMENT = `
precision highp float;
uniform sampler2D uStone, uGlyphs;
uniform vec2 uViewport, uQuiet;
uniform vec3 uAccent, uSignalColor;
uniform float uTime, uEnergy, uImpulse, uPhase, uMix, uSignalStrength, uExcitement, uSpectrum;
uniform vec4 uAudio;
uniform float uOnset;
varying vec2 vUV;
varying vec3 vNormal, vWorld;
varying float vSeed, vDepth, vBevel, vFace;
float hash(float p){return fract(sin(p*127.1+311.7)*43758.5453);}
void main(){
 vec2 texUV=vUV*vec2(1.12,1.65)+vec2(vSeed*.077,0.);
 vec3 material=texture2D(uStone,texUV).rgb;
 float nx=texture2D(uStone,texUV+vec2(.0039,0.)).r-material.r;
 float ny=texture2D(uStone,texUV+vec2(0.,.00195)).r-material.r;
 vec3 n=normalize(vNormal+vec3(nx,ny,0.)*.32*(1.-vBevel*.85));
 vec3 view=normalize(-vWorld),key=normalize(vec3(-.7,1.2,1.4));
 float diffuse=max(0.,dot(n,key));
 float fill=max(0.,dot(n,normalize(vec3(.9,-.25,.6))));
 float fresnel=pow(1.-max(0.,dot(n,view)),4.);
 vec3 reflected=reflect(-view,n);
 // Broad area-light reflections and a narrow cool glint read as polished,
 // cut obsidian. The low-frequency mineral map is surface detail, not shape.
 float softbox=pow(max(0.,dot(reflected,normalize(vec3(-.6,.8,.8)))),15.);
 float rimbox=pow(max(0.,dot(reflected,normalize(vec3(.85,.3,.2)))),34.);
 float specular=pow(max(0.,dot(n,normalize(key+view))),72.)*.38;
 vec3 stone=mix(vec3(.003,.004,.006),vec3(.033,.038,.047),material.r*material.r);
 vec3 color=stone*(.4+diffuse*1.35+fill*.32);
 color+=vec3(.72,.78,.85)*(softbox*.105+rimbox*.21+specular*.65);
 color+=vec3(.72,.78,.88)*vBevel*(.015+diffuse*.075+fresnel*.13);
 vec3 tint=pow(mix(uAccent,uSignalColor,uSignalStrength*.92),vec3(2.2));
 // Three energy families share the mineral, rather than a colored overlay.
 vec3 cyan=pow(vec3(.16,.78,1.),vec3(2.2)), violet=pow(vec3(.72,.42,1.),vec3(2.2)), crimson=pow(vec3(1.,.25,.39),vec3(2.2));
 float band=clamp(vUV.x + sin(vUV.y*5.+vSeed)*.07,0.,1.);
 vec3 spectrum=mix(cyan,crimson,smoothstep(.15,.53,band));
 spectrum=mix(spectrum,violet,smoothstep(.52,.87,band));
 tint=mix(tint,spectrum,uSpectrum);
 color+=tint*(.025+material.r*.035)*diffuse;
 float charge=.58+uEnergy*1.1+uExcitement*.45+uAudio.x*1.35+uOnset*.7;
 float crack=smoothstep(.27,.75,material.g);
 // The light is inside the material: broad red subsurface reflection around
 // very fine luminous ribbons, with recognisable glyph streams above it.
 float lane=.47+sin(vUV.y*5.6+vSeed+uTime*.24)*.1+sin(vUV.y*11.2-vSeed)*.026;
 float ribbonDistance=abs(vUV.x-lane);
 float ribbon=exp(-ribbonDistance*95.)+exp(-abs(vUV.x-lane-.065)*160.)*.6;
 float branches=exp(-abs(vUV.x-(.23+sin(vUV.y*8.+vSeed)*.035))*120.)+exp(-abs(vUV.x-(.77+sin(vUV.y*6.-vSeed)*.035))*120.);
 ribbon=mix(ribbon,ribbon*.7+branches*.8,uSpectrum);
 float ribbonHalo=exp(-ribbonDistance*12.);
 float flow=.52+.48*pow(.5+.5*sin(vUV.y*22.-uTime*(2.+uEnergy*3.2)+vSeed),3.);
 color+=tint*(ribbon*flow*2.1+ribbonHalo*.32)*charge*vFace;
 color+=tint*(vBevel*(.14+fresnel*.25)+crack*.19+fresnel*.13)*charge;
 color+=mix(tint,vec3(1.),.35)*ribbon*pow(flow,8.)*.36*charge*vFace;
 float scan=exp(-abs(fract(vUV.y-uTime*.065+vSeed)-.5)*45.);
 color+=tint*scan*(uPhase==2.?.16:.018)*vFace;
 vec2 cells=vUV*vec2(15.,46.);
 vec2 cell=floor(cells),local=fract(cells);
 float clock=uTime*(.85+uEnergy*2.6)*(uPhase==3.?-.4:1.);
 float head=mod(cell.y+clock+hash(cell.x+vSeed)*46.,46.);
 float tail=pow(max(0.,1.-head/17.),1.7);
 float glyph=floor(hash(cell.x*17.+floor(cell.y+clock*.15)+vSeed)*48.);
 vec2 atlas=(vec2(mod(glyph,8.),floor(glyph/8.))+vec2(local.x,1.-local.y))/vec2(8.,6.);
 float ink=texture2D(uGlyphs,atlas).r*step(.11,local.x)*step(local.x,.89);
 float activeColumn=.35+.65*step(.32,hash(cell.x+vSeed));
 color+=ink*tail*tint*(.24+uEnergy*.65+uAudio.y*.5)*vFace*activeColumn;
 color+=ink*step(head,1.1)*mix(tint,vec3(.95),.72)*vFace*.42;
 color+=uSignalColor*uSignalStrength*(.18+vBevel*.5+crack*.25);
 // Distant shapes remain visible through the center, softer and less saturated.
 float fog=.38+vDepth*.62;
 vec3 air=vec3(.003,.004,.007)+tint*.018;
 color=mix(air,color,fog);
 float quietness=smoothstep(uQuiet.y*.1,uQuiet.y*.54,abs(gl_FragCoord.x/uViewport.x-uQuiet.x));
 color*=mix(.76,1.,quietness);
 // Lighting is evaluated in linear space. Encode for the sRGB canvas once;
 // without this the stone, vapor and red light collapse into almost-black.
 color=pow(color/(vec3(1.)+color),vec3(1./2.2));
 gl_FragColor=vec4(color,uMix);
}`;

// Derive a separate material program so all three accepted card shaders stay
// byte-for-byte identical. Geometry, energy flow and the motion solver are shared.
const HERO_FRAGMENT = FRAGMENT
  .replace('uniform sampler2D uStone, uGlyphs;', `uniform sampler2D uStone, uGlyphs, uDetail;
uniform vec2 uDetailTexel;
uniform vec3 uTierCharge;
uniform float uTierPulse;`)
  .replace(/ vec3 n=normalize[\s\S]*?\n vec3 tint=/, `
 vec2 detailUV=vUV+vec2(vSeed*.137,vSeed*.071);
 vec3 detail=texture2D(uDetail,detailUV).rgb;
 // Fixed object-space steps retain the same shallow polish on smaller GPUs.
 // Filtered relief is coherent with roughness, so it cannot turn into glitter.
 vec2 reliefStep=max(uDetailTexel,vec2(.0015));
 float reliefX=texture2D(uDetail,detailUV+vec2(reliefStep.x,0.)).r-texture2D(uDetail,detailUV-vec2(reliefStep.x,0.)).r;
 float reliefY=texture2D(uDetail,detailUV+vec2(0.,reliefStep.y)).r-texture2D(uDetail,detailUV-vec2(0.,reliefStep.y)).r;
 reliefX*=.0015/reliefStep.x;reliefY*=.0015/reliefStep.y;
 vec3 tangent=normalize(vec3(vNormal.z,0.,-vNormal.x)+vec3(.0001,0.,0.));
 vec3 bitangent=normalize(cross(vNormal,tangent));
 vec3 n=normalize(vNormal+(tangent*reliefX+bitangent*reliefY)*.12*(1.-vBevel*.65));
 vec3 view=normalize(-vWorld),key=normalize(vec3(-.7,1.2,1.4));
 float diffuse=max(0.,dot(n,key));
 float fill=max(0.,dot(n,normalize(vec3(.9,-.25,.6))));
 float nDotV=max(.06,dot(n,view));
 float fresnel=pow(1.-nDotV,5.);
 vec3 reflected=reflect(-view,n);
 float roughness=clamp(.16+detail.g*.29-vBevel*.035,.19,.34);
 float alpha=roughness*roughness, alpha2=alpha*alpha;
 vec3 halfway=normalize(key+view);
 float nDotH=max(0.,dot(n,halfway));
 float vDotH=max(0.,dot(view,halfway));
 float denominator=nDotH*nDotH*(alpha2-1.)+1.;
 float distribution=alpha2/(3.14159265*denominator*denominator);
 float k=(roughness+1.)*(roughness+1.)*.125;
 float visibility=(nDotV/(nDotV*(1.-k)+k))*(diffuse/(diffuse*(1.-k)+k));
 float reflectance=.052+.948*pow(1.-vDotH,5.);
 float specular=distribution*visibility*reflectance/(4.*nDotV+.001);
 // Finite studio panels vary across a flat face and roll across its existing
 // bevel normals. Unlike a constant facing glow they describe reflected space.
 vec2 panel=vWorld.xy+reflected.xy*((2.8-vWorld.z)/max(.12,reflected.z));
 float blur=.52+roughness*1.9;
 float softbox=(1.-smoothstep(.26,.26+blur,abs(panel.x+8.05)))
   *(1.-smoothstep(4.6,7.2,abs(panel.y-.3)))*smoothstep(.05,.35,reflected.z);
 float fillbox=(1.-smoothstep(1.2,3.8,abs(panel.x+3.6)))
   *(1.-smoothstep(3.6,8.,abs(panel.y+1.8)))*smoothstep(.05,.35,reflected.z);
 float rimbox=pow(max(0.,dot(reflected,normalize(vec3(.85,.18,-.72)))),18.);
 float sky=pow(max(0.,dot(reflected,normalize(vec3(-.15,.92,.35)))),12.);
 float surfaceReflectance=.052+.948*fresnel;
 vec3 stone=mix(vec3(.0025,.0035,.0055),vec3(.009,.012,.017),detail.b);
 vec3 color=stone*(.4+diffuse*1.15+fill*.18);
 color+=vec3(.76,.84,.94)*(softbox*2.8+fillbox*.55+sky*.48)*surfaceReflectance*(.87+detail.b*.25);
 color+=vec3(.66,.75,.9)*rimbox*(.018+surfaceReflectance*.14);
 color+=vec3(.76,.84,.94)*min(.14,specular*.7);
 vec3 tint=`)
  .replace('color+=tint*(.025+material.r*.035)*diffuse;', 'color+=tint*(.008+detail.b*.012)*diffuse;')
  .replace(' color+=tint*(ribbon*flow*2.1+ribbonHalo*.32)*charge*vFace;', `
 // The same animated ribbons sit in a recessed bed with a fine polished lip.
 // Keep their coordinates, colors and clock; only the surrounding material changes.
 float channelDistance=min(ribbonDistance,abs(vUV.x-lane-.065));
 float branchDistance=min(abs(vUV.x-(.23+sin(vUV.y*8.+vSeed)*.035)),abs(vUV.x-(.77+sin(vUV.y*6.-vSeed)*.035)));
 channelDistance=mix(channelDistance,min(channelDistance,branchDistance),uSpectrum);
 float channel=1.-smoothstep(.004,.021,channelDistance);
 float lip=exp(-abs(channelDistance-.015)*270.);
 color*=1.-channel*.54*vFace;
 color+=vec3(.62,.72,.85)*lip*.014*diffuse*vFace;
 color+=tint*(ribbon*flow*2.1+ribbonHalo*.21)*charge*vFace;
 // Each membership contributes a real material channel: cyan; cyan + violet;
 // all three. The wave uses scene height, so it crosses the fractures as one
 // bottom-to-top arrival rather than restarting inside every suspended piece.
 float blueDistance=abs(vUV.x-(.23+sin(vUV.y*8.+vSeed)*.035));
 float violetDistance=abs(vUV.x-(.77+sin(vUV.y*6.-vSeed)*.035));
 float redDistance=min(ribbonDistance,abs(vUV.x-lane-.065));
 vec3 distances=vec3(blueDistance,violetDistance,redDistance);
 vec3 cores=exp(-distances*135.);
 vec3 halos=exp(-distances*22.);
 float sceneHeight=clamp((gl_FragCoord.y/uViewport.y-.10)/.87,0.,1.);
 float front=(uTierPulse-.26)/.74;
 float filled=uTierPulse<0.?1.:smoothstep(sceneHeight-.065,sceneHeight+.018,front);
 float surge=exp(-pow((sceneHeight-front)/.045,2.))*step(.26,uTierPulse)*step(uTierPulse,1.06);
 vec3 channelPower=uTierCharge*(.10+filled*.90);
 vec3 light=cyan*channelPower.x*(cores.x*(2.8+flow)+halos.x*.62)
   +violet*channelPower.y*(cores.y*(2.8+flow)+halos.y*.62)
   +crimson*channelPower.z*(cores.z*(2.8+flow)+halos.z*.62);
 vec3 pulseLight=cyan*uTierCharge.x*(cores.x*5.+halos.x*.8)
   +violet*uTierCharge.y*(cores.y*5.+halos.y*.8)
   +crimson*uTierCharge.z*(cores.z*5.+halos.z*.8);
 float hotCore=dot(cores,channelPower)*.54+dot(cores,uTierCharge)*surge*2.2;
 color+=(light+pulseLight*surge+vec3(.8,.91,1.)*hotCore)*vFace;
 color+=(cyan*channelPower.x*halos.x+violet*channelPower.y*halos.y+crimson*channelPower.z*halos.z)
   *(crack*.10+vBevel*.14+fresnel*.10);`)

  // Light only reflects on the cut perimeter; the complete edge is not emissive.
  .replace('vBevel*(.14+fresnel*.25)+crack*.19+fresnel*.13', 'vBevel*(.012+fresnel*.035)+crack*.055+fresnel*.035');

const BACK_VERTEX = `attribute vec2 aPosition;varying vec2 vUV;void main(){vUV=aPosition*.5+.5;gl_Position=vec4(aPosition,.999,1.);}`;
const BACK_FRAGMENT = `
precision highp float;
varying vec2 vUV;
uniform sampler2D uStone;
uniform vec3 uAccent,uSignalColor;
uniform float uTime,uEnergy,uImpulse,uMix,uSignalStrength;
uniform vec4 uAudio;
uniform float uOnset;
uniform vec2 uQuiet,uViewport;
void main(){
 vec2 uv=vUV;
 float aspect=uViewport.x/uViewport.y;
 vec2 p=(uv-vec2(uQuiet.x,.5))*vec2(aspect,1.);
 float mineral=texture2D(uStone,uv*1.7+vec2(uTime*.0014,-uTime*.002)).r;
 float mist=texture2D(uStone,uv*.45+vec2(-uTime*.0006,uTime*.001)).r;
 vec3 tint=pow(mix(uAccent,uSignalColor,uSignalStrength*.85),vec3(2.2));
 float depthLight=exp(-dot(p*vec2(1.15,.7),p*vec2(1.15,.7))*2.6);
 // Low-detail haze crosses the whole viewport, including behind the composer.
 // It never cuts a dark rectangular lane into the world.
 vec3 color=vec3(.002,.003,.006)+vec3(.007,.009,.017)*depthLight*(.65+mist);
 color+=tint*depthLight*(.008+mist*.013+uAudio.x*.022);
 float ribbons=0.;float veins=0.;float highlights=0.;
 for(int i=0;i<5;i++){
  float index=float(i), clock=uTime*.2;
  float bend=sin(uv.y*4.2-clock+index*1.73)*.105+sin(uv.y*7.3+clock*.63+index)*.035;
  float line=-.04+index*.27+bend;
  float dist=(uv.x-line)*(1.1+aspect*.4);
  float width=.025+(.5+.5*sin(uv.y*3.5-clock*.6+index))*.042;
  float fold=exp(-abs(dist)/width);
  float edge=exp(-abs(dist-width*.28)*230.);
  float flow=.55+.45*sin(uv.y*6.-clock*2.+index);
  ribbons+=fold*(.4+.6*flow);
  veins+=edge*(.45+flow*.55);
  highlights+=pow(fold,3.)*pow(max(0.,sin(uv.y*3.-clock+index)),8.);
 }
 float light=.55+uEnergy*.65+uAudio.x*.5;
 color+=tint*(ribbons*.085+veins*.17)*light;
 color+=mix(tint,vec3(1.),.45)*highlights*.055*light;
 color+=mix(tint,vec3(.82,.88,1.),.32)*uSignalStrength*.05;
 float vignette=1.-smoothstep(.38,1.2,length(p))*.55;
 color*=vignette;
 color=pow(color/(vec3(1.)+color),vec3(1./2.2));
 gl_FragColor=vec4(color,uMix);
}`;

const ATMOSPHERE_COPY = `
precision mediump float;varying vec2 vUV;uniform sampler2D uAtmosphere;
void main(){gl_FragColor=texture2D(uAtmosphere,vUV);}
`;

const STEAM_VERTEX = `
precision highp float;
attribute vec3 aCenter, aEmitter;
attribute vec4 aRain, aMotion, aPose;
attribute float aScale;
uniform vec2 uViewport,uPointer;
uniform float uTime,uEnergy,uDpr,uPhase,uMix,uExcitement;
uniform vec4 uAudio;
uniform float uOnset;
varying float vGlyph,vAlpha,vHalo;
mat3 ry(float a){float c=cos(a),s=sin(a);return mat3(c,0.,-s,0.,1.,0.,s,0.,c);}
mat3 rz(float a){float c=cos(a),s=sin(a);return mat3(c,s,0.,-s,c,0.,0.,0.,1.);}
void main(){
 float seed=aRain.x,offset=aRain.y,scale=aRain.z,depth=aRain.w;
 float age=fract(uTime*.06+offset);
 float spread=(.018+age*age*.22)*scale;
 // Glyphs from one fracture share a curling centreline. Their small individual
 // turbulence widens with age instead of breaking the wisp into unrelated dust.
 float curl=age*7.5+aMotion.w+uTime*.12;
 mat3 rotation=rz(aMotion.y+aPose.w)*ry(aMotion.z+sin(uTime*.12+aMotion.x)*.025);
 vec3 p=aCenter+aPose.xyz+rotation*aEmitter;
 p.x+=(sin(curl)*.76+sin(curl*1.71+aMotion.w)*.24)*spread;
 p.x+=sin(seed*17.31)*(.005+age*.025)*scale;
 p.y+=age*(.85+scale*.75)+sin(curl*.7)*.014;
 p.z+=cos(curl)*spread*.5+sin(seed*9.17)*age*.014;
 p.x+=uPointer.x*.045*depth;p.y+=uPointer.y*.035*depth;
 float z=-p.z;
 if (aScale <= 0.001) { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); gl_PointSize = 0.0; vAlpha = 0.0; return; }
 gl_Position=vec4(p.x/(${TAN.toFixed(7)}*(uViewport.x/uViewport.y)),p.y/${TAN.toFixed(7)},1.002*z-.2002,z);
 gl_PointSize=(2.5+depth*2.8+fract(seed*3.71))*uDpr;
 vGlyph=floor(mod(seed*11.+floor(uTime*.75+seed),48.));
 vAlpha=smoothstep(0.,.06,age)*pow(1.-age,1.65)*(.42+depth*.28+uEnergy*.25+uAudio.y*.32)*uMix*aScale;
 vHalo=.18+uEnergy*.1+uAudio.z*.12;
}`;
const STEAM_FRAGMENT = `
precision highp float;
uniform sampler2D uGlyphs;
uniform vec2 uViewport,uQuiet;
uniform vec3 uAccent,uSignalColor;
uniform float uEnergy,uSignalStrength;
varying float vGlyph,vAlpha,vHalo;
void main(){
 vec2 uv=(vec2(mod(vGlyph,8.),floor(vGlyph/8.))+gl_PointCoord)/vec2(8.,6.);
 float ink=texture2D(uGlyphs,uv).r;
 vec2 q=gl_PointCoord-.5;
 float haze=exp(-dot(q,q)*19.)*vHalo;
 float read=mix(.28,1.,smoothstep(uQuiet.y*.1,uQuiet.y*.48,abs(gl_FragCoord.x/uViewport.x-uQuiet.x)));
 vec3 tint=mix(uAccent,uSignalColor,uSignalStrength);
 vec3 color=mix(tint,vec3(.92,.87,.94),.48);
 gl_FragColor=vec4(color,(ink+haze)*vAlpha*read);
}`;

function atlasTextures(doc, heroDetail = false) {
  const stone = doc.createElement('canvas'); stone.width = 256; stone.height = 512;
  const ctx = stone.getContext('2d', {willReadFrequently:true}); if (!ctx) throw Error('Procedural surface unavailable');
  const data = ctx.createImageData(256,512);
  let seed = 918273;
  const rand = () => { seed = (Math.imul(seed,1664525)+1013904223)>>>0; return seed/4294967296; };
  // Seamless, multi-scale mineral variation is baked once, not evaluated per
  // fragment. The quiet fine grain survives mipmapping without crawling bands.
  const layers=[128,32,8,2].map(step=>({step,columns:256/step,rows:512/step,values:Float32Array.from({length:256*512/(step*step)},rand)}));
  const sample=(layer,x,y)=>{
    const gx=x/layer.step,gy=y/layer.step,ix=Math.floor(gx),iy=Math.floor(gy);
    const sx=gx-ix,sy=gy-iy,tx=sx*sx*(3-2*sx),ty=sy*sy*(3-2*sy);
    const at=(a,b)=>layer.values[(b%layer.rows)*layer.columns+(a%layer.columns)];
    const a=at(ix,iy)*(1-tx)+at(ix+1,iy)*tx,b=at(ix,iy+1)*(1-tx)+at(ix+1,iy+1)*tx;
    return a*(1-ty)+b*ty;
  };
  for(let y=0;y<512;y++) for(let x=0;x<256;x++) {
    const at=(y*256+x)*4;
    const broad=sample(layers[0],x,y),medium=sample(layers[1],x,y),mineral=sample(layers[2],x,y),fine=sample(layers[3],x,y);
    const grain=rand();
    data.data[at]=Math.round(38+(broad*.48+medium*.27+mineral*.17+fine*.08)*134+grain*10);
    data.data[at+1]=Math.round(7+mineral*7);
    data.data[at+2]=Math.round(135+medium*48+grain*12);data.data[at+3]=255;
  }
  ctx.putImageData(data,0,0);
  // Sparse natural mineral fractures; softened by mipmaps when the slab recedes.
  ctx.lineCap='round';ctx.lineJoin='round';
  for(let i=0;i<28;i++) {
    let x=rand()*256,y=rand()*512;ctx.beginPath();ctx.moveTo(x,y);
    for(let n=0;n<3;n++){x+=(rand()-.5)*69;y+=(rand()-.2)*62;ctx.lineTo(x,y);}
    ctx.strokeStyle=`rgba(76,${95+Math.floor(rand()*105)},130,${.15+rand()*.22})`;ctx.lineWidth=.7+rand()*.6;ctx.stroke();
  }
  const glyphSize=heroDetail?512:128;
  const glyphs=doc.createElement('canvas');glyphs.width=glyphSize;glyphs.height=glyphSize;
  const gc=glyphs.getContext('2d',{willReadFrequently:true});if(!gc)throw Error('Code atlas unavailable');
  gc.fillStyle='#000';gc.fillRect(0,0,glyphSize,glyphSize);gc.fillStyle='#fff';gc.font=`${glyphSize/128*15}px monospace`;gc.textAlign='center';gc.textBaseline='middle';
  const chars='01{}[]<>/;:+-*ABCDEFGHIJKLMNOPQRSTUVWXYZλΣ⌘≡∴∷';
  for(let i=0;i<48;i++)gc.fillText(chars[i%chars.length],(i%8+.5)*glyphSize/8,(Math.floor(i/8)+.5)*glyphSize/6);
  return {stone,glyphs};
}

function materialPrograms(gl,sources){
  const programs=[],shaders=[],entries=[];
  try{
    // Queue the complete material set before a status read can wait for the
    // compiler. Own each handle before any command that could throw.
    for(const [vs,fs] of sources){
      const value=gl.createProgram();if(!value)throw Error('Digital material program allocation failed.');programs.push(value);
      const pair=[];
      for(const [type,source] of [[gl.VERTEX_SHADER,vs],[gl.FRAGMENT_SHADER,fs]]){
        const shader=gl.createShader(type);if(!shader)throw Error('Digital material shader allocation failed.');shaders.push(shader);pair.push(shader);
        gl.shaderSource(shader,source);gl.compileShader(shader);gl.attachShader(value,shader);
      }
      entries.push({value,shaders:pair});
    }
    for(const value of programs)gl.linkProgram(value);
    for(const entry of entries)if(!gl.getProgramParameter(entry.value,gl.LINK_STATUS)){
      const errors=[];
      for(const shader of entry.shaders)if(!gl.getShaderParameter(shader,gl.COMPILE_STATUS))errors.push(gl.getShaderInfoLog(shader));
      const link=gl.getProgramInfoLog(entry.value);
      throw Error(errors.length?'Digital material shader: '+errors.join('; ')+'; Digital material link: '+link:'Digital material link: '+link);
    }
    return programs;
  }catch(error){for(const value of programs)gl.deleteProgram(value);throw error;}
  finally{for(const shader of shaders)gl.deleteShader(shader);}
}

function shape(item) {
  if (item.outline) return item.outline;
  const n = k => noise(item.seed + k);
  if (item.kind === 'fragment') return item.seed % 3 === 0 ? [[-.48,-.42],[.5,-.18],[-.13,.5]] : [[-.48,-.32],[-.26,-.5],[.34,-.38],[.49,.26],[.19,.5],[-.46,.35]];
  const cut = .018 + n(32)*.023, top = .5 - n(33)*.19, bottom = -.5 + n(34)*.14;
  // Fracture planes vary independently; chips expose a genuine shaded side.
  return [[-.5,bottom+cut],[-.5+cut,bottom],[.5-cut,-.5],[.5,-.5+cut],
    [.5,top-cut],[.5-cut,top],[.15,.46-n(35)*.09],[-.32,.5],[-.5,.42]];
}

export function createMonolithRenderer(canvas,{heroDetail=false,onFrameComplete=()=>{},clock=canvas.ownerDocument?.defaultView||globalThis}={}) {
  let gl;
  const attributes={alpha:true,antialias:true,depth:true,premultipliedAlpha:false,powerPreference:'low-power',preserveDrawingBuffer:false};
  try{gl=canvas.getContext('webgl2',attributes)||canvas.getContext('webgl',attributes);}
  catch(error){canvas.dataset.rendererError=String(error.message).slice(0,400);return null;}
  if(!gl){canvas.dataset.rendererError='WebGL context unavailable';return null;}
  let resources=null,lost=false,disposed=false,failed=false,width=1,height=1,dpr=1,quiet={x:.5,width:.5},field=[],quality=1;
  let gpuFence=null,pollTimer=null,pollEpoch=0,presented=false,renderedFrames=0,completedFrames=0,skippedGpuFrames=0;
  let resizeWanted=null,lastStateKey=null;
  const fenced=typeof gl.fenceSync==='function';
  const defer=clock.setTimeout?.bind(clock)||globalThis.setTimeout.bind(globalThis),cancel=clock.clearTimeout?.bind(clock)||globalThis.clearTimeout.bind(globalThis);
  let slabVertices=0,steamVertices=0,renderedSlabs=0,fragmentCount=0;
  let submitted=null;const contextAttributes=gl.getContextAttributes(),antialias=Boolean(contextAttributes?.antialias),samples=gl.getParameter(gl.SAMPLES);
  let motion=null, ranges=[],slabPoses=new Float32Array(),steamPoses=new Float32Array();
  function stopPoll(){pollEpoch++;if(pollTimer!==null)cancel(pollTimer);pollTimer=null;}
  function releaseFence(contextLost=false){stopPoll();if(gpuFence&&!contextLost)gl.deleteSync(gpuFence);gpuFence=null;}
  function gpuReady(){
    if(!gpuFence)return true;
    const result=gl.clientWaitSync(gpuFence,0,0);
    if(result===gl.TIMEOUT_EXPIRED){skippedGpuFrames++;return false;}
    releaseFence();
    if(result!==gl.ALREADY_SIGNALED&&result!==gl.CONDITION_SATISFIED){failed=true;canvas.dataset.renderer='failed';canvas.dataset.rendererError='Monolith GPU completion could not be observed.';return false;}
    presented=true;completedFrames++;canvas.dataset.renderer='webgl';return true;
  }
  function schedulePoll(){
    if(pollTimer!==null||!gpuFence||disposed||lost||failed)return;
    const epoch=pollEpoch;
    pollTimer=defer(()=>{
      if(epoch!==pollEpoch||disposed||lost)return;
      pollTimer=null;
      if(!gpuReady()&&!failed){schedulePoll();return;}
      onFrameComplete({painted:presented&&!failed,error:failed?canvas.dataset.rendererError:null});
    },16);
  }
  function release(){releaseFence(lost);if(!resources)return;if(!lost){for(const p of [resources.slab,resources.background,resources.steam,resources.copy])gl.deleteProgram(p);for(const b of resources.buffers)gl.deleteBuffer(b);for(const t of resources.textures)gl.deleteTexture(t);gl.deleteFramebuffer(resources.atmosphere);}resources=null;}
  function init(){
    const programs=[],buffers=[],textures=[];
    try{
      programs.push(...materialPrograms(gl,[[VERTEX,heroDetail?HERO_FRAGMENT:FRAGMENT],[BACK_VERTEX,BACK_FRAGMENT],[STEAM_VERTEX,STEAM_FRAGMENT],[BACK_VERTEX,ATMOSPHERE_COPY]]));
      buffers.push(gl.createBuffer(),gl.createBuffer(),gl.createBuffer(),gl.createBuffer(),gl.createBuffer());
      const atlases=atlasTextures(canvas.ownerDocument,heroDetail);
      for(const source of [atlases.stone,atlases.glyphs]){
        const texture=gl.createTexture();textures.push(texture);gl.bindTexture(gl.TEXTURE_2D,texture);gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,source);
        gl.generateMipmap(gl.TEXTURE_2D);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.REPEAT);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.REPEAT);
      }
      const uniforms=new Map(),attributes=new Map();
      for(const p of programs){
        const u={};for(const name of ['uViewport','uPointer','uQuiet','uTime','uMix','uEnergy','uImpulse','uPhase','uDpr','uStone','uGlyphs','uExcitement','uAccent','uSignalColor','uSignalStrength','uAudio','uOnset','uAtmosphere','uSpectrum','uDetail','uDetailTexel','uTierCharge','uTierPulse'])u[name]=gl.getUniformLocation(p,name);uniforms.set(p,u);
        const a={};for(const name of ['aPosition','aNormal','aUV','aCenter','aSize','aMotion','aSurface','aRain','aEmitter','aPose','aScale'])a[name]=gl.getAttribLocation(p,name);attributes.set(p,a);
      }
      const atmosphere=gl.createFramebuffer();textures.push(gl.createTexture());
      let detailTexture=null,detailSize=null;
      if(heroDetail){
        const surface=createHeroSurface(canvas.ownerDocument,gl.getParameter(gl.MAX_TEXTURE_SIZE));
        if(surface){
          detailSize=[surface.width,surface.height];detailTexture=gl.createTexture();textures.push(detailTexture);
          gl.activeTexture(gl.TEXTURE3);gl.bindTexture(gl.TEXTURE_2D,detailTexture);
          gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,surface);gl.generateMipmap(gl.TEXTURE_2D);
          gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
          gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.REPEAT);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.REPEAT);
          const anisotropy=gl.getExtension('EXT_texture_filter_anisotropic');
          if(anisotropy)gl.texParameterf(gl.TEXTURE_2D,anisotropy.TEXTURE_MAX_ANISOTROPY_EXT,Math.min(4,gl.getParameter(anisotropy.MAX_TEXTURE_MAX_ANISOTROPY_EXT)));
        }else throw Error('Hero relief surface unavailable');
      }
      resources={slab:programs[0],background:programs[1],steam:programs[2],copy:programs[3],buffers,textures,uniforms,attributes,atmosphere,detailTexture,detailSize};resizeAtmosphere();
      gl.bindBuffer(gl.ARRAY_BUFFER,buffers[1]);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,-1,1,1,-1,1,1]),gl.STATIC_DRAW);geometry();
    }catch(error){for(const p of programs)gl.deleteProgram(p);for(const b of buffers)gl.deleteBuffer(b);for(const t of textures)gl.deleteTexture(t);if(resources?.atmosphere)gl.deleteFramebuffer(resources.atmosphere);resources=null;throw error;}
  }
  function resizeAtmosphere(){
    if(!resources)return;
    // Smooth volumetric light needs much less sampling than stone edges and
    // tiny code glyphs. Keep geometry at full resolution; filter only the haze.
    const w=Math.max(16,Math.ceil(canvas.width/3)),h=Math.max(16,Math.ceil(canvas.height/3));
    resources.atmosphereSize=[w,h];gl.activeTexture(gl.TEXTURE2);gl.bindTexture(gl.TEXTURE_2D,resources.textures[2]);
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,w,h,0,gl.RGBA,gl.UNSIGNED_BYTE,null);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
    gl.bindFramebuffer(gl.FRAMEBUFFER,resources.atmosphere);gl.framebufferTexture2D(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.TEXTURE_2D,resources.textures[2],0);gl.bindFramebuffer(gl.FRAMEBUFFER,null);
  }
  function geometry(){
    if(!resources||lost)return;
    const vertices=[],steam=[];ranges=[];renderedSlabs=0;fragmentCount=0;
    for(const item of [...field].reverse()){
      // Decor reduction precedes silhouette resolution reduction.
      if(item.kind==='fragment'&&quality<.7&&item.index%2)continue;
      if(item.depth<.55&&quality<.5&&item.group%3===0)continue;
      renderedSlabs++;if(item.kind==='fragment')fragmentCount++;
      const center=slabAnchor({...item,pose:null},width,height,quiet),unit=2*item.distance*TAN/height;
      const base=[(center.x-width*.5)*unit,(height*.5-center.y)*unit,-item.distance];
      const size=[item.width*unit,item.height*unit,item.width*item.thickness*unit];
      const polygon=shape(item),bevel=item.kind==='fragment'?.045:.023;
      const by=Math.min(.045,bevel*item.width/item.height),bz=Math.min(.18,bevel/item.thickness);
      const inner=polygon.map(([x,y])=>[x*(1-bevel*2),y*(1-by*2),.5]);
      const front=polygon.map(([x,y])=>[x,y,.5-bz]),back=polygon.map(([x,y])=>[x,y,-.5]);
      const slabStart=vertices.length/20,steamStart=steam.length/14;
      const put=(position,n,uv,edge=0,face=0)=>vertices.push(...position,...n,...uv,...base,...size,item.phase,item.tilt,item.yaw,item.depth,edge,face);
      const faceUV=p=>[p[0]+.5,p[1]+.5];
      for(let i=0;i<polygon.length;i++){
        const j=(i+1)%polygon.length,a=polygon[i],b=polygon[j];
        put([0,0,.5],[0,0,1],[.5,.5],0,1);put(inner[i],[0,0,1],faceUV(inner[i]),0,1);put(inner[j],[0,0,1],faceUV(inner[j]),0,1);
        const n=normal([(b[1]-a[1])*size[1],-(b[0]-a[0])*size[0],0]);
        const bevelNormal=normal([n[0],n[1],1]);
        for(const k of [0,1,2,0,2,3]){const ps=[inner[i],front[i],front[j],inner[j]],ns=[[0,0,1],bevelNormal,bevelNormal,[0,0,1]];put(ps[k],ns[k],faceUV(ps[k]),1,.15);}
        const side=[front[i],back[i],back[j],front[j]],uv=[[0,1],[0,0],[1,0],[1,1]];
        for(const k of [0,1,2,0,2,3])put(side[k],n,uv[k],.1,0);
        put([0,0,-.5],[0,0,-1],[.5,.5]);put(back[j],[0,0,-1],faceUV(back[j]));put(back[i],[0,0,-1],faceUV(back[i]));
      }
      if(item.kind==='slab'){
        const plumes=item.depth>.65?3:2,particles=quality<.5?24:quality<.8?36:48;
        for(let plume=0;plume<plumes;plume++)for(let p=0;p<particles;p++){
          const seed=item.index*7+plume*1.37+p*.193;
          steam.push(...base,size[0]*(plume/(plumes-1)-.5)*.64,size[1]*(.36+noise(seed)*.07),size[2]*(.56+noise(seed+3)*.08),
            item.phase,item.tilt,item.yaw,item.phase+plume*1.37,seed,noise(seed+17),.4+size[0]*.5,item.depth);
        }
      }
      ranges.push({item,unit,slabStart,slabEnd:vertices.length/20,steamStart,steamEnd:steam.length/14});
    }
    slabVertices=vertices.length/20;steamVertices=steam.length/14;
    slabPoses=new Float32Array(slabVertices*5);steamPoses=new Float32Array(steamVertices*5);
    for(const [index,data] of [[3,slabPoses],[4,steamPoses]]){gl.bindBuffer(gl.ARRAY_BUFFER,resources.buffers[index]);gl.bufferData(gl.ARRAY_BUFFER,data,gl.DYNAMIC_DRAW);}
    gl.bindBuffer(gl.ARRAY_BUFFER,resources.buffers[0]);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(vertices),gl.STATIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER,resources.buffers[2]);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(steam),gl.STATIC_DRAW);
  }
  function bind(p,buffer,layout,stride){
    gl.useProgram(p);gl.bindBuffer(gl.ARRAY_BUFFER,buffer);
    for(let i=0;i<8;i++)gl.disableVertexAttribArray(i);
    let offset=0;for(const [name,size]of layout){const at=resources.attributes.get(p)[name];if(at>=0){gl.enableVertexAttribArray(at);gl.vertexAttribPointer(at,size,gl.FLOAT,false,stride*4,offset*4);}offset+=size;}
  }
  function poses(p,buffer,data){
    gl.bindBuffer(gl.ARRAY_BUFFER,buffer);gl.bufferSubData(gl.ARRAY_BUFFER,0,data);
    const attrs=resources.attributes.get(p);
    const at=attrs.aPose;
    gl.enableVertexAttribArray(at);gl.vertexAttribPointer(at,4,gl.FLOAT,false,20,0);
    const sc=attrs.aScale;
    if(sc!==undefined&&sc>=0){gl.enableVertexAttribArray(sc);gl.vertexAttribPointer(sc,1,gl.FLOAT,false,20,16);}
  }
  function updatePoses(groupAssembly){
    for(const r of ranges){
      const pose=motion?.pose(r.item.index);if(!pose)continue;r.item.pose=pose;
      const rawA=Array.isArray(groupAssembly)?(groupAssembly[r.item.group]??1):1;
      const a=Math.max(0,Math.min(1,rawA));
      const e=1-Math.pow(1-a,3);
      const inv=1-e;
      const isFrag=r.item.kind==='fragment';
      const dx=pose.x*r.unit+(r.item.side||1)*inv*(isFrag?0.34:0.16);
      const dy=-pose.y*r.unit-inv*(isFrag?0.42:0.62);
      const dz=pose.z*r.unit+inv*0.5;
      const roll=pose.roll+inv*(r.item.side||1)*0.24;
      const sc=a<=0.001?0:e;
      for(const [data,start,end]of [[slabPoses,r.slabStart,r.slabEnd],[steamPoses,r.steamStart,r.steamEnd]])
        for(let i=start*5;i<end*5;i+=5){data[i]=dx;data[i+1]=dy;data[i+2]=dz;data[i+3]=roll;data[i+4]=sc;}
    }
  }
  function uniform(p,state){
    const u=resources.uniforms.get(p);
    gl.uniform2f(u.uViewport,canvas.width,canvas.height);gl.uniform2f(u.uQuiet,quiet.x,quiet.width);gl.uniform2f(u.uPointer,state.pointer.x,state.pointer.y);
    gl.uniform1f(u.uTime,state.time);gl.uniform1f(u.uMix,state.mix);gl.uniform1f(u.uEnergy,state.energy);gl.uniform1f(u.uImpulse,state.impulse);gl.uniform1f(u.uPhase,state.phase);gl.uniform1f(u.uDpr,dpr);gl.uniform1f(u.uExcitement,state.excitement??.3);
    gl.uniform3fv(u.uAccent,state.accent||[.95,.11,.2]);gl.uniform3fv(u.uSignalColor,state.signalColor||[.95,.11,.2]);gl.uniform1f(u.uSignalStrength,state.signalStrength||0);gl.uniform1f(u.uSpectrum,state.spectrum||0);
    gl.uniform3fv(u.uTierCharge,state.tierCharge||[0,0,0]);gl.uniform1f(u.uTierPulse,state.tierPulse??-1);
    gl.uniform4f(u.uAudio,state.audio?.bass||0,state.audio?.mid||0,state.audio?.treble||0,state.audio?.level||0);gl.uniform1f(u.uOnset,state.audio?.onset||0);
    gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,resources.textures[0]);gl.uniform1i(u.uStone,0);gl.activeTexture(gl.TEXTURE1);gl.bindTexture(gl.TEXTURE_2D,resources.textures[1]);gl.uniform1i(u.uGlyphs,1);
    if(resources.detailTexture){gl.activeTexture(gl.TEXTURE3);gl.bindTexture(gl.TEXTURE_2D,resources.detailTexture);gl.uniform1i(u.uDetail,3);gl.uniform2f(u.uDetailTexel,1/resources.detailSize[0],1/resources.detailSize[1]);}
  }
  function applyResize(){
    if(!resizeWanted)return;
    const next=resizeWanted;resizeWanted=null;
    const bufferChanged=canvas.width!==Math.max(1,Math.round(next.width*next.dpr))||canvas.height!==Math.max(1,Math.round(next.height*next.dpr));
    width=next.width;height=next.height;dpr=next.dpr;quiet=next.quiet;
    if(field!==next.field){field=next.field;motion=createMonolithMotion(field,height,width);}
    quality=next.quality;
    if(bufferChanged){canvas.width=Math.max(1,Math.round(width*dpr));canvas.height=Math.max(1,Math.round(height*dpr));presented=false;resizeAtmosphere();}
    geometry();lastStateKey=null;
  }
  const onLost=event=>{event.preventDefault();lost=true;releaseFence(true);presented=false;lastStateKey=null;canvas.dataset.renderer='lost';onFrameComplete({painted:false,reason:'context-lost'});};
  const onRestore=()=>{
    lost=false;failed=false;presented=false;lastStateKey=null;
    try{init();canvas.dataset.renderer='loading';}
    catch(error){
      // The context has returned, but its material could not be rebuilt. Report
      // the terminal failure so the owner stops drawing and retains its poster.
      // A later context-restored event can still retry this same renderer.
      failed=true;canvas.dataset.renderer='failed';canvas.dataset.rendererError=String(error.message).slice(0,600);
      onFrameComplete({painted:false,error:canvas.dataset.rendererError});
    }
  };
  try{init();}catch(error){canvas.dataset.rendererError=String(error.message).slice(0,600);release();return null;}
  canvas.addEventListener('webglcontextlost',onLost);canvas.addEventListener('webglcontextrestored',onRestore);
  return {
    resize(w,h,ratio,q,items,level=1){
      if(disposed)return;
      const previous=resizeWanted||{width,height,dpr,quiet,field,quality};
      if(previous.width===w&&previous.height===h&&previous.dpr===ratio&&previous.field===items&&previous.quality===level&&previous.quiet.x===q.x&&previous.quiet.width===q.width)return;
      resizeWanted={width:w,height:h,dpr:ratio,quiet:{...q},field:items,quality:level};
    },
    render(state){
      if(disposed||lost||failed||!resources)return false;
      if(!gpuReady()){
        motion?.step(state.dt||0,{excitement:state.excitement,audio:state.audio});
        return presented&&!failed;
      }
      applyResize();
      motion?.step(state.dt||0,{excitement:state.excitement,audio:state.audio});
      const key=JSON.stringify([state.time,state.mix,state.energy,state.impulse,state.pointer.x,state.pointer.y,state.phase,state.excitement,state.accent,state.signalColor,state.signalStrength,state.spectrum,state.atmosphere,state.audio,state.tierCharge,state.tierPulse,state.groupAssembly]);
      if(!(state.dt>0)&&lastStateKey===key)return presented;
      updatePoses(state.groupAssembly);
      gl.viewport(0,0,canvas.width,canvas.height);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
      gl.disable(gl.DEPTH_TEST);gl.disable(gl.BLEND);
      if(state.atmosphere !== false){
      gl.bindFramebuffer(gl.FRAMEBUFFER,resources.atmosphere);gl.viewport(0,0,...resources.atmosphereSize);
      bind(resources.background,resources.buffers[1],[['aPosition',2]],2);uniform(resources.background,state);gl.drawArrays(gl.TRIANGLES,0,6);
      gl.bindFramebuffer(gl.FRAMEBUFFER,null);gl.viewport(0,0,canvas.width,canvas.height);
      bind(resources.copy,resources.buffers[1],[['aPosition',2]],2);gl.activeTexture(gl.TEXTURE2);gl.bindTexture(gl.TEXTURE_2D,resources.textures[2]);gl.uniform1i(resources.uniforms.get(resources.copy).uAtmosphere,2);gl.drawArrays(gl.TRIANGLES,0,6);
      }
      gl.enable(gl.DEPTH_TEST);gl.depthFunc(gl.LEQUAL);gl.enable(gl.CULL_FACE);gl.cullFace(gl.BACK);
      if(state.mix<.999){gl.enable(gl.BLEND);gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);}else gl.disable(gl.BLEND);
      bind(resources.slab,resources.buffers[0],[['aPosition',3],['aNormal',3],['aUV',2],['aCenter',3],['aSize',3],['aMotion',4],['aSurface',2]],20);poses(resources.slab,resources.buffers[3],slabPoses);uniform(resources.slab,state);gl.drawArrays(gl.TRIANGLES,0,slabVertices);
      gl.disable(gl.CULL_FACE);gl.enable(gl.BLEND);gl.depthMask(false);gl.blendFunc(gl.SRC_ALPHA,gl.ONE);
      bind(resources.steam,resources.buffers[2],[['aCenter',3],['aEmitter',3],['aMotion',4],['aRain',4]],14);poses(resources.steam,resources.buffers[4],steamPoses);uniform(resources.steam,state);gl.drawArrays(gl.POINTS,0,steamVertices);gl.depthMask(true);
      submitted={time:state.time,energy:state.energy,excitement:state.excitement,audio:[state.audio?.bass||0,state.audio?.mid||0,state.audio?.treble||0,state.audio?.level||0],onset:state.audio?.onset||0,mix:state.mix,accent:state.accent,signalColor:state.signalColor,signalStrength:state.signalStrength,tierCharge:state.tierCharge?Array.from(state.tierCharge):[0,0,0],tierPulse:state.tierPulse};
      lastStateKey=key;renderedFrames++;
      if(fenced){
        gpuFence=gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE,0);
        if(!gpuFence){failed=true;canvas.dataset.renderer='failed';canvas.dataset.rendererError='Monolith GPU completion fence is unavailable.';return false;}
        gl.flush();schedulePoll();
      }else{presented=true;completedFrames++;}
      canvas.dataset.renderer=presented?'webgl':'loading';return presented;
    },
    frameState:()=>({status:lost?'lost':failed?'failed':presented?'painted':'loading',revision:completedFrames}),
    inspect:({readUniforms=true}={})=>({motion:motion?.inspect(),appliedVerified:readUniforms,applied:!readUniforms?submitted:!lost&&resources?Object.fromEntries(['Time','Energy','Excitement','Audio','Onset','Mix','Accent','SignalColor','SignalStrength','TierCharge','TierPulse'].map(name=>{const location=resources.uniforms.get(resources.slab)['u'+name];const value=location?gl.getUniform(resources.slab,location):null;return [name[0].toLowerCase()+name.slice(1),ArrayBuffer.isView(value)?Array.from(value):value];})):null,renderer:lost?'lost':failed?'failed':presented?'webgl':'loading',context:fenced?'webgl2':'webgl',renderedFrames,completedFrames,gpuFramesPending:gpuFence?1:0,skippedGpuFrames,resizePending:Boolean(resizeWanted),completionPollPending:pollTimer!==null,slabCount:renderedSlabs,fragmentCount,triangles:slabVertices/3,steamCount:steamVertices,rainCount:steamVertices,antialias,contextAttributes,samples,mipmapped:true,dpr,resolution:[canvas.width,canvas.height],drawCalls:4,atmosphereResolution:resources?.atmosphereSize}),
    destroy(){if(disposed)return;disposed=true;canvas.removeEventListener('webglcontextlost',onLost);canvas.removeEventListener('webglcontextrestored',onRestore);release();}
  };
}

/** Keep shader compilation, texture baking and submission away from interaction
 * handlers. At most one render message is in flight; delayed workers never
 * accumulate old audio frames. The DOM canvas and camera remain stationary. */
export function createMonolithWorkerRenderer(canvas, onFirstFrame = () => {}) {
  const win=canvas.ownerDocument?.defaultView;
  if(!win?.Worker||!canvas.transferControlToOffscreen)return null;
  let worker,ready=false,painted=false,pending=false,disposed=false,failed=false,lost=false,last=null,items=[],sentAt=0,queued=null,nextRead=0;const reads=new Map();
  let requestedResolution=[canvas.width,canvas.height];
  try{
    worker=new win.Worker(new URL('./monolith-worker.mjs',import.meta.url),{type:'module'});
    const surface=canvas.transferControlToOffscreen();worker.postMessage({type:'init',canvas:surface},[surface]);
  }catch{worker?.terminate();return null;}
  worker.onmessage=({data})=>{
    if(disposed)return;
    if(data.error){failed=true;canvas.dataset.rendererError=data.error;canvas.dataset.renderer='failed';return;}
    if(data.type==='readback'){reads.get(data.id)?.(data.inspection);reads.delete(data.id);return;}
    if(data.type==='lost'){lost=true;painted=false;canvas.dataset.renderer='lost';onFirstFrame();return;}
    if(data.type==='restored'){lost=false;onFirstFrame();return;}
    if(data.type==='ready'){ready=true;if(queued){const next=queued;queued=null;sendFrame(next);}}
    if(data.type==='frame'){
      const resolution=data.inspection?.resolution,validResolution=Array.isArray(resolution)&&resolution.length===2&&resolution.every(value=>Number.isSafeInteger(value)&&value>0);
      if(data.painted&&!validResolution){failed=true;pending=false;canvas.dataset.renderer='failed';canvas.dataset.rendererError='Monolith frame lacks its actual backing resolution.';onFirstFrame();return;}
      const currentImage=data.painted&&validResolution&&resolution.every((value,index)=>value===requestedResolution[index]);
      const firstPaint=!painted&&currentImage,previousRevision=last?.completedFrames||0;
      pending=false;painted=currentImage;last={...data.inspection,worker:true,workerFrameMs:win.performance.now()-sentAt};
      const poses=new Map((last.motion?.bodies||[]).map(pose=>[pose.index,pose]));for(const item of items)item.pose=poses.get(item.index)||item.pose;
      canvas.dataset.renderer=painted?'webgl':'loading';
      if(queued){const next=queued;queued=null;sendFrame(next);}
      if(firstPaint||(last.completedFrames||0)>previousRevision)onFirstFrame();
    }
  };
  worker.onerror=event=>{failed=true;pending=false;canvas.dataset.rendererError=String(event.message||'Scene worker unavailable').slice(0,200);};
  function sendFrame(state){pending=true;sentAt=win.performance.now();worker.postMessage({type:'render',state});}
  return {
    resize(width,height,dpr,quiet,field,quality){
      const next=[Math.max(1,Math.round(width*dpr)),Math.max(1,Math.round(height*dpr))];
      if(next.some((value,index)=>value!==requestedResolution[index])){painted=false;canvas.dataset.renderer='loading';}
      requestedResolution=next;items=field;worker.postMessage({type:'resize',width,height,dpr,quiet,field:field.map(({pose,...item})=>item),quality});
    },
    render(state){if(!disposed&&!failed){if(!ready||pending)queued=state;else sendFrame(state);}return painted&&!failed;},
    frameState:()=>({status:failed?'failed':lost?'lost':painted?'painted':'loading',revision:last?.completedFrames||0}),
    inspect:()=>({...last,worker:true,ready,requestedResolution:[...requestedResolution],renderer:failed?'failed':painted?'webgl':'loading'}),
    readback(){if(disposed||failed)return Promise.resolve(null);return new Promise(resolve=>{const id=++nextRead;reads.set(id,resolve);worker.postMessage({type:'readback',id});});},
    destroy(){disposed=true;worker.terminate();for(const resolve of reads.values())resolve(null);reads.clear();}
  };
}
