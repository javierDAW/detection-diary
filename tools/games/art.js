// Illustration kit for the playable cases. Every function returns SVG text.
// Scenes are 1200 x 420 and covers 1200 x 720. T is a palette from A.pal.
(()=>{
let n=0;const id=()=>'g'+(++n),rnd=s=>()=>(s=(s*16807)%2147483647)/2147483647;
const grad=(a,b,c,x2=0,y2=1)=>{const i=id();return[`<defs><linearGradient id="${i}" x1="0" y1="0" x2="${x2}" y2="${y2}"><stop offset="0" stop-color="${a}"/><stop offset="${c?.6:1}" stop-color="${b}"/>${c?`<stop offset="1" stop-color="${c}"/>`:''}</linearGradient></defs>`,`url(#${i})`]};
const glow=(x,y,rx,ry,c='#ffb067',o=.8)=>{const i=id();return`<defs><radialGradient id="${i}"><stop offset="0" stop-color="${c}"/><stop offset="1" stop-color="${c}" stop-opacity="0"/></radialGradient></defs><ellipse class="lit" cx="${x}" cy="${y}" rx="${rx}" ry="${ry}" fill="url(#${i})" opacity="${o}"/>`};
const P=(d,f,x='')=>`<path d="${d}" fill="${f}" ${x}/>`,R=(x,y,w,h,f,r=0,e='')=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${r}" fill="${f}" ${e}/>`,C=(x,y,r,f,e='')=>`<circle cx="${x}" cy="${y}" r="${r}" fill="${f}" ${e}/>`,L=(d,c,w=4,e='')=>`<path d="${d}" fill="none" stroke="${c}" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" ${e}/>`,G=(x,y,s,h,e='')=>`<g transform="translate(${x} ${y}) scale(${s})" ${e}>${h}</g>`,T_=(x,y,t,z=20,f='#f7ecdc',e='')=>`<text x="${x}" y="${y}" font-size="${z}" fill="${f}" ${e}>${t}</text>`;
// palettes: wall, wall dark, floor, edge, sky x3, near city, far city, lamp, accent
const p=(w,wd,fl,ed,a,b,c,c1,c2,lt,ac)=>({w,wd,fl,ed,sk:[a,b,c],c1,c2,lt,ac});
const pal={
dusk:p('#24132f','#1a0d23','#1a0d23','#ff9d63','#47204f','#e2634a','#ffc27d','#7a2f52','#4a1d42','#ffd9a8','#ff5b36'),
night:p('#1b1430','#120c22','#0e0918','#4a3f7a','#0d1030','#27306b','#5b5fa8','#1a1d49','#10122f','#ffd9a8','#ff8a4c'),
dawn:p('#3b2a55','#2a1d40','#1f1230','#ffb067','#5b6fa8','#c98f9c','#ffd9b8','#6d6397','#4b4478','#fff3dc','#ff5b36'),
teal:p('#17343b','#102529','#0d1d21','#4f9b98','#0f3a45','#2f7f80','#f2c58a','#1f5558','#143b40','#ffe3b0','#ff5b36'),
blood:p('#2b0f1c','#1c0912','#16070e','#ff5b36','#3a0f22','#a52b33','#ff8a4c','#5a1a2b','#3a0f1f','#ffd9a8','#ff5b36'),
ice:p('#1d2c49','#141f36','#0f1728','#8fb6d9','#2a4672','#7fa6cf','#e6eef2','#40618f','#2b4670','#f2f8ff','#ff7a55'),
sand:p('#4a2a2a','#331c1e','#291517','#ffc27d','#8a3f3a','#e58a4f','#ffe0a6','#a4553f','#6f3634','#fff0cf','#2f7f80'),
moss:p('#1c2b25','#13201b','#0e1814','#7fb08a','#173029','#4c7f63','#f0d79a','#2a5442','#1c3b2f','#ffe9b8','#ff6a3d'),
violet:p('#2a1547','#1d0e33','#160a28','#c08af0','#2d1259','#8a3fa8','#ff9fb0','#4d2380','#331659','#ffdcec','#ff5b36'),
steel:p('#22262f','#181b22','#121419','#8791a5','#2a3140','#5f6d84','#d9c7a8','#39414f','#272d38','#fff1d0','#ff5b36')};
// ---- places
const room=(T,y=334)=>{let s='';for(let x=0;x<1200;x+=120)s+=R(x,0,60,y,'#ffffff',0,'opacity=".02"');return R(-300,0,1800,y+400,T.w)+s+R(-300,y+2,1800,400,T.fl)+R(-300,y,1800,4,T.ed,0,'opacity=".6"')};
const city=(x,y,w,c,seed=3,hi=130,step=54,lit='')=>{const r=rnd(seed*977+7);let d=`M${x} ${y}`,q='',X=x;while(X<x+w){const W=Math.min(step*(.6+r()*.8),x+w-X),H=hi*(.3+r()*.7);d+=`V${(y-H).toFixed(0)}H${(X+W).toFixed(0)}`;if(lit)for(let i=X+8;i<X+W-10;i+=15)for(let j=y-H+12;j<y-12;j+=19)if(r()<.3)q+=`M${i.toFixed(0)} ${j.toFixed(0)}h6v8h-6z`;X+=W}return P(d+`V${y}z`,c)+(q?P(q,lit,'opacity=".75"'):'')};
const stars=(x,y,w,h,k=40,seed=5)=>{const r=rnd(seed*31+11);let s='';for(let i=0;i<k;i++)s+=C((x+r()*w).toFixed(0),(y+r()*h).toFixed(0),(.8+r()*1.8).toFixed(1),'#fff3dc',`opacity="${(.3+r()*.6).toFixed(2)}"`);return s};
const moon=(x,y,r,c='#fff3dc')=>glow(x,y,r*2.6,r*2.6,c,.35)+C(x,y,r,c)+C(x-r*.3,y-r*.15,r*.16,'#000','opacity=".08"')+C(x+r*.25,y+r*.3,r*.22,'#000','opacity=".08"');
const sky=(T,x,y,w,h)=>{const[d,u]=grad(...T.sk);return d+R(x,y,w,h,u)};
const win=(T,x,y,w,h,o={})=>{const i=id(),m=o.m??2;let s=`<defs><clipPath id="${i}"><rect x="${x}" y="${y}" width="${w}" height="${h}"/></clipPath></defs><g clip-path="url(#${i})">`+sky(T,x,y,w,h);
 if(o.stars)s+=stars(x,y,w,h*.6,30,o.seed||4);if(o.moon)s+=moon(x+w*o.moon[0],y+h*o.moon[1],o.moon[2]||26);if(o.sun)s+=C(x+w*o.sun[0],y+h*o.sun[1],o.sun[2]||40,'#ffe3b0');
 if(o.city!==0)s+=city(x,y+h,w,T.c1,o.seed||2,h*.62,60)+city(x,y+h,w,T.c2,(o.seed||2)+4,h*.36,72,o.lit||'');s+=(o.in||'');
 if(o.rain){const r=rnd(9);let d='';for(let k=0;k<70;k++){const a=x+r()*w,b=y+r()*h;d+=`M${a.toFixed(0)} ${b.toFixed(0)}l-5 16`}s+=L(d,'#cfe3f2',2,'opacity=".4"')}
 s+='</g>';for(let k=1;k<=m;k++)s+=R(x+w*k/(m+1)-6,y,12,h,T.w);return s+R(x-8,y-8,w+16,8,T.wd)+R(x-8,y+h,w+16,10,T.wd)};
const sea=(y,c1,c2,h=300)=>{let d='',e='';for(let x=-300;x<1500;x+=60){d+=`q15 -9 30 0t30 0`;e+=`q15 -7 30 0t30 0`}return P(`M-300 ${y}${d}V${y+h}H-300z`,c1)+P(`M-330 ${y+34}${e}q30 0 60 0V${y+h}H-330z`,c2)};
const hills=(y,c,seed=2,h=70)=>{const r=rnd(seed*101+3);let d=`M-300 ${y+400}V${y}`;for(let x=-300;x<1500;x+=150)d+=`q75 ${(-h*(.4+r())).toFixed(0)} 150 ${((r()-.5)*24).toFixed(0)}`;return P(d+`V${y+400}z`,c)};
// ---- the mascot and its light
const devil=(x,y,s,f='#170d1f',e='#ff8a4c',o=1)=>`<g opacity="${o}"><use href="#dv" transform="translate(${x} ${y}) scale(${s})" fill="${f}"/>${e?`<use class="lit" href="#face" transform="translate(${x} ${y}) scale(${s})" fill="${e}"/>`:''}</g>`;
const shadow=(x,y,s,f='#190a20',e='#ff8a4c',b='#1b0c22')=>`<g class="sh"><use href="#dv" transform="translate(${x} ${y+4}) scale(${s*1.055})" fill="${b}" opacity=".45"/>${devil(x,y,s,f,e)}</g>`;
const beam=(x,y,w,a='#ffb067',b='#e2553a',c='#6b2147')=>{const[d,u]=grad(c,b,a);return d+[[1.4,.28],[1.2,.5],[1,1]].map(([k,o])=>P(`M${x} ${y}L${x-w*k} 0h${2*w*k}z`,u,`class="lit" opacity="${o}"`)).join('')};
// ---- things
const desk=(T,y,x=-300,w=1800,h=300,c='#4a2838',e='#ffb067')=>R(x,y,w,h,c)+R(x,y,w,5,e,0,'opacity=".75"');
const mon=(x,y,w,h,s='',f='#0e0714',bg='#f7ecdc')=>G(x,y,1,R(w/2-20,h,40,24,f)+R(w/2-62,h+22,124,9,f)+R(-12,-12,w+24,h+24,f,10)+R(0,0,w,h,bg)+s);
const lap=(x,y,s,q='',bg='#f7ecdc',f='#0e0714')=>G(x,y,s,R(-122,-158,244,154,f,9)+R(-112,-148,224,134,bg)+P('M-150 0h300l-12 13h-276z','#4a3358')+P('M-150 0h300v3h-300z','#cdbbd0','opacity=".5"')+`<g transform="translate(-112 -148)">${q}</g>`);
const ph=(x,y,s,q='',bg='#2f6f73',cl='')=>G(x,y,s,`<g class="${cl}">`+R(-43,-74,86,148,'#0b0510',14)+R(-35,-60,70,120,bg,4)+q+'</g>');
const buzz='M-62-28q-12 28 0 56M-78-40q-18 40 0 80M62-28q12 28 0 56M78-40q18 40 0 80';
const rack=(x,y,w,h,o={})=>{const r=rnd((o.seed||3)*53+1);let s=R(x,y,w,h,o.f||'#0e0714',6);for(let j=y+12;j<y+h-20;j+=26){s+=R(x+10,j,w-20,18,o.u||'#2a1a3a',3);for(let k=0;k<3;k++)s+=C(x+22+k*11,j+9,3,r()<(o.bad||0)?'#ff5b36':r()<.75?'#7fd6cb':'#ffd9a8',r()<.4?'class="lit"':'');s+=R(x+w*.5,j+7,w*.5-20,4,'#000',2,'opacity=".35"')}return s};
const mug=(x,y,s=1,c='#2f6f73')=>G(x,y,s,P('M-27-44h54v44h-54z',c)+L('M27-34q24 0 18 16-4 10-18 8',c,7)+P('M-27-44h54v6h-54z','#fff','opacity=".18"'));
const lamp=(x,y,s=1,c='#ffd9a8',f='#0e0714')=>G(x,y,s,P('M-36-150L30-150 120 0-140 0z',c,'opacity=".12" class="lit"')+L('M40 0V-60L-6-128',f,8)+R(8,-6,64,8,f,4)+P('M-40-128l30-34 34 20-16 30z',f)+C(-24,-122,11,c,'class="lit"'));
const plant=(x,y,s=1,c='#2f6f73')=>G(x,y,s,P('M-26 0l6-44h40l6 44z','#8a4a3a')+P('M0-44q-50-16-52-74 42 8 52 74zM0-44q50-20 48-82-44 14-48 82zM0-44q-12-60 4-104 22 50-4 104z',c));
const chair=(x,y,s=1,c='#3b2250')=>G(x,y,s,P('M-50 0V-120q0-28 30-28h40q30 0 30 28V0z',c)+R(-6,0,12,60,'#0e0714'));
const clock=(x,y,r,h,m,f='#f7ecdc')=>{const a=(v,l)=>`L${(Math.sin(v)*l).toFixed(1)} ${(-Math.cos(v)*l).toFixed(1)}`,H=(h%12+m/60)/12*6.283,M=m/60*6.283;let t='';for(let i=0;i<12;i++){const q=i/12*6.283;t+=`M${(Math.sin(q)*r*.82).toFixed(1)} ${(-Math.cos(q)*r*.82).toFixed(1)}`+a(q,r*.92)}return G(x,y,1,C(0,0,r*1.12,'#0e0714')+C(0,0,r,f)+L(t,'#170d1f',Math.max(2,r/18))+L('M0 0'+a(H,r*.5),'#170d1f',r/9)+L('M0 0'+a(M,r*.76),'#ff5b36',r/13)+C(0,0,r/11,'#170d1f'))};
const door=(x,y,w,h,o={})=>R(x-8,y-8,w+16,h+8,'#0e0714')+(o.open?R(x,y,w,h,o.in||'#ff8a4c')+(o.dv?devil(x+w/2,y+h*.84,w/200,'#170d1f','#ffd9a8'):'')+P(`M${x} ${y}l${-w*.3} ${h*.07}v${h*.93}l${w*.3} 0z`,o.c||'#2f6f73')+P(`M${x} ${y+h}h${w}l${w*.4} 50h${-w*1.7}z`,o.in||'#ff8a4c','opacity=".25"'):R(x,y,w,h,o.c||'#2f6f73')+R(x+w*.14,y+h*.07,w*.72,h*.34,'#000',2,'opacity=".18"')+R(x+w*.14,y+h*.5,w*.72,h*.4,'#000',2,'opacity=".18"')+C(x+w*.88,y+h*.48,w*.05,'#ffd9a8'));
const box=(x,y,s=1,c='#c98a52')=>G(x,y,s,R(-40,-56,80,56,c)+P('M-40-56h80v13h-80z','#000','opacity=".16"')+R(-9,-56,18,56,'#f7ecdc',0,'opacity=".5"'));
const paper=(x,y,s=1,k=5,r=0,h='')=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">`+R(-40,-54,80,108,'#f7ecdc',3)+Array.from({length:k},(_,i)=>R(-28,-36+i*16,i%3===2?34:56,6,'#170d1f',2,'opacity=".55"')).join('')+h+'</g>';
const env=(x,y,s=1,c='#ff5b36')=>G(x,y,s,R(-64,-42,128,84,c,4)+L('M-64-40L0 8l64-48','#f7ecdc',7));
const key=(x,y,s=1,c='#ffd9a8',r=0)=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">`+L('M-14 0H56v18M40 0v14',c,11)+C(-34,0,20,'none',`stroke="${c}" stroke-width="11"`)+'</g>';
const lock=(x,y,s=1,c='#7fd6cb',open=0)=>G(x,y,s,L(open?'M-20-14v-20a20 20 0 0 1 38-8':'M-20-14v-18a20 20 0 0 1 40 0v18',c,10)+R(-34,-16,68,54,c,8)+C(0,8,8,'#170d1f')+R(-3,8,6,16,'#170d1f'));
const shield=(x,y,s=1,c='#7fd6cb',q='')=>G(x,y,s,P('M0-62l52 18q4 72-52 104-56-32-52-104z',c)+P('M0-62v122q-56-32-52-104z','#fff','opacity=".16"')+q);
const tower=(x,y,s=1,c='#0e0714',w='#ff8a4c')=>G(x,y,s,L('M-46 0L0-190 46 0M-34-50H34M-22-98H22M-34-50L22-98M34-50L-22-98M-46 0L34-50M46 0L-34-50',c,6)+C(0,-196,9,w,'class="lit"')+L('M-24-216q-16 20 0 42M24-216q16 20 0 42M-42-228q-28 32 0 66M42-228q28 32 0 66',w,4,'opacity=".7"'));
const house=(x,y,s=1,c='#4a3358',l='#ffd9a8',r='#1f1230')=>G(x,y,s,R(-48,-66,96,66,c)+P('M-62-62L0-116 62-62z',r)+R(-30,-46,24,24,l,0,'class="lit"')+R(8,-44,24,44,r));
const gauge=(x,y,r,v,o={})=>{const a=(-120+240*v)*Math.PI/180,q=k=>[(Math.sin(k)*r*.78).toFixed(1),(-Math.cos(k)*r*.78).toFixed(1)],arc=(f,t,c)=>{const A=(-120+240*f)*Math.PI/180,B=(-120+240*t)*Math.PI/180;return`<path d="M${q(A)}A${r*.78} ${r*.78} 0 ${B-A>Math.PI?1:0} 1 ${q(B)}" fill="none" stroke="${c}" stroke-width="${r*.13}"/>`};return G(x,y,1,C(0,0,r*1.1,'#0e0714')+C(0,0,r,o.f||'#f7ecdc')+arc(0,.6,'#7fd6cb')+arc(.6,.82,'#ffb067')+arc(.82,1,'#ff5b36')+L(`M0 0L${(Math.sin(a)*r*.68).toFixed(1)} ${(-Math.cos(a)*r*.68).toFixed(1)}`,'#170d1f',r*.08)+C(0,0,r*.1,'#170d1f')+(o.t?T_(0,r*.62,o.t,r*.24,'#170d1f','font-weight="700"'):''))};
// a person, waist up. h: hair style
const per=(x,y,s,o={})=>{const k=o.skin||'#d99a7a',h=o.hair||'#3a1d2c',c=o.top||'#2f6f73',d='#000';
 const H={short:P('M-46-8q-8-60 46-62 54 2 46 62-6-28-18-36-34 8-60-2-10 10-14 38z',h),long:P('M-52 52q-14-124 52-124 66 0 52 124-20 2-22-10 8-60-10-78-30 14-60 14-2 40 2 64-2 12-14 10z',h),bun:C(0,-78,22,h)+P('M-46-4q-8-62 46-64 54 2 46 64-6-26-20-36-26-10-52 0-14 10-20 36z',h),curly:[-40,-22,0,22,40].map((q,i)=>C(q,-44-[0,16,22,16,0][i],20,h)).join('')+C(-46,-16,14,h)+C(46,-16,14,h),cap:P('M-48-20q0-46 48-46t48 46z',o.cap||'#c33a2a')+R(-8,-24,68,9,o.cap||'#c33a2a',4),hood:P('M-66 70q-14-146 66-146T66 70z',h)+C(0,0,40,'#120a1a'),bald:'',scarf:P('M-54 70q-14-142 54-142T54 70q-20 10-30-10 26-30 14-74-38-22-76 0-12 44 14 74-10 20-30 10z',h)}[o.h||'short'];
 const back=o.h==='long'||o.h==='scarf'||o.h==='hood'?'':'';return G(x,y,s,back+P('M-104 172q4-106 104-106t104 106z',c)+P('M0 66q-100 0-104 106H-60q4-80 60-106z',d,'opacity=".14"')+(o.h==='hood'?H+devil(0,34,.28,'#120a1a','#ff8a4c'):R(-17,34,34,40,k,8)+P('M-17 50q17 16 34 0v10q-17 14-34 0z',d,'opacity=".18"')+C(0,0,44,k)+H+(o.face===0?'':C(-16,4,4.5,'#170d1f')+C(16,4,4.5,'#170d1f')+L(o.sad?'M-11 24q11-9 22 0':o.o?'M-3 22h6':'M-11 20q11 9 22 0','#170d1f',4))+(o.gl?L('M-28 4a12 12 0 1 0 24 0a12 12 0 1 0-24 0M4 4a12 12 0 1 0 24 0a12 12 0 1 0-24 0M-4 2h8','#170d1f',3.500):'')+(o.hs?L('M-46 2q-4-54 46-54t46 54','#0e0714',7)+R(-54,-6,15,30,'#0e0714',6)+R(39,-6,15,30,'#0e0714',6)+L('M-46 24q4 20 30 16','#0e0714',5):'')))};
const lines=(x,y,w,k,c='#170d1f',g=16,o=.55)=>{const r=rnd(k*7+w);return Array.from({length:k},(_,i)=>R(x,y+i*g,(w*(.45+r()*.55)).toFixed(0),6,c,3,`opacity="${o}"`)).join('')};
window.A={P,R,C,L,G,T:T_,grad,glow,pal,room,city,stars,moon,sky,win,sea,hills,devil,shadow,beam,desk,mon,lap,ph,buzz,rack,mug,lamp,plant,chair,clock,door,box,paper,env,key,lock,shield,tower,house,gauge,per,lines,rnd};
})();
