/* Devil in the Logs film player. Draws a script from docs/films.json as a stepped animation.
   Everything on screen is computed from the current time, so any moment can be redrawn.
   kinds: evil usr adm vic crew pc mac ph srv db cloud web id mail cal crate repo bot ai plc ctl tank wall gate bank wallet disk chip box page fake shop tower doc log shield cert bin key eye clock plant cam coin mem kern app car plane ship hosp
   icons: mail file key cookie pkg cmd data coin ask ok no sms call cert bug imp lock img link drv wave talk
*/
(()=>{
const K='#170d1f',H='#ff5b36',C='#f7ecdc',P='#ffd9a8',T='#7fd6cb',V='#4a3358',L='#cdbbd0',G='#2f6f73',B='#d99a5b',D='#5b2f1c',
esc=s=>String(s).replace(/[&<>"']/g,m=>`&#${m.charCodeAt(0)};`),
r=(x,y,w,h,f,q=3)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${q}" fill="${f}"/>`,
p=(d,f='none',s='',w=3)=>`<path d="${d}" fill="${f}"${s?` stroke="${s}" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round"`:''}/>`,
c=(x,y,q,f)=>`<circle cx="${x}" cy="${y}" r="${q}" fill="${f}"/>`,
GB="#4558a8",dv=(x,y,s,f=GB,e=H)=>window.FI?window.FI(x,y,s,f===GB?H:f,e===H?K:e):`<g transform="translate(${x} ${y}) scale(${s})"><path fill="${f}" d="M0-200c55 0 78 45 78 95 23 15 31 50 31 105h-218c0-55 8-90 31-105 0-50 23-95 78-95z"/><path fill="${K}" d="M0-165c36 0 49 30 49 62s-18 53-49 53-49-21-49-53 13-62 49-62z"/><path fill="${e}" d="M-32-103a11 11 0 1022 0 11 11 0 10-22 0zM10-103a11 11 0 1022 0 11 11 0 10-22 0z"/></g>`,
body=(a,b)=>c(0,-12,12,a)+p('M-23 25a23 22 0 0 1 46 0z',b);
// who and what can appear, centred on 0,0 in about 60x56
const N={
evil:dv(0,27,.27),
usr:body('#d99a7a',G),
adm:body('#a86f52','#7a3b6b')+p('M-13-12a13 13 0 0 1 26 0','none',L)+c(13,-9,4,L),
vic:body('#e8b48f','#3b6ea5'),
crew:`<g opacity=".7">${dv(-15,22,.17)}${dv(15,22,.17)}</g>`+dv(0,28,.21),
pc:r(-30,-24,60,40,V,4)+r(-25,-19,50,30,C,1)+p('M-37 18h74v6h-74z',V),
mac:r(-28,-25,56,38,L,5)+r(-23,-20,46,28,K,2)+p('M-8 13H8v8H-8zM-16 21h32v4h-32z',L),
ph:r(-15,-28,30,56,V,6)+r(-10,-21,20,38,C,2)+c(0,22,2.5,L),
srv:[-26,-7,12].map(y=>r(-25,y,50,15,V)+c(-17,y+7.5,2.5,T)+p(`M-7 ${y+7.5}h23`,'none',L)).join(''),
db:p('M-22-17v34a22 8 0 0 0 44 0v-34z',V)+`<ellipse cy="-17" rx="22" ry="8" fill="${L}"/>`+p('M-22 0a22 8 0 0 0 44 0','none',L),
cloud:p('M-24 20a15 15 0 0 1-1-30 24 24 0 0 1 46-4 17 17 0 0 1 2 34z',G),
web:c(0,0,25,G)+p('M-25 0h50M0-25q-19 25 0 50 19-25 0-50M-21-13h42M-21 13h42','none',T,2.5),
id:r(-27,-20,54,40,C,5)+c(-12,-5,7,V)+p('M-23 13a11 10 0 0 1 22 0z',V)+p('M6-7h14M6 4h14','none',H,4),
mail:r(-27,-19,54,38,C)+p('M-25-16L0 5l25-21','none',H,4),
cal:r(-23,-24,46,48,C,4)+r(-23,-24,46,13,H,4)+p('M-15-3h7v7h-7zM-3-3h7v7h-7zM9-3h7v7H9zM-15 10h7v7h-7zM-3 10h7v7h-7z',L),
crate:r(-24,-19,48,40,B,2)+p('M0-19v40M-24-7h48','none',D,4),
repo:r(-24,-25,48,50,V,4)+p('M-10-14v28M-10 4q18 0 20-12','none',T)+c(-10,-14,5,P)+c(-10,14,5,P)+c(10,-10,5,P),
bot:r(-22,-16,44,36,L,8)+p('M0-16v-9','none',L)+c(0,-26,4,H)+c(-9,0,5,K)+c(9,0,5,K)+p('M-8 12h16','none',K),
ai:p('M0-27L7-7 27 0 7 7 0 27-7 7-27 0-7-7z',P)+c(0,0,5,H),
plc:r(-25,-22,50,44,V)+r(-19,-16,22,14,T,1)+c(13,-9,5,H)+p('M-16 8v8M-6 8v8M4 8v8M14 8v8','none',L,4),
ctl:r(-28,-23,56,46,L,4)+r(-23,-18,46,24,K,1)+p('M-19 0l9-9 8 6 9-10 10 7','none',T)+c(-16,14,4,H)+c(-3,14,4,P)+c(10,14,4,T),
tank:r(-20,-24,40,48,C,6)+r(-16,-4,32,24,'#3fa9f5')+p('M20 10h10','none',L,5),
wall:r(-27,-21,54,42,H)+p('M-27-7h54M-27 7h54M-9-21v14M10-21v14M-18-7v14M0-7v14M18-7v14M-9 7v14M10 7v14','none',K,2.5),
gate:r(-26,-24,52,48,V,4)+p('M-12-1v-5a12 12 0 0 1 24 0v5','none',L,5)+r(-16,-2,32,21,P)+c(0,8,3.5,K),
bank:p('M-27-8L0-25l27 17z',P)+p('M-20-5h7v20h-7zM-3-5h7v20h-7zM13-5h7v20h-7zM-27 17h54v7h-54z',P),
wallet:r(-26,-17,52,36,B,5)+r(6,-5,22,13,D)+c(14,1.5,3,P),
disk:r(-22,-24,44,48,L,5)+c(0,-4,15,V)+c(0,-4,4,L)+p('M8 17h8','none',K),
chip:p('M-25-10h50M-25 0h50M-25 10h50M-10-25v50M0-25v50M10-25v50','none',L)+r(-17,-17,34,34,V)+r(-8,-8,16,16,T,2),
box:p('M-28-20h56v40h-56z',K,T)+p('M-16-20v40M-4-20v40M8-20v40M20-20v40','none',G,2.5),
page:r(-29,-23,58,46,C,4)+r(-29,-23,58,12,V,4)+c(-22,-17,2.5,H)+p('M-19 0h38M-19 11h24','none',L,5),
fake:r(-29,-23,58,46,'#5a1f2c',4)+r(-29,-23,58,12,H,4)+r(-19,-5,38,8,C,1)+r(-19,8,38,8,C,1),
shop:p('M-25-2h50v26h-50z',C)+p('M-25-22h50l4 20h-58z',H)+p('M-14-21l-2 18M0-21v18M14-21l2 18','none',C,4)+r(-7,7,14,17,V,1),
tower:p('M0-14l-14 38M0-14l14 38M-9 10H9','none',L,4)+c(0,-17,5,H)+p('M-13-27a15 15 0 0 0 0 20M13-27a15 15 0 0 1 0 20','none',T),
doc:p('M-18-26h24l13 13v39h-37z',C)+p('M-10-8h20M-10 2h20M-10 12h12','none',V),
log:p('M-24-25h48v50h-48z',K,T,2.5)+p('M-16-14h26M-16-4h32M-16 6h20M-16 16h28','none',T),
shield:p('M0-27l24 9v15c0 15-10 23-24 30-14-7-24-15-24-30v-15z',G)+p('M-9-1l7 8 12-15','none',C,5),
cert:r(-26,-20,52,34,C)+p('M-17-10h34M-17-2h20','none',L)+c(13,9,9,H)+p('M8 16v11l5-4 5 4V16z',H),
bin:p('M-18-13h36l-4 37h-28z',V)+p('M-23-15h46M-7-21H7','none',L,4),
key:`<g fill="none" stroke="${P}" stroke-width="8" stroke-linecap="round"><circle cx="-13" r="10"/><path d="M-3 0h29v9M15 0v8"/></g>`,
eye:p('M-28 0S-15-17 0-17 28 0 28 0 15 17 0 17-28 0-28 0z',C)+c(0,0,9,G)+c(0,0,4,K),
clock:c(0,0,24,C)+p('M0-15V0l10 7','none',H,4),
plant:p('M-28 24V-2l14 9V-2l14 9V-2l12 8v-30h14v48z',V)+p('M-20 16h6M-6 16h6','none',P,4),
cam:r(-26,-14,38,26,L,5)+p('M12-6l15-8v28l-15-8z',L)+c(-9,-1,7,K),
coin:c(0,0,23,P)+c(0,0,17,B)+p('M0-9V9M-6-4q0-5 6-5t6 4-6 5-6 4 6 5 6-5','none',P),
mem:r(-28,-13,56,24,G,2)+p('M-19-6v10M-8-6v10M3-6v10M14-6v10','none',K,6)+p('M-22 11v7M-12 11v7M-2 11v7M8 11v7M18 11v7','none',P),
kern:p('M-27 3L0 19 27 3v7L0 26-27 10z',V)+p('M-27-6L0-22 27-6 0 10z',H),
app:r(-24,-24,48,48,G,11)+p('M-9-10L9 0-9 10z',C),
car:p('M-28 8l6-15q2-6 9-6h22q7 0 9 6l8 15v9h-54z',H)+c(-15,17,7,K)+c(15,17,7,K)+p('M-14-7h26l4 10h-34z',C),
plane:p('M-28 4L-4-2-10-22h7L12-5l12-1q6 4-1 7l-11 2L2 22h-7L-4 5l-17 4z',C),
ship:p('M-28 4h56l-9 18h-38z',H)+r(-14,-14,26,16,C)+r(-4,-24,8,10,V),
hosp:r(-24,-24,48,48,C)+p('M-5-15H5v10h10V5H5v10H-5V5h-10V-5h10z',H)};
// what travels
const I={
mail:r(-18,-13,36,26,H)+p('M-17-10L0 4l17-14','none',K),
file:p('M-12-16H5l9 9v23h-26z',C)+p('M-6-1H8M-6 7H4','none',V,2.5),
key:`<g fill="none" stroke="${P}" stroke-width="5" stroke-linecap="round"><circle cx="-9" r="6"/><path d="M-3 0h18v6M9 0v5"/></g>`,
cookie:p('M-15 3a15 15 0 0 1 21-17 6 6 0 0 0 5 7 6 6 0 0 0 4 10A15 15 0 0 1-15 3z',B)+c(-5,-4,2.7,D)+c(4,5,2.7,D)+c(-6,7,2.3,D),
pkg:r(-14,-11,28,24,B,2)+p('M0-11v24M-14-3h28','none',D),
cmd:p('M-17-13h34v26h-34z',K,P,2)+p('M-10-5l6 5-6 5M0 6h9','none',P),
data:p('M-16-10h11l5 5h16v17h-32z',P),
coin:c(0,0,13,P)+p('M0-6V6','none',D,4),
ask:c(0,0,14,T)+p('M-5-4a5 5 0 1 1 7 4q-2 1-2 4M0 8v.1','none',K,3.2),
ok:c(0,0,14,T)+p('M-6 0l5 5 8-10','none',K,3.5),
no:c(0,0,14,H)+p('M-5-5L5 5M5-5L-5 5','none',K,3.5),
sms:p('M-16-12h32v20H-2l-8 8V8h-6z',T)+p('M-8-3H8','none',K),
call:c(0,0,15,T)+p('M-6-6q0 12 12 12l2-5-5-2-2 2q-3-1-4-4l2-2-2-5z',K),
cert:r(-15,-11,30,20,C,2)+c(8,6,6,H),
bug:`<ellipse rx="10" ry="12" fill="${H}"/>`+p('M-10-6l-7-4M-10 1h-8M-9 7l-6 5M10-6l7-4M10 1h8M9 7l6 5M0-11V11','none',K,2.5),
imp:dv(0,16,.18,H,"#fff"),
lock:r(-12,-3,24,17,P)+p('M-7-3v-5a7 7 0 0 1 14 0v5','none',P,4),
img:r(-16,-12,32,24,C)+p('M-13 9l8-10 6 6 4-4 8 8z',G)+c(7,-5,3,H),
link:`<g fill="none" stroke="${T}" stroke-width="5" stroke-linecap="round"><path d="M-3 4l-4 4a7 7 0 0 1-9-10l5-5a7 7 0 0 1 9 0M3-4l4-4a7 7 0 0 1 9 10l-5 5a7 7 0 0 1-9 0M-5 4L5-4"/></g>`,
drv:p('M0-19v38M-19 0h38M-13-13l26 26M13-13l-26 26','none',L,6)+c(0,0,13,L)+c(0,0,5,K),
wave:p('M-14-8q7 8 0 16M-5-11q10 11 0 22M5-14q13 14 0 28','none',T,3.5),
talk:p('M-17-12h34v20H3l-9 8V8h-11z',P)+p('M-9-5H9M-9 2H4','none',K,2.6)};
// an icon can be an actor, and an actor can travel
const IK=Object.keys(I),NK=Object.keys(N);IK.forEach(k=>N[k]=N[k]||`<g transform="scale(1.6)">${I[k]}</g>`);NK.forEach(k=>I[k]=I[k]||`<g transform="scale(.6)">${N[k]}</g>`);
const hat=`<g transform="translate(0 -20)">${p('M-27 0h54l-9-5-4-15h-28l-4 15z',K,L,1.5)}${p('M-13-7h26v3h-26z',P)}</g>`+p('M-14-10h11v8h-11zM3-10h11v8H3zM-3-7h6','#ffffffaa',K,2.5);
const badge={lock:c(0,0,13,K)+r(-8,-2,16,11,P,2)+p('M-5-2v-3a5 5 0 0 1 10 0v3','none',P),ok:I.ok,x:I.no,alarm:c(0,0,13,P)+p('M0-7V1M0 6v.1','none',K,4),zz:`<text y="5" style="font-size:17px;fill:${L}">zzz</text>`,eye:c(0,0,13,T)+p('M-8 0s3-5 8-5 8 5 8 5-3 5-8 5-8-5-8-5z',K)+c(0,0,2.5,T)};
const css=`.fm{background:#0e0714;border-radius:16px;padding:20px;box-shadow:0 18px 44px #0006;color:#f7ecdc;--z:1;scroll-margin:68px 0 12px}.fm h3{font:900 clamp(28px,4vw,40px)/1 var(--serif,Impact,sans-serif);margin:0 0 6px}.fm svg{display:block;width:100%;height:auto;margin:auto}.fm .sd{margin-top:12px}.fm.w .st0{display:grid;grid-template-columns:var(--pw,1fr) minmax(0,1fr);gap:28px;align-items:center}.fm.w .sd{margin:0;align-self:stretch;display:flex;flex-direction:column;padding-top:8px}.fm.w .ct{margin-top:10px}.fm:not(.w){padding:14px 16px}.fm:not(.w).e .tm{display:none}.fm.k .say,.fm.k .lg,.fm.k .tm{display:none}.fm svg text{text-transform:none;font:16.5px "Atkinson Hyperlegible",system-ui,sans-serif;fill:#f7ecdc;text-anchor:middle;paint-order:stroke;stroke:#0e0714;stroke-width:5px}
.fm .say{font-size:calc(21px*var(--z));line-height:1.42;margin:0}.fm:not(.w) .say{font-size:calc(19px*var(--z))}.fm .tm{border:0;margin:12px 0 0;background:#000;border-radius:8px;padding:12px 14px;font:calc(14px*max(var(--z),.9))/1.55 "JetBrains Mono",ui-monospace,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere;color:#cdbbd0}.fm .tm b{color:#ff8a6b;font-weight:400}.fm .lg{background:#16262b;border-radius:8px;padding:10px 14px;font-size:calc(16px*max(var(--z),.9));line-height:1.45;margin-top:14px;transition:opacity .3s}.fm .lg.old{opacity:.5}.fm .lg b{color:#7fd6cb;display:block}
.fm .ct{display:flex;gap:7px;align-items:center;flex-wrap:wrap}.fm button{font:inherit;font-size:17px;background:none;color:inherit;border:1px solid #cdbbd0;border-radius:8px;min-height:44px;padding:0 14px;cursor:pointer}.fm button:hover{background:#261733}.fm .ct span{display:flex;gap:4px;flex:1 1 130px}.fm .ct i{flex:1;height:5px;border-radius:3px;background:#4a3358;overflow:hidden}.fm .ct i b{display:block;height:100%;background:#ff5b36;width:0}
.fm .qz{background:#ffd9a8;color:#170d1f;border-radius:10px;padding:16px 18px;font-size:calc(17px*var(--z))}.fm .qz p{margin:0 0 10px;font-size:calc(19px*var(--z));line-height:1.4;font-weight:700}.fm .qz button+p{font-weight:400;margin:14px 0 6px}.fm .qz button{font-size:inherit;display:block;width:100%;text-align:left;border-color:#170d1f;margin-top:7px;padding:9px 14px;line-height:1.35}.fm .qz button:hover:not(:disabled){background:#f7ecdc}.fm .qz .r{background:#170d1f;color:#f7ecdc}.fm .qz button:disabled:not(.r){opacity:.5;cursor:default}.fm .qz [data-go]{width:auto;background:#ff5b36;border:0;font-weight:700}.fm .tell{background:#1c3138;border-radius:10px;padding:12px 16px;margin-top:14px;font-size:calc(17px*var(--z));line-height:1.45}.fm .tell b{color:#7fd6cb}.fm [hidden]{display:none!important}`;
const wrap=s=>{const o=[''];for(const w of String(s).split(' ')){const l=o[o.length-1];if(l&&(l+' '+w).length>11)o.push(w);else o[o.length-1]=l?l+' '+w:w}return o};
const cl=x=>Math.max(0,Math.min(1,x)),ez=x=>x*x*(3-2*x),pop=q=>q*(1+.35*Math.sin(cl(q)*Math.PI));
// width of a text, so that a long label is made smaller and a moving one stays inside the picture
const cv=document.createElement('canvas').getContext('2d'),W0={},tw=(t,z)=>{cv.font='16px "Atkinson Hyperlegible",Arial,sans-serif';return(W0[t]??=cv.measureText(t).width)*z/16};document.fonts?.ready.then(()=>{for(const k in W0)delete W0[k]});
// R=[first,last,title] plays only some steps, without the question and the clue. The marks of the steps before them are already there.
window.ddFilm=(el,F,R)=>{
 const pre=R?F.s.slice(0,R[0]-1).flatMap(s=>s.o):[];if(R)F={...F,t:R[2]||F.t,e:'',s:F.s.slice(R[0]-1,R[1]).map(s=>({c:s.c,o:s.o}))};
 if(!document.getElementById('fmcss')){const s=document.createElement('style');s.id='fmcss';s.textContent=css;document.head.append(s)}
 const n=F.s.length,calm=matchMedia('(prefers-reduced-motion:reduce)').matches,has=z=>F.s.some(s=>s.o.some(o=>o[0]===z)),hasT=has('$'),hasL=has('='),hasN=has('n');
 el.className='fm';el.innerHTML=`<h3>${esc(F.t)}</h3><div class="st0"><div class="vw"><svg role="img" aria-label="${esc(F.s.map(s=>s.c).join(' '))}"></svg><div class="ct"><button class="pl"></button><button class="bk">Back</button><button class="nx">Next</button><span>${F.s.map(()=>'<i><b></b></i>').join('')}</span></div></div><div class="sd"><p class="say" aria-live="polite"></p><div class="qz" hidden></div>${hasL?'<div class="lg" hidden><b>What the defender sees</b><span></span></div>':''}${hasT?'<pre class="tm" hidden></pre>':''}<div class="tell" hidden><b>The clue.</b> ${esc(F.e)}</div></div></div>`;
 const Q=s=>el.querySelector(s),svg=Q('svg'),pl=Q('.pl'),qz=Q('.qz'),bars=el.querySelectorAll('.ct i b');
 // positions and timing: the actions of a step run one after another
 const X=g=>[52+(g[0]-1)*94,54+(g[1]-1)*112],all=[...F.a.map(a=>[a[4],a[2]]),...pre.filter(o=>o[0]==='+').map(o=>[o[5],o[3]]),...F.s.flatMap(s=>s.o.filter(o=>o[0]==='+').map(o=>[o[5],o[3]]))],ym=Math.max(...all.map(a=>a[0]));
 const deep=(Math.max(...all.filter(a=>a[0]===ym).map(a=>wrap(a[1]).length))-1)*16,W=480,HH=54+(ym-1)*112+56+deep+(hasN?26:0);svg.setAttribute('viewBox',`0 0 ${W} ${HH}`);
 const U={'>':1,'&':0,s:.35,'+':.45,l:.35,$:.7,'=':.4,n:.9,c:0};
 const TL=F.s.map(s=>{let t=0;const o=s.o.map(q=>{if(q[0]==='&')return{q,a:t-1,b:t};const a=t,u=U[q[0]];t+=u;return{q,a,b:a+Math.max(u,.35)}});const d=Math.max(4.4,s.c.split(' ').length*.33+1.4,t*1.15+1.2),k=(d-1)/Math.max(t,(d-1)/1.35);return{o:o.map(x=>({q:x.q,a:.25+x.a*k,b:.25+x.b*k})),d}});
 let i=0,t=calm?1e3:0,on=!calm,seen=false,last=0,ans={},wait=false,ci=-1;
 const state=()=>{const A={},tm=[],mv=[],act=[];let lg='',lj=0,num=null;F.a.forEach(a=>A[a[0]]={k:a[1],l:a[2],g:[a[3],a[4]],s:{},b:1});
  pre.forEach(q=>{if(q[0]==='s')A[q[1]].s[q[2]]=q[3]?1:0;else if(q[0]==='+')A[q[1]]={k:q[2],l:q[3],g:[q[4],q[5]],s:{},b:1};else if(q[0]==='l')A[q[1]].l=q[2]});
  for(let j=0;j<=i;j++)for(const{q,a,b}of TL[j].o){const x=j<i?1:cl((t-a)/(b-a));if(x<=0)continue;const z=q[0],now=j===i;
   if(z==='>'||z==='&'){if(now){act.push(q[1],q[2]);if(t<b+.35)mv.push([q,x,cl((t-b)/.35)])}}
   else if(z==='s'){A[q[1]].s[q[2]]=q[3]?x:0;if(now)act.push(q[1])}
   else if(z==='+'){A[q[1]]={k:q[2],l:q[3],g:[q[4],q[5]],s:{},b:x};if(now)act.push(q[1])}
   else if(z==='l'){if(x>=.5)A[q[1]].l=q[2];if(now)act.push(q[1])}
   else if(z==='c')tm.length=0;
   else if(z==='$')tm.push([q[1].slice(0,Math.ceil(q[1].length*cl(x*1.4))),q[2]]);
   else if(z==='='){lg=q[1];lj=j}else if(z==='n'&&now)num=[Math.round(q[1]*ez(x)),q[2]]}
  return{A,tm,lg,lj,mv,num,act}};
 const paint=()=>{const S=state(),A=S.A,ac=[...new Set(S.act)].filter(k=>A[k]),xy=k=>X(A[k].g);let h='';
  if(ac.length){const m=ac.map(xy),x0=Math.min(...m.map(a=>a[0]))-50,x1=Math.max(...m.map(a=>a[0]))+50,y0=Math.min(...m.map(a=>a[1]))-46,y1=Math.max(...m.map(a=>a[1]))+58;h+=`<rect x="${x0}" y="${y0}" width="${x1-x0}" height="${y1-y0}" rx="26" fill="#1d1029"/>`}
  const seenL=new Set();F.s.slice(0,i+1).forEach(s=>s.o.forEach(o=>{if((o[0]==='>'||o[0]==='&')&&A[o[1]]&&A[o[2]]){const k=[o[1],o[2]].sort().join();if(!seenL.has(k)){seenL.add(k);h+=`<path d="M${xy(o[1])}L${xy(o[2])}" stroke="#5d4470" stroke-width="3" stroke-dasharray="1 9" stroke-linecap="round"/>`}}}));
  for(const k in A){const a=A[k],[x,y]=xy(k),s=a.s,f=ac.includes(k),o=s.hide?1-.82*s.hide:s.off?1-.62*s.off:1,sh=s.evil>0&&s.evil<1?Math.sin(s.evil*30)*3:0,q=(t*.8)%1;
   h+=`<g transform="translate(${x+sh} ${y}) scale(${pop(a.b)})" opacity="${o}">${s.evil?`<circle r="38" fill="#c33a2a" opacity="${.4*s.evil}"/>`:''}${s.alarm?`<circle r="${34+10*q}" fill="none" stroke="${P}" stroke-width="3" opacity="${s.alarm*(1-q)}"/>`:''}<g transform="scale(${f?1.08:1})">${window.FN?.[a.k]?'\u0001'+a.k+'\u0001':N[a.k]}</g>${s.mask?`<g opacity="${s.mask}">${hat}</g>`:''}${s.evil?`<g transform="translate(25 -18) scale(${pop(s.evil)})">${dv(0,12,.14,H,"#fff")}</g>`:''}${Object.keys(badge).filter(z=>s[z]).map((z,m)=>`<g transform="translate(${-25+m*24} -20) scale(${pop(s[z])*.9})">${badge[z]}</g>`).join('')}`+wrap(a.l).map((w,m)=>`<text y="${44+m*16}"${tw(w,15)>90?` style="font-size:${(15*90/tw(w,15)).toFixed(1)}px"`:''}>${esc(w)}</text>`).join('')+'</g>'}
  for(const[q,x,out]of S.mv){const a=xy(q[1]),b=xy(q[2]),u=ez(x),up=q[1]===q[2]?-34:Math.abs(a[1]-b[1])<9?-24:0,z=out?1-out:cl(x*7);h+=`<g transform="translate(${a[0]+(b[0]-a[0])*u} ${a[1]+(b[1]-a[1])*u+Math.sin(u*Math.PI)*up}) scale(${z*1.08})">${window.FN?.['i:'+q[3]]?'\u0001i:'+q[3]+'\u0001':I[q[3]]}${q[4]?`<text x="${(px=>{const m=tw(q[4],14.5)*.54+4;return(Math.max(m,Math.min(W-m,px))-px).toFixed(1)})(a[0]+(b[0]-a[0])*u)}" y="31" style="font-size:14.5px;fill:${P};paint-order:stroke;stroke:#0e0714;stroke-width:5px;stroke-linejoin:round">${esc(q[4])}</text>`:''}</g>`}
  if(S.num)h+=`<text x="${W/2}" y="${HH-7}" style="font-size:${Math.min(19,19*(W-12)/(tw(S.num[0].toLocaleString('en-GB')+' '+S.num[1],19)*1.08)).toFixed(1)}px;fill:${P};font-weight:700">${S.num[0].toLocaleString('en-GB')} ${esc(S.num[1])}</text>`;
  svg.innerHTML=window.FT?window.FT(h):h;
  if(hasT)Q('.tm').hidden=!S.tm.length,Q('.tm').innerHTML=S.tm.slice(el.classList.contains('w')?-4:-2).map(l=>l[1]?`<b>${esc(l[0])}</b>`:esc(l[0])).join('\n');
  if(hasL){const g=Q('.lg');g.hidden=!S.lg;g.classList.toggle('old',S.lj<i);g.lastChild.textContent=S.lg}
  bars.forEach((b,j)=>b.style.width=(j<i?100:j>i?0:cl(t/TL[i].d)*100)+'%');
  if(ci!==i){ci=i;Q('.say').textContent=F.s[i].c}
  Q('.tell').hidden=!F.e||!(i===n-1&&t>=TL[i].d-.6);el.classList.toggle('e',!Q('.tell').hidden)};
 const end=()=>i===n-1&&t>=TL[i].d,lab=()=>{pl.textContent=on?'Pause':end()?'Replay':'Play';pl.disabled=wait};
 const ask=()=>{const q=F.s[i].q;if(!q||ans[i])return false;wait=true;on=false;el.classList.add('k');qz.hidden=false;qz.innerHTML=`<p>${esc(q.q)}</p>${q.o.map((o,j)=>`<button data-o="${j}">${esc(o)}</button>`).join('')}`;lab();return true};
 const run=w=>{if(!on||!seen||!el.isConnected)return;t+=Math.min(.1,(w-last)/1000);last=w;if(t>=TL[i].d){t=TL[i].d;paint();if(ask())return;if(i<n-1){i++;t=0}else{on=false;lab();return}}paint();requestAnimationFrame(run)};
 const go=()=>{last=performance.now();requestAnimationFrame(run)},shut=()=>{if(wait)ans[i]=1;wait=false;qz.hidden=true;el.classList.remove('k')};
 const jump=j=>{on=false;shut();i=Math.max(0,Math.min(n-1,j));t=TL[i].d;paint();if(!ask())lab()};
 qz.onclick=e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.go){shut();if(i<n-1){i++;t=0}on=true;seen=true;paint();lab();go();return}const q=F.s[i].q,j=+b.dataset.o;ans[i]=1;qz.querySelectorAll('button').forEach((x,m)=>{x.disabled=true;if(m===q.k)x.className='r'});qz.insertAdjacentHTML('beforeend',`<p>${j===q.k?'Right. ':'Not quite. '}${esc(q.w)}</p><button data-go="1">Go on</button>`)};
 // the whole film has to be seen at once, at any size of window and any zoom: words shrink a little, and the picture takes what is left
 const fit=()=>{const w=el.clientWidth;if(!w)return;const cs=getComputedStyle(el),wide=w>=720,sd=Q('.sd'),vh=document.documentElement.clientHeight,keep=[i,t];
  el.classList.toggle('w',wide);const box=vh-68-14-parseFloat(cs.paddingTop)*2-Q('h3').offsetHeight-16,ct=Q('.ct').offsetHeight+10,qh=qz.innerHTML,qk=wait;
  if(wide)el.style.setProperty('--pw',Math.max(340,Math.min(w*.52,Math.min(box-ct,600)*W/HH))+'px');
  const need=()=>{let m=0;for(i=0;i<n;i++){t=TL[i].d;el.classList.remove('k');qz.hidden=true;paint();m=Math.max(m,sd.scrollHeight);
   const q=F.s[i].q;if(q){el.classList.add('k');qz.hidden=false;qz.innerHTML=`<p>${esc(q.q)}</p>${q.o.map(o=>`<button>${esc(o)}</button>`).join('')}`+(wide?`<p>${esc('Not quite. '+q.w)}</p><button data-go="1">Go on</button>`:'');m=Math.max(m,sd.scrollHeight)}}return m};
  sd.style.minHeight='';svg.style.maxHeight='';let z=1,m;for(;;){el.style.setProperty('--z',z);m=need();if(z<=(wide?.76:.86)||m<=(wide?box:box-ct-12-Math.min(230,w*.55)))break;z=+(z-.06).toFixed(2)}
  svg.style.maxHeight=Math.max(wide?170:200,wide?Math.min(box-ct,600):box-ct-12-m)+'px';sd.style.minHeight=m+'px';
  [i,t]=keep;qz.innerHTML=qh;qz.hidden=!qk;el.classList.toggle('k',qk);ci=-1;paint()};
 let fw=0,ft;const refit=()=>{clearTimeout(ft);ft=setTimeout(fit,60)};
 new ResizeObserver(()=>{const w=el.clientWidth;if(w!==fw){fw=w;fit()}}).observe(el);addEventListener('resize',refit);document.fonts?.ready.then(refit);
 const show=()=>{const b=el.getBoundingClientRect();if(b.top<60||b.bottom>innerHeight)el.scrollIntoView({block:b.height>innerHeight-80?'start':'nearest',behavior:calm?'auto':'smooth'})};
 pl.onclick=()=>{if(!on)show();if(on)on=false;else{if(end()){i=0;t=0;ans={}}on=true;seen=true;go()}lab()};
 Q('.nx').onclick=()=>{show();const full=t>=TL[i].d-.05;jump(full?(i===n-1?0:i+1):i)};Q('.bk').onclick=()=>{show();jump(i-1)};
 new IntersectionObserver(x=>{const e=x[x.length-1],k=e.intersectionRatio,full=Math.min(.9,.85*innerHeight/(e.boundingClientRect.height||1));if(k>=full&&!seen){seen=true;if(on)go()}else if(k<.3)seen=false},{threshold:[0,.1,.3,.4,.5,.6,.7,.8,.9,1]}).observe(el);
 paint();lab();
 return{n,at:(j,x)=>{on=false;i=j;t=TL[j].d*x;paint()}};
};
window.ddFilmKit={N,I};
})();
