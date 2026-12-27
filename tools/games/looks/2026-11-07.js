// A thermal camera. The freezer says that everything is fine; the heat says something else.
(()=>{const{r,c,p,at,flat,w,t}=LK;
const g=n=>`rgb(${n},${n},${n})`,C={k:g(20),m:g(62),g:g(44),l:g(120),h:g(215),y:g(245),s:g(232)};
const cross=(x,y,v,q='')=>`<g class="a-blink"><path d="M${x-20} ${y}h40M${x} ${y-20}v40" stroke="#fff" stroke-width="3"/></g>${w('poster',v,x+28,y+10,30,'#fff')}`;
const ui=(a,b,W,H)=>w('poster',a,24,44,26,'#fff')+w('poster',b,24,H-24,24,'#fff')+Array.from({length:H/4|0},(_,i)=>`<rect y="${i*4}" width="${W}" height="1" opacity=".16"/>`).join('');
const S=(P,m,x='')=>`<g filter="url(#th)"><rect x="-40" y="-40" width="1280" height="500" fill="${g(26)}"/>${flat([r(-40,372,1300,90,'g'),...P.filter(q=>q[0]!=='t')],C)}</g>`+LK.texts(P,{k:'#fff'})+ui('CAMERA 2','LIVE',1200,420)+x;
const bags=(x,y,s,h)=>h.flatMap((v,i)=>[r(x+i*58*s+17*s,y-96*s,8*s,16*s,g(v)),r(x+i*58*s,y-82*s,42*s,82*s,g(v),10*s)]);
const shelf=(x,y,h)=>[r(x-14,y+4,250,7,'l'),...bags(x,y,1,h)];
let G=`<rect width="600" height="600" fill="${g(28)}"/>`+flat([r(90,40,420,520,g(43)),...[0,1,2].flatMap(j=>[r(110,190+j*165,380,8,g(74)),...[0,1,2,3].flatMap(i=>{const h=[50,60,55,70,75,110,150,120,90,170,250,190][j*4+i];return[r(156+i*92,56+j*165,10,18,g(h)),r(128+i*92,70+j*165,66,96,g(h),14)]})]),c(455,585,60,g(220)),p([600,330,540,336,514,370,454,400,440,424,460,434,494,432,600,452],g(232))],C);
look('2026-11-07',{who:'hand',t:{bg:'#0b0626',deep:'#12083a',ink:'#fff3c4',hot:'#ff7a1a',pale:'#ffd23c',teal:'#9a4be0',soft:'#d9b8e8',line:'#4a1f80'},
P:P=>flat(P,{k:'#2a0f6a',m:'#7a1590',g:'#4a1080',l:'#d8335a',h:'#fb8c14',y:'#ffdc33',s:'#ffb020'}),
defs:'<filter id="th" x="-.05" y="-.05" width="1.1" height="1.1" color-interpolation-filters="sRGB"><feGaussianBlur stdDeviation="8"/><feComponentTransfer><feFuncR type="table" tableValues="0.04 0.16 0.48 0.85 0.98 1 1"/><feFuncG type="table" tableValues="0.02 0.03 0.05 0.2 0.55 0.86 1"/><feFuncB type="table" tableValues="0.2 0.5 0.6 0.35 0.08 0.2 0.85"/></feComponentTransfer></filter>',S,
cover:`<g filter="url(#th)">${G}</g>`+cross(355,420,'9.4')+cross(160,110,'-28')+ui('FREEZER 2','SET POINT -30   STATUS OK',600,600),
art:[S([...shelf(290,190,[52,58,50,62]),...shelf(290,350,[60,72,66,80]),...at('person',760,372,1.15,{h:'bun'})],'',cross(400,300,'-27.6')+cross(760,180,'33.9')),
 S([...at('gauge',600,372,1.75,{v:.95}),...at([r(-20,-40,260,60,'s',30),r(200,-60,200,100,'h',20)],690,250,1)],'',cross(600,216,'SET -5')),
 S([...bags(250,300,1.7,[70,96,120]),...bags(640,300,1.7,[160,205,250])],'',cross(480,250,'-14')+cross(860,250,'8.8'))]})})();
