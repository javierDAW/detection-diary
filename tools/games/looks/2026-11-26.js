// The departures board of a station. Everything is told by the minute.
(()=>{const{r,c,p,at,grid,hit,w}=LK,B='#15171c',F='#262a33';
const flap=(P,C,z,W,H,bg=1)=>{const by={};for(let y=0;y<H;y+=z)for(let x=0;x<W;x+=z){const k=hit(P,x+z/2,y+z/2);if(!k&&!bg)continue;by[C[k]||F]=(by[C[k]||F]||'')+`M${x+1} ${y+1}h${z-2}v${z-2}h${2-z}z`}return Object.entries(by).map(([f,d])=>`<path fill="${f}" d="${d}"/>`).join('')+(z>9?Array.from({length:H/z|0},(_,i)=>`<path d="M0 ${i*z+z/2}H${W}" stroke="#0c0d10" stroke-width="1.4"/>`).join(''):'')};
const C={k:'#0b0c10',m:'#7d8798',g:'#4b8f86',l:'#f2efe6',h:'#f0603a',y:'#ffc83d',s:'#e2a987'};
const line=(s,x,y,h,n,f='#f2efe6')=>[...s.padEnd(n)].map((q,i)=>`<rect x="${x+i*h*.66}" y="${y}" width="${h*.62}" height="${h}" rx="3" fill="${F}"/>`+(q===' '?'':w('poster',q,x+i*h*.66+h*.31,y+h*.83,h*.92,f,'middle'))+`<path d="M${x+i*h*.66} ${y+h/2}h${h*.62}" stroke="#0c0d10" stroke-width="2"/>`).join('');
const S=(P,m,x='')=>`<rect width="1200" height="420" fill="${B}"/>`+flap(P.filter(z=>z[0]!=='t'),C,12,1200,420)+P.filter(z=>z[0]==='t').map(z=>w('poster',String(z[3]),z[1],z[2],z[4]*1.3,'#ffc83d','middle')).join('')+x;
const T=[['18:14','CLOSED',0],['18:16','BREAK-IN',1],['18:19','NEW BOX',1],['18:24','COLLECTED',1],['18:29','COLLECTED',1],['18:31','GONE',1],['09:30','EXPLAIN',0]];
look('2026-11-26',{who:'hat',t:{bg:B,deep:B,ink:'#f2efe6',hot:'#f0603a',pale:'#ffc83d',teal:'#58b3a7',soft:'#a9b1be',line:'#3a404c'},P:(P,a,b)=>flap(P,C,9,a,b,0),S,
cover:`<rect width="600" height="600" fill="${B}"/>`+w('poster','DEPARTURES',30,62,54,'#ffc83d')+T.map(([a,b,h],i)=>line(a,30,92+i*70,58,5,h?'#ffc83d':'#f2efe6')+`<g ${i===3||i===4?'class="a-flick"':''}>${line(b.slice(0,9),236,92+i*70,58,9,h?'#f0603a':'#f2efe6')}</g>`).join(''),
art:[S([...at('person',360,396,1.3,{h:'bun'}),r(500,276,330,120,'m'),...at('box',610,276,.9),...at('person',930,396,1.3,{h:'hat'})]),
 S([r(300,300,600,100,'m'),...at('box',600,300,1.6)]),
 S([...at('server',360,396,1.35),...at('clock',620,390,1.7,{t:[6,16]}),...at('server',890,396,1.35,{hot:2})]),
 S([...at('mic',560,396,1.5),...at('person',800,396,1.4,{h:'bun'})])]})})();
