// Cut with scissors, like the opening titles of an old thriller about a robbery.
(()=>{const{r,c,p,l,at,flat,w,rnd,f1}=LK,O='#e8501f',K='#120c0a',L='#f6ead2',Y='#f3b62b';
const jag=(a,R)=>a.map(v=>f1(v+(R()-.5)*13));
const cut=(P,C,sd=3)=>{const R=rnd(sd);return flat(P.map(q=>q[0]==='r'?p(jag([q[1],q[2],q[1]+q[3],q[2],q[1]+q[3],q[2]+q[4],q[1],q[2]+q[4]],q[3]<24||q[4]<24?()=>.5+(R()-.5)*.35:R),q[5]):q[0]==='c'&&q[3]>14?p(jag(LK.arc(q[1],q[2],q[3],0,324,9),R),q[4]):q[0]==='e'&&q[3]>14?p(jag(LK.arc(0,0,1,0,324,9).map((v,i)=>i%2?q[2]+v*q[4]:q[1]+v*q[3]),R),q[5]):q),C)};
const C={k:K,m:'#8c2a12',g:'#5c1c10',l:L,h:Y,y:Y,s:L};
const S=(P,m,x='',bg=O)=>`<rect width="1200" height="420" fill="${bg}"/><path d="M0 382l210-9 260 12 290-14 240 11 200-8V420H0z" fill="${K}"/>`+x+cut(P.filter(z=>z[0]!=='t'),C)+P.filter(z=>z[0]==='t').map(z=>w('poster',String(z[3]),z[1],z[2],z[4]*1.4,K,'middle')).join('');
const bars=(x,n,W)=>Array.from({length:n},(_,i)=>`<path d="M${x+i*W} 0l${W*.45} 6-8 ${376+i%2*8}-${W*.4}-4z" fill="${K}" opacity=".9"/>`).join('');
look('2026-12-01',{who:'hand',t:{bg:O,deep:'#f0e0c0',ink:K,hot:'#d23c10',pale:'#a06a08',teal:'#8c2a12',soft:'#5c3a2a',line:'#d6bd8f'},film:{bg:L},P:P=>cut(P,{...C,l:'#fffdf6',h:O,m:'#a3341a',s:'#e9a27c'}),S,
cover:`<rect width="600" height="600" fill="${O}"/>`+[[250,K],[212,L],[172,K],[128,O],[86,K],[40,Y]].map(([R,f],i)=>cut([c(330,330,R,f)],{},i+4)).join('')+`<g class="a-drift"><path d="M-20 600L30 470 120 380 200 330 262 262 292 270 276 316 330 268 356 280 330 318 372 300 384 322 346 352 378 350 374 376 320 388 270 436 190 520 150 620z" fill="${K}"/><path d="M20 540l70-90 24 20-66 96z" fill="${L}"/></g>`+w('poster','THE COPIES GO FIRST',580,70,46,K,'end'),
art:[S([...at('book',600,350,1.75),...at('lamp',900,380,1.4)]),
 S([...at('server',420,384,1.3),...at('server',820,384,1.3),...at('thief',620,384,1.3)],'',bars(200,3,60)+bars(900,3,60)),
 S([...at('safe',470,384,1.4),...at('clock',830,370,1.5,{t:[10,41]})],'','',L),
 S([r(240,250,720,20,'k'),...at('box',330,250,.85,{c:'g'}),...at('box',510,250,.85,{c:'g'}),...at('box',690,250,.85,{c:'g'}),...at('safe',860,250,.72)])]})})();
