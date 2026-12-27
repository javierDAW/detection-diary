// The seventies: warm stripes, a television set and a remote control for everybody.
(()=>{const{r,c,p,l,at,flat,w}=LK,B='#f4e3bf',K='#4a2412',S4=['#7a3413','#c4501b','#ea8a1f','#f3bd3c'];
const C={k:K,m:'#c4501b',g:'#2f7a72',l:'#fff5dc',h:'#ea8a1f',y:'#f3bd3c',s:'#eab387'};
const band=d=>S4.map((f,i)=>`<path d="${d}" fill="none" stroke="${f}" stroke-width="22" transform="translate(0 ${i*22})"/>`).join('');
const S=(P,m,x='')=>`<rect width="1200" height="420" fill="${B}"/>`+band('M-20 120H180Q330 120 330 250T480 340H1220')+x+P.map(z=>z[0]==='t'?w('round',String(z[3]),z[1],z[2],z[4]*1.2,K,'middle'):flat([z],C)).join('');
const rem=(f='k')=>[r(-34,-190,68,190,f,22),c(0,-162,13,'h'),...[0,1,2,3,4,5,6,7,8].map(i=>r(-22+i%3*17,-134+(i/3|0)*22,11,13,'l',3)),c(0,-40,19,'y'),c(0,-40,9,f)];
const tv=(o)=>[l([-30,-190,-70,-250],6,'k'),l([30,-190,70,-250],6,'k'),r(-140,-196,280,180,'m',28),r(-122,-180,200,148,'k',34),r(-112,-170,180,128,'l',28),c(108,-150,14,'y'),c(108,-108,14,'y'),r(-100,-18,20,22,'k'),r(80,-18,20,22,'k'),...(o||[])];
look('2026-11-17',{who:'hand',t:{bg:B,deep:B,ink:K,hot:'#c4501b',pale:'#9a6408',teal:'#2f7a72',soft:'#80553a',line:'#dcc08a'},P:P=>flat(P,C),S,
cover:`<rect width="600" height="600" fill="${B}"/>`+band('M-20 60H120Q300 60 300 240T480 440H620')+flat(at(tv(at('phone',-22,-44,.62,{in:[]})),250,480,1.5),C)+`<g class="a-sway">${flat(at(rem(),470,560,1.35),C)}</g><g transform="rotate(-24 120 560)">${flat(at(rem('g'),120,590,1.05),C)}</g>`,
art:[S([...at('tower',600,390,1.45),...at('house',300,390,.95),...at('house',430,390,.7),...at('house',780,390,.7),...at('house',910,390,.95)]),
 S([...at('laptop',600,392,1.9,{in:[...at(rem('g'),-42,-32,.46),...at(rem('g'),42,-32,.46)]})]),
 S([...at('door',420,392,1.45),...at(rem(),790,330,1.25)],'',`<path d="M790 0V95" stroke="${K}" stroke-width="5"/>`)]})})();
