// Film noir. No virus, no trace: only a voice on the telephone and a man with a badge.
(()=>{const{r,c,p,l,e,at,flat,w}=LK,Y='#e9c23a',I='#d9d4c7',K='#0b0b0b';
const C={k:K,m:K,g:'#1c1c1c',l:I,h:Y,y:Y,s:K};
const blinds=(x,W,H)=>`<path d="M${x+110} 0H${x+W+110}L${x+W} ${H}H${x}z" fill="${I}"/>`+Array.from({length:H/38|0},(_,i)=>`<path d="M${x-40} ${i*44-30}L${x+W+140} ${i*44+20}v19L${x-40} ${i*44+9}z" fill="${K}"/>`).join('');
// each figure is a silhouette with a thin edge of light
const rim=P=>flat(P.map(q=>q[0]==='l'?[...q.slice(0,3),I]:[...q.slice(0,-1),I]).map((q,i)=>P[i][0]==='r'?['r',...P[i].slice(1,5),I,P[i][6]]:q),{},' transform="translate(5 -2)"');
const S=(P,m,x=430)=>`<rect width="1200" height="420" fill="${K}"/>`+blinds(x,330,372)+`<rect y="372" width="1200" height="48" fill="${K}"/><rect y="371" width="1200" height="2" fill="${I}" opacity=".5"/>`+P.map(q=>q[0]==='t'?w('poster',String(q[3]),q[1],q[2],q[4]*1.3,Y,'middle'):rim([q])+flat([q],C)).join('');
const man='M210 600q0-120 90-150l34-18q-16-24-16-54l-14-6 10-26q-60-6-86-20 40-10 66-14l14-62q50-26 104 0l16 60q34 4 72 18-26 12-62 18 4 60-32 90l30 20q92 30 96 144z';
look('2026-10-20',{who:'hat',t:{bg:K,deep:'#101010',ink:'#efeadd',hot:Y,pale:Y,teal:'#a8a498',soft:'#bdb8aa',line:'#3a3a3a'},S,P:P=>P.map(q=>rim([q])+flat([q],C)).join(''),
cover:`<rect width="600" height="600" fill="${K}"/><path d="M250 0H600V600H120z" fill="${I}"/>`+Array.from({length:15},(_,i)=>`<path d="M-20 ${i*46-60}L620 ${i*46+30}v21L-20 ${i*46-39}z" fill="${K}"/>`).join('')+`<path d="M600 600V430H0V600z" fill="${K}"/><path d="${man}" fill="#e9e4d6" transform="translate(7 -3)"/><path d="${man}" fill="${K}"/><path d="M318 304q48 12 108-2l4 14q-56 14-112 2z" fill="${Y}"/><path d="M340 420L356 476M414 420L390 478" stroke="${Y}" stroke-width="4"/><g class="a-sway"><g transform="translate(372 505) rotate(6)"><path fill="${Y}" d="M-46-30h92v64h-92z"/><path d="M-34-18h26v34h-26zM2-16h34v6H2zM2-2h34v6H2zM2 12h22v6H2z"/></g></g>`+w('poster','VISITOR',30,565,50,Y),
art:[S([...at('paper',560,372,1.5,{hot:2}),...at('lamp',860,372,1.4),...at([r(-60,-40,120,40,'k',14),p([-90,-66,-70,-84,70,-84,90,-66,66,-56,-66,-56],'k'),c(0,-22,16,'h')],340,372,1.3)]),
 S([...at('person',500,372,1.3,{h:'long',face:0}),...at([l([0,0,30,40,60,30,90,80,150,90],6,'h'),r(-20,-70,40,70,'h',16)],600,220,1),...at('thief',900,372,1.35)],'',620),
 S([...at('monitor',600,372,1.4,{in:[]}),...at('folder',540,205,.42),...at('folder',610,175,.42),...at('folder',680,145,.42)],'',250),
 S([...at('door',640,372,1.35,{open:1,in:'l'}),...at('person',650,372,1.08,{h:'hat',face:0}),...at('bag',760,372,.6,{}),...at('person',300,372,1.15,{h:'bun',face:0})],'',900),
 S([...at('door',600,372,1.4),...at('env',600,376,1)],'',760)]})})();
