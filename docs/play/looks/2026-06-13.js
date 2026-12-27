// Two inks that do not coincide, like the old glasses for seeing in relief: the same card in two places.
(()=>{const{r,c,p,l,at,flat,w,mix}=LK,B='#f6f1e6',A='#ff3b4e',U='#12b5c9',lv={k:1,m:.6,g:.42,l:.06,h:.8,y:.3,s:.26};
const pl=f=>Object.fromEntries(Object.entries(lv).map(([k,v])=>[k,mix('#ffffff',f,v)]));
const two=(P,d=7,k='')=>`<g style="mix-blend-mode:multiply" transform="translate(${-d} 0)" ${''}>${flat(P,pl(A))}</g><g style="mix-blend-mode:multiply" transform="translate(${d} ${d*.3})"><g ${k}>${flat(P,pl(U))}</g></g>`;
const S=(P,m,x='')=>`<rect width="1200" height="420" fill="${B}"/><g style="isolation:isolate"><rect width="1200" height="420" fill="${B}"/>`+two([r(0,398,1200,30,'m'),...P.filter(z=>z[0]!=='t')])+x+'</g>'+P.filter(z=>z[0]==='t').map(z=>w('poster',String(z[3]),z[1],z[2],z[4]*1.3,'#2a2440','middle')).join('');
const word=(s,x,y,z,a='middle',d=5)=>`<g style="mix-blend-mode:multiply" transform="translate(${-d} 0)">${w('poster',s,x,y,z,A,a)}</g><g style="mix-blend-mode:multiply" transform="translate(${d} 2)">${w('poster',s,x,y,z,U,a)}</g>`;
look('2026-06-13',{who:'hand',t:{bg:B,deep:B,ink:'#2a2440',hot:'#e02238',pale:'#7a5a1a',teal:'#0b8b9c',soft:'#625c74',line:'#d8cfc0'},P:P=>`<g style="isolation:isolate">${two(P,6)}</g>`,S,
cover:`<rect width="600" height="600" fill="${B}"/><g style="isolation:isolate"><rect width="600" height="600" fill="${B}"/>${two(at('card',300,420,2.45),26,'class="a-drift"')}${word('HERE',120,120,96,'middle')}${word('AND THERE',408,560,84,'middle')}</g>`+w('poster','19:02',576,60,34,'#2a2440','end')+w('poster','19:02',24,584,34,'#2a2440'),
art:[S([...at('person',400,398,1.35,{h:'bun',gl:1}),...at('phone',640,392,1.4,{in:[r(-28,-150,56,24,'h',5),c(0,-90,24,'m')]}),...at('card',850,392,1.1)]),
 S([...at('card',330,330,1.15),...at('phone',520,392,1.2),r(690,50,210,350,'m',10),r(716,80,158,100,'k',6),['t',0,0,'',1],...[0,1,2,3,4,5,6,7,8].map(i=>r(724+i%3*36,204+(i/3|0)*30,28,22,'l',3)),r(730,320,130,18,'k',4),...at('thief',1010,398,.9)].filter(q=>q[0]!=='t')),
 S([...at('monitor',620,394,1.6,{in:[c(-70,-90,12,'m'),c(70,-160,12,'h'),l([-70,-90,0,-150,70,-160],5,'k')]}),...at('person',340,398,1.3,{h:'long'})]),
 S([...at('person',440,398,1.35,{h:'bun',sad:1}),...at('person',740,398,1.35),...at('cup',590,396,1.1)])]})})();
