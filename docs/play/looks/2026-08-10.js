// Neon on wet brick. Every sign invites you to come in, and one of them is not of the hotel.
(()=>{const{r,c,p,l,at,wire,w,arc}=LK,B='#150d24',P1='#ff4fa0',C1='#4fe3ff',Y='#ffd35c';
const col=q=>{const z=q[0]==='r'?q[5]:q[0]==='l'?q[3]:q[0]==='p'?q[2]:q[q.length-1];return z==='h'?P1:z==='y'?Y:z==='s'?'#ffb3d2':C1};
const glow=(P,n=4)=>P.filter(q=>q[0]!=='t').map(q=>{const f=col(q);return`<g opacity=".28">${wire([q],f,n*3.4)}</g>`+wire([q],f,n,'#1c1230')+wire([q],'#fff',n*.3).replace(/fill="transparent"/g,'fill="none"')}).join('');
const tube=(d,f,n=9,k='')=>`<g ${k}><path d="${d}" fill="none" stroke="${f}" stroke-width="${n*3}" opacity=".25" stroke-linecap="round" stroke-linejoin="round"/><path d="${d}" fill="none" stroke="${f}" stroke-width="${n}" stroke-linecap="round" stroke-linejoin="round"/><path d="${d}" fill="none" stroke="#fff" stroke-width="${n*.35}" stroke-linecap="round" stroke-linejoin="round"/></g>`;
const word=(s,x,y,z,f,k='')=>`<g ${k}><g stroke="${f}" stroke-width="60" opacity=".25" stroke-linejoin="round">${w('neon',s,x,y,z,f,'middle')}</g>${w('neon',s,x,y,z,'#fff','middle',` stroke="${f}" stroke-width="22"`)}</g>`;
const S=(P,m,x='')=>`<rect width="1200" height="420" fill="url(#bk)"/><rect width="1200" height="420" fill="url(#ng)"/>`+glow(P)+P.filter(z=>z[0]==='t').map(z=>word(String(z[3]),z[1],z[2],z[4],Y)).join('')+x;
look('2026-08-10',{who:'eye',t:{bg:B,deep:B,ink:'#f6ecff',hot:P1,pale:Y,teal:C1,soft:'#b9a8d6',line:'#46306a'},film:{bg:'url(#bk)'},P:P=>glow(P,7),S,
defs:`<pattern id="bk" width="80" height="40" patternUnits="userSpaceOnUse"><path fill="${B}" d="M0 0h80v40H0z"/><path fill="#22153a" d="M2 2h76v16H2zM-38 22h76v16h-76zM42 22h76v16H42z"/></pattern><radialGradient id="ng" cy=".45"><stop offset="0" stop-color="${P1}" stop-opacity=".28"/><stop offset="1" stop-color="#0a0614" stop-opacity=".75"/></radialGradient>`,
cover:`<rect width="600" height="600" fill="url(#bk)"/><rect width="600" height="600" fill="url(#ng)"/>`+tube('M60 60H540V540H60z',C1,6)+word('Hotel',300,230,150,P1)+tube('M200 330Q300 236 400 330M236 370Q300 310 364 370M270 408Q300 382 330 408',C1,10,'class="a-flick"')+tube('M299 440h2',C1,18)+word('free',160,400,64,Y)+word('wifi',442,400,64,Y,'class="a-flick"')+word('come in',300,512,60,P1),
art:[S([l([230,250,230,390],8,'m'),r(236,300,400,60,'m',14),r(256,268,110,38,'l',14),l([236,390,650,390],8,'m'),...at('laptop',500,300,.95),...at('lamp',760,388,1.3),...at('pane',960,300,.9)]),
 S([...at('person',360,396,1.35,{h:'long',sad:1}),...at('phone',600,350,1.2),...at('person',840,396,1.35,{hs:1})]),
 S([...at('laptop',520,390,1.7),...at('bag',850,390,1.2,{c:'h'})]),
 S([...at('person',390,396,1.35,{h:'long'}),...at('key',610,290,1.4),...at('person',830,396,1.35)])]})})();
