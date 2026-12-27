// A blackboard. The sum was right; the drawing of the room had a door.
(()=>{const{r,c,p,l,at,wire,w}=LK,B='#23483c',X='#f3f1e6',Y='#ffe07a',R='#ff9d8a';
const col=P=>P.map(q=>{const z=q[0]==='r'?q[5]:q[0]==='l'?q[3]:q[0]==='p'?q[2]:q[q.length-1];return wire([q],z==='h'?R:z==='y'?Y:X,3.6,'none')}).join('');
const ch=(P,n=1)=>`<g filter="url(#ck)">${col(P)}<g opacity=".35" transform="translate(1.5 1)">${col(P)}</g></g>`;
const board=(W,H)=>`<rect width="${W}" height="${H}" fill="${B}"/>`+[[.2,.3,.5],[.7,.6,.6],[.45,.8,.4]].map(([a,b,q])=>`<ellipse cx="${W*a}" cy="${H*b}" rx="${W*q*.5}" ry="${H*q*.35}" fill="#fff" opacity=".035"/>`).join('')+`<path d="M0 0H${W}V${H}H0z" fill="none" stroke="#9c6b3f" stroke-width="22"/>`;
const T=(s,x,y,z,f=X,a='start')=>`<g filter="url(#ck)">${w('neon',s,x,y,z,f,a)}</g>`;
const S=(P,m,x='')=>board(1200,420)+ch(P.filter(z=>z[0]!=='t'))+P.filter(z=>z[0]==='t').map(z=>T(String(z[3]),z[1],z[2],z[4]*1.2,Y,'middle')).join('')+x;
look('2026-07-23',{css:'.a-drift,.a-sway{animation-timing-function:steps(2)!important}.a-draw{animation-timing-function:steps(9)!important}.a-heat{animation-timing-function:steps(3)!important}',who:'ghost',t:{bg:B,deep:B,ink:X,hot:R,pale:Y,teal:'#9fe0d0',soft:'#b9cdbf',line:'#47705f'},P:P=>P.map(q=>{const z=q[0]==='r'?q[5]:q[0]==='l'?q[3]:q[0]==='p'?q[2]:q[q.length-1];return wire([q],z==='h'?R:z==='y'?Y:X,6,B)}).join(''),S,
defs:'<filter id="ck" x="-.05" y="-.05" width="1.1" height="1.1"><feTurbulence baseFrequency=".6" numOctaves="2" result="n"/><feDisplacementMap in="SourceGraphic" in2="n" scale="5"/></filter>',
cover:board(600,600)+T('EXAM',44,86,60,Y)+T('1. Solve everything.',44,134,30)+T('2. Do not stop.',44,172,30)+ch([r(110,220,330,290,'m'),...at('robot',250,508,1.05),l([440,300,440,400],18,'k')],1)+`<path d="M440 306V396" stroke="${B}" stroke-width="16"/>`+ch([l([440,302,500,276,500,376,440,398],4,'h')])+`<g filter="url(#ck)"><path class="a-draw" style="--len:420" d="M320 420Q400 330 470 350T566 250" fill="none" stroke="${R}" stroke-width="5" stroke-dasharray="420"/><path d="M548 252l20-6 0 22" fill="none" stroke="${R}" stroke-width="5"/></g>`+T('10/10',470,86,52,R)+T('(nobody said: stay inside)',300,562,27,Y,'middle'),
art:[S([r(410,70,380,310,'m'),...at('robot',600,378,1.1),...at('person',270,390,1.15,{h:'long'}),...at('person',930,390,1.15)]),
 S([...at('robot',440,390,1.45),r(720,130,150,150,'y'),l([720,130,680,110,680,300,720,280],4,'h')],'',T('?',560,150,90,Y)),
 S([...at('clock',850,370,1.4,{t:[3,40]}),...at('monitor',560,392,1.4),...at('person',290,392,1.2,{h:'bun'})])]})})();
