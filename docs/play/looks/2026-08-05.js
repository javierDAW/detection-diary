// Paper of a dot-matrix printer. For a machine, everything is text: the picture as well.
(()=>{const{at,ascii,w,r,c}=LK,B='#f3f7ee',K='#1f3527',H='#c23a1e',ch={k:'#@',m:'xo',g:'=+',l:'.',h:'$',y:'%',s:':',bg:' '};
const paper=(W,Hh)=>`<rect width="${W}" height="${Hh}" fill="${B}"/>`+Array.from({length:Hh/60|0},(_,i)=>i%2?'':`<rect y="${i*60}" width="${W}" height="60" fill="#dcebd3"/>`).join('')+Array.from({length:Hh/30|0},(_,i)=>`<circle cx="16" cy="${i*30+15}" r="7" fill="#c9d6c2"/><circle cx="${W-16}" cy="${i*30+15}" r="7" fill="#c9d6c2"/>`).join('')+`<path d="M32 0V${Hh}M${W-32} 0V${Hh}" stroke="#b5c8ab" stroke-dasharray="4 5"/>`;
const pr=(P,W,Hh,z=[8,13])=>{const Q=P.filter(q=>q[0]!=='t');return ascii(Q,{...ch,h:' '},K,z,W,Hh)+ascii(Q,{h:'$'},H,z,W,Hh)};
const S=(P,m,x='')=>paper(1200,420)+pr(P,1200,420)+P.filter(z=>z[0]==='t').map(z=>w('type',String(z[3]),z[1],z[2],z[4],K,'middle')).join('')+x;
look('2026-08-05',{who:'ghost',t:{bg:B,deep:B,ink:K,hot:H,pale:'#7c6410',teal:'#2f7d58',soft:'#51685a',line:'#c3d3ba'},P:P=>LK.flat(P,{k:K,m:'#7fa08b',g:'#a9c4b0',l:'#ffffff',h:H,y:'#d8b84a',s:'#dfe9d6'},` stroke="${K}" stroke-width="4" stroke-dasharray="7 4"`),S,
cover:paper(600,600)+pr(at('robot',300,560,2.05),600,600,[8,13])+w('type','DO YOU SEE THIS LINE?',300,42,28,K,'middle')+`<g class="a-blink">${w('type','THE ROBOT DOES.',300,588,28,H,'middle')}</g>`,
art:[S([...at('person',350,405,1.45,{gl:1}),...at('laptop',620,405,1.35),...at('robot',890,405,1.35)]),
 S([...at('robot',400,405,1.55),...at('book',720,380,1.3),...at('coin',950,390,1)]),
 S([300,500,700,900].flatMap(x=>[...at('robot',x,405,1.25),...at('coin',x+92,400,.7,{})]))]})})();
