// The engraving of a banknote: the honourable gentleman is only ink, and he wears a mask.
(()=>{const{r,c,p,at,engrave,w}=LK,K='#234a3a',B='#e6ead2',R='#c0392b';
const D={k:.98,m:.62,g:.5,l:.02,h:.8,y:.35,s:.18};
const frame=(W,H)=>`<path d="M14 14H${W-14}V${H-14}H14zM26 26H${W-26}V${H-26}H26z" fill="none" stroke="${K}" stroke-width="3"/>`;
const rose=(x,y,s=1)=>`<circle cx="${x}" cy="${y}" r="${56*s}" fill="${B}"/>`+[0,1,2].map(k=>{let d='';for(let a=0;a<=360;a+=4){const A=a*Math.PI/180,q=(46-k*12+7*Math.sin(A*9+k))*s;d+=(a?'L':'M')+(x+q*Math.cos(A)).toFixed(1)+' '+(y+q*Math.sin(A)).toFixed(1)}return`<path d="${d}z" fill="none" stroke="${K}" stroke-width="2"/>`}).join('');
const S=(P,m,x='')=>`<rect width="1200" height="420" fill="${B}"/>`+engrave([...P.filter(q=>q[0]!=='t'),],D,K,6.4)+P.filter(q=>q[0]==='t').map(q=>w('fell',String(q[3]),q[1],q[2],q[4]*1.2,K,'middle')).join('')+frame(1200,420)+rose(66,66,.8)+rose(1134,66,.8)+rose(66,354,.8)+rose(1134,354,.8)+x;
const lum=(x,y)=>{const dx=(x-300)/118,dy=(y-270)/150,h=dx*dx+dy*dy;let v=.1;
 if(y>400){const s=(x-300)/(150+(y-400)*.75);if(Math.abs(s)<1){v=.86;if(Math.abs(x-300)<(520-y)*.42)v=.08;if(Math.abs(x-300)<13+Math.abs(y-440)*.06&&y>425)v=.95}}
 if(Math.abs(x-300)<56&&y>380&&y<440)v=.45;
 if(h<1){v=.14+.5*Math.max(0,dx)**1.6+.16*Math.max(0,h-.6);if(dy<-.52-.16*Math.cos(dx*3))v=.62+.3*Math.sin(x*.12+y*.05);if(Math.abs(dy+.2)<.05&&Math.abs(dx)>.2&&Math.abs(dx)<.68)v=.85;if(Math.abs(dx)<.1+.06*dy&&dy>-.1&&dy<.24&&dx>0)v=.6;if(Math.abs(dy-.45+.1*dx*dx)<.03&&Math.abs(dx)<.32)v=.9;if(((Math.abs(dx)-.42)/.2)**2+((dy+.04)/.09)**2<1)v=1.3}else if(h<1.16&&dy<.1)v=.8;return v};
let d='';for(let y=60;y<566;y+=7.6){const a=[],b=[];for(let i=0;i<=110;i++){const x=52+i*4.5,Y=y+3.2*Math.sin(x*.03+y*.012),q=Math.max(.35,lum(x,Y)*3.7);a.push(x.toFixed()+' '+(Y-q).toFixed(1));b.push(x.toFixed()+' '+(Y+q).toFixed(1))}d+='M'+a.join('L')+'L'+b.reverse().join('L')+'z'}
const red=q=>`<path d="${q}" fill="none" stroke="${R}" stroke-width="5" stroke-linecap="round" class="a-draw"/>`;
look('2026-10-05',{who:'mask',t:{bg:B,deep:B,ink:'#1c3a2e',hot:R,pale:'#7a6a1e',teal:'#4f8a6c',soft:'#4d6a5a',line:'#b9c4a6'},S,P:(P,a,b)=>engrave(P,D,K,9,a,b,{bg:0,min:0}),
cover:`<rect width="600" height="600" fill="${B}"/><path d="${d}" fill="${K}"/>`+[[60,60],[540,60],[60,540],[540,540]].map(q=>rose(...q)).join('')+`<path d="M20 20H580V580H20zM32 32H568V568H32z" fill="none" stroke="${K}" stroke-width="3"/><path d="M150 500h300l26 28-26 28H150l-26-28z" fill="${B}" stroke="${K}" stroke-width="3"/>`+w('fell','The Honourable Nobody',300,540,30,K,'middle')+`<path d="M182 262Q100 250 60 330M418 262Q500 250 540 330" fill="none" stroke="${R}" stroke-width="5"/>`,
art:[S([...at('table',600,372),...at('laptop',640,372,1.6,{in:[]}),...at('env',640,300,1),...at('person',350,372,1.25,{h:'short',gl:1})]),
 S([...at('table',600,372),...at('monitor',600,372,1.5,{in:[]}),...[0,1,2].map(i=>at('folder',500+i*100,215,.45)).flat(),...at('folder',550,275,.45),...at('folder',650,275,.45)],'',red('M600 60Q800 20 880 130')+red('M560 60Q400 20 320 130')),
 S([...at('person',420,372,1.25,{sad:1}),...at('person',780,372,1.25,{gl:1}),...at('phone',600,330,1.1,{in:[c(0,-95,26,'m')]})]),
 S([...at('pane',600,300,1.2),...at('person',430,372,1.3,{sad:1}),...at('person',770,372,1.3,{gl:1})])]})})();
