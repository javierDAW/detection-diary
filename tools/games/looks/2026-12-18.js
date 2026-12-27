// An X-ray plate. From outside the file is perfect; the light goes through it and finds what is inside.
(()=>{const{r,c,p,l,at,flat,w}=LK,B='#04121c',X='#bfe6ff';
const q=o=>`rgba(170,220,255,${o})`,C={k:q(.10),m:q(.16),g:q(.13),l:q(.10),h:q(.62),y:q(.5),s:q(.24)};
const P=(a,n=3)=>flat(a,{...C},` stroke="${X}" stroke-opacity=".75" stroke-width="${n}"`).replace(/stroke="rgba\(170,220,255,\.\d+\)"/g,`stroke="${X}"`);
const S=(a,m,x='')=>`<rect width="1200" height="420" fill="${B}"/><rect width="1200" height="420" fill="url(#xg)"/>`+P(a.filter(z=>z[0]!=='t'),2.2)+a.filter(z=>z[0]==='t').map(z=>w('poster',String(z[3]),z[1],z[2],z[4]*1.2,X,'middle')).join('')+w('poster','L',236,58,40,X)+x;
look('2026-12-18',{who:'bug',t:{bg:B,deep:'#061a28',ink:'#e6f6ff',hot:'#ffb14a',pale:'#bfe6ff',teal:'#5fc3f0',soft:'#9cc4da',line:'#1d4258'},P:a=>P(a,5),S,
defs:'<radialGradient id="xg" cx=".5" cy=".55"><stop offset="0" stop-color="#2f7fae" stop-opacity=".55"/><stop offset="1" stop-color="#04121c" stop-opacity="0"/></radialGradient>',
cover:`<rect width="600" height="600" fill="${B}"/><rect width="600" height="600" fill="url(#xg)"/>`+P([['p',[130,60,390,60,470,140,470,545,130,545],'m'],p([390,60,390,140,470,140],'m'),...Array.from({length:9},(_,i)=>r(170,180+i*38,i%3===2?150:260,13,'k',4))])+`<g class="a-heat">${P(at('bug',300,470,1.35),3)}</g>`+w('poster','L',44,96,74,X)+w('poster','2026-12-17  02:10',556,582,24,X,'end'),
art:[S([300,470,640,810].flatMap((x,i)=>at('server',x,385,1.35,{hot:i===2?2:-1}))),
 S([...at('monitor',600,385,1.65,{in:[]}),...at('paper',520,212,.68),...at('paper',680,212,.68)],'',`<g class="a-heat">${P(at('bug',680,196,.55),2)}</g>`),
 S([r(260,120,680,250,'k',14),r(300,160,220,170,'m',8),...at('chip',660,350,.95),...at('chip',830,350,.7),...[0,1,2,3].map(i=>r(320,176+i*36,180,20,'g',3))],'',`<g class="a-heat">${P(at('bug',660,300,.55),2)}</g>`),
 S([...at('clock',430,370,1.6,{t:[2,55]}),...at('button',780,385,1.5)])]})})();
