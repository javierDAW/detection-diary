// Optical art. The two doors are drawn with the same lines; one of them is moved by a single space.
(()=>{const{r,c,p,l,at,hit,flat,w,f1}=LK,B='#f5f3ee',K='#111111',R='#e0261c';
const op=(P,W,H,z=9,x0=0)=>{const D={k:.97,m:.66,g:.55,l:.1,y:.3,s:.14},out={a:'',b:''};for(let x=x0;x<W;x+=z){let y0=0,k=hit(P,x+z/2,3);for(let y=6;y<=H;y+=6){const n=y<H?hit(P,x+z/2,y+3):'end';if(n!==k){const v=k?(k==='h'?.8:D[k]??.5):.42,W2=v*z;out[k==='h'?'b':'a']+=`M${f1(x+(z-W2)/2)} ${y0}h${f1(W2)}V${y}h${f1(-W2)}z`;y0=y;k=n}}}return`<path d="${out.a}" fill="${K}"/><path d="${out.b}" fill="${R}"/>`};
const S=(P,m,x='')=>`<rect width="1200" height="420" fill="${B}"/>`+op(P.filter(z=>z[0]!=='t'),1200,420)+P.filter(z=>z[0]==='t').map(z=>`<circle cx="${z[1]}" cy="${z[2]-12}" r="26" fill="${B}"/>`+w('poster',String(z[3]),z[1],z[2],z[4]*1.2,K,'middle')).join('')+x;
const bulge=()=>{let s='';for(let i=0;i<40;i++){const pts=[];for(let y=0;y<=600;y+=12){const X=i*15+7,d=(u,v,q)=>{const a=X-u,b=y-v,e=Math.exp(-(a*a+b*b*.32)/9000);return a*e*q};pts.push(f1(X+d(170,330,.75)+d(430,330,.75))+' '+y)}s+=`<path d="M${pts.join('L')}" fill="none" stroke="${K}" stroke-width="7"/>`}return s};
look('2026-09-15',{who:'eye',t:{bg:B,deep:B,ink:K,hot:R,pale:'#7a5a10',teal:'#4a5a66',soft:'#555555',line:'#cfccc4'},P:P=>flat(P,{k:K,m:'#777777',g:'#aaaaaa',l:B,h:R,y:'#ddd',s:'#eee'},` stroke="${K}" stroke-width="5"`),S,
cover:`<rect width="600" height="600" fill="${B}"/>${bulge()}<path d="M70 500h200v52H70zM318 500h224v52H318z" fill="${B}"/>`+w('poster','"Windows"',170,540,42,K,'middle')+w('poster','"Windows  "',430,540,42,R,'middle')+`<g class="a-heat"><circle cx="409" cy="300" r="9" fill="${R}"/><circle cx="451" cy="300" r="9" fill="${R}"/></g>`,
art:[S([...at('person',480,400,1.4,{h:'long',gl:1}),...at('phone',760,390,1.5)]),
 S([...at('folder',400,370,1.9),...at('folder',800,370,1.9,{c:'h'})]),
 S([0,1,2,3].flatMap(i=>at([p([-60,10,60,-40,20,44,-8,18],'l'),p([-8,18,60,-40,4,50],'k')],330+i*190,300-i*62,1.2+i*.12))),
 S([...at('person',430,400,1.4,{h:'long',sad:1}),...at('person',770,400,1.4),...at('cup',600,392,1.2)])]})})();
