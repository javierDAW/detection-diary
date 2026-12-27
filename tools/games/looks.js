/* The drawing kit for the looks. A look is the visual language of one case: its colours, its letters and the way its pictures are drawn.
   A picture is a list of simple shapes with a role instead of a colour (k dark, m middle, l light, h hot, y accent, s skin, g second middle).
   The same objects can then be printed, stitched, engraved, lit in neon or laid in mosaic.  look({...}) registers one: see README.md */
(()=>{
const rnd=(s=1)=>()=>(s=(s*16807)%2147483647)/2147483647,f1=x=>+x.toFixed(1);
// ---- objects, standing on 0,0, about 200 high
const r=(x,y,w,h,c,q=0)=>['r',x,y,w,h,c,q],c=(x,y,q,k)=>['c',x,y,q,k],e=(x,y,a,b,k)=>['e',x,y,a,b,k],p=(a,k)=>['p',a,k],l=(a,w,k)=>['l',a,w,k],t=(x,y,s,z,k='k',a='middle')=>['t',x,y,s,z,k,a];
const arc=(x,y,R,a,b,n=14)=>Array.from({length:n+1},(_,i)=>{const q=(a+(b-a)*i/(n||1))*Math.PI/180;return[f1(x+R*Math.cos(q)),f1(y+R*Math.sin(q))]}).flat();
const O={
 person:(o={})=>[p([-92,0,-84,-74,-46,-108,46,-108,84,-74,92,0],o.top||'m'),r(-15,-132,30,32,'s'),...(o.h==='long'?[p([-54,-92,-56,-170,-36,-214,0,-224,0,-196,-30,-170,-26,-92],o.hair||'k'),p([54,-92,56,-170,36,-214,0,-224,0,-196,30,-170,26,-92],o.hair||'k')]:o.h==='bun'?[c(0,-232,19,o.hair||'k')]:[]),e(0,-164,39,45,'s'),...(o.h==='bald'?[]:o.h==='hat'?[r(-68,-196,136,10,'k',5),p([-40,-196,-34,-238,34,-238,40,-196],'k')]:o.h==='cap'?[p([-42,-176,-36,-206,0,-218,36,-206,42,-176],o.hair||'h'),r(0,-182,66,9,o.hair||'h',4)]:[p([-41,-160,-44,-190,-22,-216,16,-218,42,-196,42,-160,30,-184,-10,-192,-32,-180],o.hair||'k')]),...(o.face===0?[]:[c(-14,-162,4,'k'),c(14,-162,4,'k'),l(o.sad?[-11,-138,0,-143,11,-138]:[-11,-143,0,-137,11,-143],3.5,'k')]),...(o.gl?[l(arc(-14,-162,11,0,360),3,'k'),l(arc(14,-162,11,0,360),3,'k')]:[]),...(o.hs?[l(arc(0,-168,44,180,360),6,'k'),r(-50,-176,13,28,'k',5),r(37,-176,13,28,'k',5)]:[])],
 thief:(o={})=>[p([-100,0,-92,-90,-54,-118,-58,-170,-34,-218,0,-232,34,-218,58,-170,54,-118,92,-90,100,0],o.c||'k'),e(0,-162,34,42,o.f||'g'),p([-24,-172,-5,-164,-24,-156],'h'),p([24,-172,5,-164,24,-156],'h')],
 laptop:(o={})=>[r(-100,-142,200,130,'k',8),r(-90,-132,180,110,o.c||'l',3),...(o.in||[r(-74,-114,90,9,'m',3),r(-74,-94,140,9,'m',3),r(-74,-74,116,9,'m',3),r(-74,-54,70,9,'h',3)]),p([-122,-12,122,-12,138,0,-138,0],'m')],
 monitor:(o={})=>[r(-120,-208,240,156,'k',9),r(-108,-196,216,132,o.c||'l',3),...(o.in||[r(-90,-176,120,10,'m',3),r(-90,-152,170,10,'m',3),r(-90,-128,90,10,'h',3)]),r(-14,-52,28,40,'k'),r(-60,-12,120,12,'k',5)],
 phone:(o={})=>[r(-46,-182,92,182,'k',14),r(-37,-166,74,142,o.c||'l',4),...(o.in||[r(-26,-150,40,18,'m',7),r(-14,-122,40,18,'h',7),r(-26,-94,40,18,'m',7)])],
 paper:(o={})=>[r(-62,-168,124,168,o.c||'l',2),...Array.from({length:o.n||6},(_,i)=>r(-44,-146+i*22,i%3===2?54:88,7,i===o.hot?'h':'m',2))],
 book:(o={})=>[p([-150,0,-128,-104,0,-84,128,-104,150,0,0,20],'m'),p([-138,-10,-118,-104,0,-84,118,-104,138,-10,0,10],'l'),l([0,-84,0,10],4,'m'),...[0,1,2,3].flatMap(i=>[l([-104+i*-3,-82+i*18,-24,-70+i*18],5,'k'),l([24,-70+i*18,104+i*3,-82+i*18],5,i>=2?'h':'k')])],
 key:(o={})=>{const k=o.c||'y';return[l(arc(-52,-40,30,0,360,20),17,k),l([-22,-40,92,-40],15,k),l([60,-40,60,-10],14,k),l([88,-40,88,-4],14,k)]},
 lock:(o={})=>{const k=o.c||'y';return[l(o.open?[...arc(0,-110,32,180,350),32,-118]:[-32,-84,...arc(0,-110,32,180,360),32,-84],15,k),r(-54,-88,108,88,k,10),c(0,-50,13,'k'),r(-5,-48,10,28,'k')]},
 server:(o={})=>{const n=o.n||5;return[r(-64,-n*42-10,128,n*42+10,'k',6),...Array.from({length:n},(_,i)=>[r(-54,-n*42+i*42,108,32,i===o.hot?'h':'m',4),c(38,-n*42+16+i*42,5,'l'),c(22,-n*42+16+i*42,5,i===o.hot?'y':'g'),r(-42,-n*42+13+i*42,44,6,'k',3)]).flat()]},
 clock:(o={})=>{const[h,m]=o.t||[10,10],A=(h%12+m/60)*30-90,B=m*6-90,q=a=>a*Math.PI/180;return[c(0,-90,90,'k'),c(0,-90,78,'l'),...Array.from({length:12},(_,i)=>{const a=q(i*30);return l([66*Math.cos(a),-90+66*Math.sin(a),73*Math.cos(a),-90+73*Math.sin(a)].map(f1),5,'k')}),l([0,-90,f1(38*Math.cos(q(A))),f1(-90+38*Math.sin(q(A)))],10,'k'),l([0,-90,f1(60*Math.cos(q(B))),f1(-90+60*Math.sin(q(B)))],6,'h'),c(0,-90,7,'k')]},
 house:(o={})=>[r(-62,-92,124,92,o.c||'m'),p([-80,-92,0,-160,80,-92],o.r||'k'),r(-40,-68,32,32,o.l||'y'),r(14,-58,30,58,'k')],
 env:(o={})=>[r(-90,-116,180,116,o.c||'l',5),l([-86,-112,0,-46,86,-112],7,o.h||'h')],
 coin:(o={})=>[c(0,-40,40,'k'),c(0,-40,35,'y'),c(0,-40,24,'k'),c(0,-40,20,'y'),r(-4,-54,8,28,'k')],
 box:(o={})=>[r(-74,-104,148,104,o.c||'m',3),r(-14,-104,28,104,o.b||'y'),r(-80,-116,160,22,o.c||'m',3),r(-14,-116,28,22,o.b||'y')],
 door:(o={})=>o.open?[r(-70,-232,140,232,'k'),r(-58,-220,116,220,o.in||'h'),p([-58,-220,-116,-196,-116,24,-58,0],'m')]:[r(-70,-232,140,232,'k'),r(-58,-220,116,220,o.c||'m'),r(-42,-200,84,82,'g'),r(-42,-100,84,84,'g'),c(42,-108,8,'y')],
 eye:(o={})=>[p([-90,-50,-50,-88,0,-100,50,-88,90,-50,50,-14,0,-2,-50,-14],'l'),c(0,-51,36,o.c||'h'),c(0,-51,17,'k'),c(10,-62,6,'l')],
 cal:(o={})=>[r(-90,-190,180,190,'l',8),r(-90,-190,180,46,'h',8),...Array.from({length:20},(_,i)=>r(-74+i%5*31,-130+Math.floor(i/5)*31,24,24,i===(o.d??12)?'k':'m',2)),r(-54,-204,10,28,'k',4),r(44,-204,10,28,'k',4)],
 cup:(o={})=>[r(-28,-54,56,54,o.c||'h',7),l(arc(30,-28,16,-90,90),8,o.c||'h')],
 lamp:(o={})=>[p([-46,-150,-130,0,60,0],'glow'),r(-10,-10,90,10,'k',4),l([34,-10,60,-90,-10,-164],8,'k'),p([-60,-150,-24,-186,14,-160,-20,-128],'k'),c(-36,-138,11,'y')],
 tower:(o={})=>[l([-60,0,0,-220,60,0],9,'k'),l([-46,-50,34,-100,-24,-140,14,-170],5,'k'),l([46,-50,-34,-100,24,-140,-14,-170],5,'k'),c(0,-226,13,'h'),...(o.w===0?[]:[l(arc(0,-226,34,-50,50),6,'h'),l(arc(0,-226,34,130,230),6,'h'),l(arc(0,-226,56,-50,50),6,'h'),l(arc(0,-226,56,130,230),6,'h')])],
 tank:(o={})=>[r(-90,-190,180,190,'m',10),e(0,-190,90,18,'g'),r(-74,-60-100*(o.v??.5),148,60+100*(o.v??.5)-8,o.c||'h',4),r(-100,-20,20,20,'k'),r(80,-20,20,20,'k')],
 gauge:(o={})=>{const a=(-210+240*(o.v??.3))*Math.PI/180;return[c(0,-90,90,'k'),c(0,-90,76,'l'),l(arc(0,-90,58,-210,-30),9,'m'),l(arc(0,-90,58,-30,30),9,'h'),l([0,-90,f1(56*Math.cos(a)),f1(-90+56*Math.sin(a))],8,'h'),c(0,-90,10,'k')]},
 pump:(o={})=>[r(-58,-200,116,200,o.c||'h',8),r(-42,-184,84,56,'k',4),t(0,-146,o.v||'72%',30,'l'),l([58,-150,92,-140,92,-60,64,-46],8,'k'),r(-68,-10,136,10,'k',3)],
 ship:(o={})=>[p([-170,-50,170,-50,132,0,-146,0],o.c||'h'),r(-160,-62,322,14,'k'),r(-150,-138,58,78,'l'),r(-142,-128,42,16,'k'),r(-132,-166,20,30,'h'),...[0,1,2,3,4].map(i=>r(-76+i*42,-62-34-(i%2)*30,38,34+(i%2)*30,['y','m','l','g','m'][i]))],
 plane:(o={})=>[p([-130,-70,90,-70,140,-54,90,-38,-120,-38],'l'),p([-130,-70,-150,-120,-120,-120,-84,-70],'m'),p([10,-50,-50,6,-20,6,56,-46],'m'),p([10,-66,-34,-108,-10,-108,50,-66],'m')],
 card:(o={})=>[r(-94,-118,188,118,o.c||'h',12),r(-94,-94,188,22,'k'),r(-74,-54,36,28,'y',4),l(arc(46,-42,14,-55,55),6,'l'),l(arc(46,-42,28,-55,55),6,'l')],
 cam:(o={})=>[r(-7,-54,14,54,'m'),r(-40,-10,80,10,'k',4),c(0,-96,50,'l'),c(0,-96,30,'k'),c(0,-96,14,'h')],
 robot:(o={})=>[l([0,-196,0,-226],7,'k'),c(0,-232,10,'h'),r(-68,-196,136,102,'l',20),r(-50,-178,100,52,'k',12),c(-22,-152,10,'y'),c(22,-152,10,'y'),l([-18,-108,18,-108],5,'k'),r(-52,-86,104,86,'m',14),c(0,-46,13,'h'),l([-52,-70,-84,-40,-76,-6],11,'m'),l([52,-70,84,-40,76,-6],11,'m')],
 folder:(o={})=>[p([-84,-120,-30,-120,-14,-100,84,-100,84,0,-84,0],'k'),r(-84,-84,168,84,o.c||'y',4)],
 bag:(o={})=>[l([-26,-104,-26,-128,26,-128,26,-104],9,'k'),r(-86,-106,172,106,o.c||'m',10),r(-86,-66,172,8,'k'),r(-13,-74,26,24,'y',3)],
 bin:()=>[r(-72,-158,144,16,'k',4),p([-60,-142,60,-142,46,0,-46,0],'m'),l([-24,-122,-18,-18],6,'k'),l([0,-122,0,-18],6,'k'),l([24,-122,18,-18],6,'k')],
 scale:()=>[l([0,0,0,-214],9,'k'),r(-60,-10,120,10,'k'),l([-150,-168,150,-214],9,'k'),l([-150,-168,-190,-88],3,'k'),l([-150,-168,-110,-88],3,'k'),l([150,-214,190,-64],3,'k'),l([150,-214,110,-64],3,'k'),p([-196,-88,-104,-88,-124,-66,-176,-66],'y'),p([104,-64,196,-64,176,-42,124,-42],'y'),r(-166,-128,32,40,'l'),r(118,-134,64,70,'l'),r(126,-124,48,6,'h'),r(126,-110,48,6,'h'),r(126,-96,48,6,'h')],
 button:(o={})=>[r(-100,-40,200,40,'k',8),e(0,-46,76,26,'m'),r(-70,-84,140,40,'h',10),e(0,-84,70,24,'y')],
 bulb:(o={})=>[c(0,-130,58,o.on?'y':'m'),p([-28,-84,28,-84,22,-44,-22,-44],o.on?'y':'m'),r(-24,-44,48,34,'k',5),...(o.on?[0,45,90,135,180].map(a=>l([...arc(0,-130,74,a+180,a+180,0),...arc(0,-130,96,a+180,a+180,0)],7,'h')):[l([-24,-150,24,-108],6,'k')])],
 bug:(o={})=>[...[-1,1].flatMap(q=>[l([q*30,-90,q*78,-116],8,'k'),l([q*34,-62,q*86,-62],8,'k'),l([q*30,-34,q*76,-6],8,'k')]),e(0,-62,42,56,o.c||'h'),c(0,-122,24,'k'),l([0,-116,0,-8],5,'k'),l([-10,-140,-26,-164],6,'k'),l([10,-140,26,-164],6,'k')],
 mic:()=>[r(-30,-210,60,108,'h',30),l(arc(0,-134,48,0,180),8,'k'),l([0,-86,0,-10],9,'k'),r(-56,-12,112,12,'k',5)],
 gift:()=>[r(-74,-110,148,110,'h',4),r(-86,-134,172,34,'h',4),r(-14,-134,28,134,'l'),p([0,-134,-60,-176,-66,-140],'l'),p([0,-134,60,-176,66,-140],'l')],
 tap:()=>[r(-180,-190,190,46,'m',4),p([10,-190,46,-190,64,-168,64,-108,18,-108,18,-144,10,-144],'m'),r(8,-112,66,16,'k',4),r(-40,-226,14,38,'k'),r(-86,-238,106,16,'h',7)],
 passport:(o={})=>[r(-70,-190,140,190,o.c||'g',9),l(arc(0,-116,34,0,360,24),6,'y'),l([-34,-116,34,-116],5,'y'),l([0,-150,0,-82],5,'y'),r(-42,-54,84,9,'y',3),r(-28,-34,56,9,'y',3)],
 safe:(o={})=>[r(-120,-230,240,230,'m',10),r(-104,-214,208,198,'g',6),c(0,-116,58,'k'),c(0,-116,46,'y'),...[0,60,120].map(a=>l([...arc(0,-116,64,a,a,0),...arc(0,-116,64,a+180,a+180,0)],10,'k')),c(0,-116,14,'k'),r(-122,-190,14,40,'k'),r(-122,-76,14,40,'k')],
 suit:()=>O.bag(),
 bubble:(o={})=>[r(-120,-130,240,104,o.c||'l',30),p(o.f?[60,-34,96,0,34,-30]:[-60,-34,-96,0,-34,-30],o.c||'l'),...(o.in||[c(-40,-78,9,'k'),c(0,-78,9,'k'),c(40,-78,9,'k')])],
 table:(o={})=>[r(-900,0,1800,14,o.c||'k'),r(-900,14,1800,200,o.b||'m')],
 pane:(o={})=>[r(-140,-220,280,200,'k'),r(-128,-208,122,176,o.c||'g'),r(6,-208,122,176,o.c||'g'),c(70,-150,24,'y'),...[0,1,2,3,4].flatMap(i=>[r(-128+i*52-(i>2?-12:0),-32-[60,96,44,84,58][i],42,[60,96,44,84,58][i],'k')])],
 rows:(n=5,w=200,hot=-1)=>Array.from({length:n},(_,i)=>r(-w/2,-n*30+i*30,w*(.55+((i*37)%45)/100),14,i===hot?'h':'m',4)),
 globe:()=>[c(0,-100,96,'g'),l(arc(0,-100,96,0,360,30),7,'k'),l([-94,-100,94,-100],6,'k'),l([0,-196,0,-4],6,'k'),l(arc(-70,-100,118,-54,54),6,'k'),l(arc(70,-100,118,126,234),6,'k')],
 cloud:()=>[c(-56,-66,46,'g'),c(0,-108,62,'g'),c(62,-70,50,'g'),r(-60,-70,124,50,'g',10)],
 db:()=>[r(-76,-170,152,140,'m'),e(0,-30,76,28,'m'),l(arc(0,-76,76,12,168),6,'k'),l(arc(0,-118,76,12,168),6,'k'),e(0,-170,76,28,'l')],
 term:()=>[r(-104,-170,208,160,'k',12),l([-76,-122,-40,-92,-76,-62],13,'l'),l([-14,-60,50,-60],13,'h')],
 bank:()=>[p([-104,-126,0,-196,104,-126],'m'),r(-90,-112,28,80,'m'),r(-14,-112,28,80,'m'),r(62,-112,28,80,'m'),r(-104,-28,208,24,'m')],
 chip:()=>[...[-60,-20,20,60].flatMap(i=>[r(i-7,-190,14,180,'y'),r(-90,-100+i-7,180,14,'y')]),r(-70,-170,140,140,'k',8),r(-34,-134,68,68,'g',4)],
 shield:()=>[p([-84,-172,0,-200,84,-172,78,-84,0,0,-78,-84],'g'),l([-34,-104,-8,-74,40,-136],16,'l')],
 plant:()=>[p([-30,-50,30,-50,22,0,-22,0],'h'),p([0,-50,-60,-120,-40,-150,-6,-80],'g'),p([0,-50,60,-120,44,-156,6,-80],'g'),p([0,-50,-16,-150,2,-190,16,-150],'g')],
};
// place an object: at('laptop',600,380,1.4,{options})
const mv=(q,x,y,s,fl)=>{const X=a=>f1(x+a*s*(fl?-1:1)),Y=a=>f1(y+a*s),P=a=>a.map((v,i)=>i%2?Y(v):X(v)),k=q[0];
 return k==='r'?['r',X(fl?q[1]+q[3]:q[1]),Y(q[2]),f1(q[3]*s),f1(q[4]*s),q[5],f1((q[6]||0)*s)]:k==='c'?['c',X(q[1]),Y(q[2]),f1(q[3]*s),q[4]]:k==='e'?['e',X(q[1]),Y(q[2]),f1(q[3]*s),f1(q[4]*s),q[5]]:k==='p'?['p',P(q[1]),q[2]]:k==='l'?['l',P(q[1]),f1(q[2]*s),q[3]]:k==='t'?['t',X(q[1]),Y(q[2]),q[3],f1(q[4]*s),q[5],q[6]]:q};
const at=(n,x,y,s=1,o={})=>(typeof n==='string'?O[n](o):n).map(q=>mv(q,x,y,s,o.flip));
// ---- printers
const pts=a=>a.reduce((s,v,i)=>s+(i%2?' '+v:(i?'L':'M')+v),'');
const one=(q,C,x='',tf='')=>{const k=q[0],F=v=>{const z=C[v]??v;return z==null||z==='none'?'none':z};
 if(k==='svg')return q[1];const f=F(k==='r'?q[5]:k==='c'?q[4]:k==='e'?q[5]:k==='p'?q[2]:k==='l'?q[3]:q[5]);if(f==='none')return'';
 return k==='r'?`<rect x="${q[1]}" y="${q[2]}" width="${q[3]}" height="${q[4]}" rx="${q[6]||0}" fill="${f}"${x}/>`:k==='c'?`<circle cx="${q[1]}" cy="${q[2]}" r="${q[3]}" fill="${f}"${x}/>`:k==='e'?`<ellipse cx="${q[1]}" cy="${q[2]}" rx="${q[3]}" ry="${q[4]}" fill="${f}"${x}/>`:k==='p'?`<path d="${pts(q[1])}z" fill="${f}"${x}/>`:k==='l'?`<path d="${pts(q[1])}" fill="none" stroke="${f}" stroke-width="${q[2]}" stroke-linecap="round" stroke-linejoin="round"/>`:`<text x="${q[1]}" y="${q[2]}" font-size="${q[4]}" fill="${f}" text-anchor="${q[6]}"${tf}>${q[3]}</text>`};
const W=1200,H=420;
const flat=(P,C,x)=>P.map(q=>one(q,{glow:'none',...C},x)).join('');
// only the outlines; fill hides what is behind
const wire=(P,s,w=3,fill='none',hot)=>P.map(q=>{const role=q[0]==='l'?q[3]:q[q.length-(q[0]==='r'?2:1)],S=hot&&role==='h'?hot:hot&&role==='y'?(C=>C)(hot):s;if(role==='glow')return'';return q[0]==='l'?`<path d="${pts(q[1])}" fill="none" stroke="${S}" stroke-width="${q[2]>8?w:Math.min(q[2],w)}" stroke-linecap="round" stroke-linejoin="round"/>`:q[0]==='t'?`<text x="${q[1]}" y="${q[2]}" font-size="${q[4]}" fill="${S}" text-anchor="${q[6]}">${q[3]}</text>`:one(q[0]==='r'?[...q.slice(0,5),'z',q[6]]:q[0]==='p'?['p',q[1],'z']:[...q.slice(0,-1),'z'],{z:fill==='none'?'transparent':fill},` stroke="${S}" stroke-width="${w}" stroke-linejoin="round"`)}).join('');
// what role is at a point? the last shape wins
const near=(x,y,a,w)=>{for(let i=0;i+3<a.length;i+=2){const[x1,y1,x2,y2]=[a[i],a[i+1],a[i+2],a[i+3]],d=(x2-x1)**2+(y2-y1)**2,u=d?Math.max(0,Math.min(1,((x-x1)*(x2-x1)+(y-y1)*(y2-y1))/d)):0;if((x-x1-u*(x2-x1))**2+(y-y1-u*(y2-y1))**2<w*w/4)return 1}return 0};
const inp=(x,y,a)=>{let k=0;for(let i=0,j=a.length-2;i<a.length;j=i,i+=2)if((a[i+1]>y)!==(a[j+1]>y)&&x<(a[j]-a[i])*(y-a[i+1])/(a[j+1]-a[i+1])+a[i])k^=1;return k};
const hit=(P,x,y)=>{for(let i=P.length-1;i>=0;i--){const q=P[i],k=q[0];if(k==='r'?x>=q[1]&&x<q[1]+q[3]&&y>=q[2]&&y<q[2]+q[4]:k==='c'?(x-q[1])**2+(y-q[2])**2<q[3]**2:k==='e'?((x-q[1])/q[3])**2+((y-q[2])/q[4])**2<1:k==='p'?inp(x,y,q[1]):k==='l'?near(x,y,q[1],q[2]):0){const z=k==='r'?q[5]:k==='l'?q[3]:k==='p'?q[2]:q[q.length-1];if(z!=='glow')return z}}return null};
const texts=(P,C,x='')=>P.filter(q=>q[0]==='t').map(q=>one(q,C,'',x)).join('');
// squares in a grid, joined in rows. cell(x,y,w,colour,role)
const grid=(P,C,z,w,h,cell)=>{let s='';for(let y=0;y<h;y+=z){let a=0,k=hit(P,z/2,y+z/2);for(let x=z;x<=w;x+=z){const n=x<w?hit(P,x+z/2,y+z/2):0;if(n!==k){if(k&&C[k]&&C[k]!=='none')s+=cell(a,y,x-a,C[k],k);a=x;k=n}}}return s};
const pixel=(P,C,z=10,w=W,h=H)=>`<g shape-rendering="crispEdges">${grid(P,C,z,w,h,(x,y,n,f)=>`<rect x="${x}" y="${y}" width="${n}" height="${z}" fill="${f}"/>`)}</g>`+texts(P,C);
const stitch=(P,C,z=10,w=W,h=H)=>grid(P,C,z,w,h,(x,y,n,f)=>{let d='';for(let i=0;i<n;i+=z)d+=`M${x+i+1.5} ${y+1.5}l${z-3} ${z-3}M${x+i+z-1.5} ${y+1.5}l${3-z} ${z-3}`;return`<path d="${d}" stroke="${f}" stroke-width="${f1(z*.34)}" stroke-linecap="round" fill="none"/>`});
const mix=(a,b,u)=>'#'+[1,3,5].map(i=>Math.round(parseInt(a.slice(i,i+2),16)*(1-u)+parseInt(b.slice(i,i+2),16)*u).toString(16).padStart(2,'0')).join('');
const tiles=(P,C,z=13,w=W,h=H,o={})=>{const R=rnd(7),B={};for(let y=0;y<h;y+=z)for(let x=0;x<w;x+=z){const k=hit(P,x+z/2,y+z/2)||'bg';if(o.miss&&o.miss(x,y,R))continue;const f=mix(C[k]||C.bg,R()>.5?'#ffffff':'#000000',Math.floor(R()*3)*.07),g=()=>f1(R()*2.4);(B[f]??=[]).push(`M${x+g()} ${y+g()}L${x+z-1-g()} ${y+g()} ${x+z-1-g()} ${y+z-1-g()} ${x+g()} ${y+z-1-g()}z`)}return Object.entries(B).map(([f,d])=>`<path fill="${f}" d="${d.join('')}"/>`).join('')+texts(P,C)};
// horizontal lines that grow thick where the picture is dark. D gives the darkness of each role
const engrave=(P,D,ink,z=7,w=W,h=H,o={})=>{let s='';for(let y=z;y<h;y+=z){const a=[],b=[];for(let x=0;x<=w;x+=w>400?12:6){const Y=y+3*Math.sin(x*.012+y*.02),k=hit(P,x,Y),q=Math.max(o.min??.35,(k?D[k]??.4:o.bg??.08)*z*.52);a.push(x+' '+f1(Y-q));b.push(x+' '+f1(Y+q))}s+='M'+a.join('L')+'L'+b.reverse().join('L')+'z'}return`<path d="${s}" fill="${ink}"/>`+texts(P,{k:ink,l:ink,h:ink})};
const ascii=(P,ch,C,z=[9,15],w=W,h=H)=>{let s='';for(let y=z[1];y<=h;y+=z[1]){let line='';for(let x=0;x<w;x+=z[0]){const k=hit(P,x+z[0]/2,y-z[1]/2),t=ch[k||'bg']??' ';line+=t.length>1?t[(x*7+y*3)/z[0]%t.length|0]:t}s+=`<text x="0" y="${y-3}" textLength="${Math.ceil(w/z[0])*z[0]}" style="text-anchor:start;font-family:'JetBrains Mono',monospace">${line.replace(/ /g,'\u00a0').replace(/&/g,'&amp;').replace(/</g,'&lt;')}</text>`}return`<g font-family="'JetBrains Mono',monospace" font-size="${z[1]}" font-weight="700" fill="${C}" class="asc">${s}</g>`};
// ---- who attacks, in the films and the maps: same place and size as the old demon
const who={
 hood:(a,b)=>`<path fill="${a}" d="M-92 0q0-70 32-92-10-74 60-116 70 42 60 116 32 22 32 92z"/><ellipse cy="-104" rx="34" ry="46" fill="${b}"/><path fill="${a}" d="M-22-112l18 8-18 8zM22-112l-18 8 18 8z"/>`,
 hat:(a,b)=>`<path fill="${a}" d="M-92 0q4-66 58-72V-112H34V-72Q88-66 92 0zM-88-130q88 26 176 0l4 12q-92 34-184 0zM-50-136l10-66q40-16 80 0l10 66q-50 16-100 0z"/><path fill="${b}" d="M-28-104h22v10h-22zM6-104h22v10H6z"/>`,
 mask:(a,b)=>`<path fill="${a}" d="M-92-160q92-44 184 0-4 60-30 100T0 0q-36-20-62-60t-30-100z"/><path fill="${b}" d="M-64-128q28-20 48 6-26 18-48-6zM64-128q-28-20-48 6 26 18 48-6zM-30-56q30 18 60 0-30 40-60 0z"/>`,
 crow:(a,b)=>`<path fill="${a}" d="M-104-10l44-40q-20-90 40-124 40-20 66 14l56 26-58 10q0 70-46 98l-60 22zM-20-20l-6 20h40l-12-24z"/><circle cx="26" cy="-146" r="9" fill="${b}"/>`,
 ghost:(a,b)=>`<path fill="${a}" d="M-76 0V-120q0-84 76-84t76 84V0l-26-22L26 0 0-22-26 0-50-22z"/><circle cx="-26" cy="-124" r="13" fill="${b}"/><circle cx="26" cy="-124" r="13" fill="${b}"/>`,
 eye:(a,b)=>`<path fill="${a}" d="M-104-100Q0-206 104-100 0 6-104-100z"/><circle cy="-100" r="40" fill="${b}"/><circle cy="-100" r="18" fill="${a}"/>`,
 bug:(a,b)=>`<path stroke="${a}" stroke-width="14" stroke-linecap="round" d="M-40-110l-50-30M-44-70h-56M-40-34l-46 28M40-110l50-30M44-70h56M40-34l46 28M-14-170l-20-30M14-170l20-30"/><ellipse cy="-74" rx="50" ry="72" fill="${a}"/><circle cy="-154" r="28" fill="${a}"/><path stroke="${b}" stroke-width="7" d="M0-140V-6M-46-86h92"/>`,
 hand:(a,b)=>`<path fill="${a}" d="M-40 0V-60l-46-50q-4-22 18-20l30 22-14-76q4-22 24-10l16 60 2-72q12-20 26 0l4 72 20-60q18-12 24 8l-14 82 20-34q20-8 22 10L56-54 44 0z"/><path fill="${b}" d="M-40-20H46V-8H-40z"/>`,
 fox:(a,b)=>`<path fill="${a}" d="M0 0L-84-96l6-108 52 48h52l52-48 6 108z"/><path fill="${b}" d="M-50-108l34 10-28 12zM50-108L16-98l28 12zM-14-26h28L0-8z"/>`};
// ---- colour: take any drawing made for the dark purple world to the colours of a look
const lum=h=>{const v=[1,3,5].map(i=>parseInt(h.slice(i,i+2),16)/255).map(x=>x<=.03928?x/12.92:((x+.055)/1.055)**2.4);return .2126*v[0]+.7152*v[1]+.0722*v[2]};
const toner=T=>{const M={},lt=lum(T.bg)>lum(T.ink);return h=>{let x=h.toLowerCase();if(x.length===4)x='#'+[...x.slice(1)].map(q=>q+q).join('');if(M[x])return M[x];
 const[R,G,B]=[1,3,5].map(i=>parseInt(x.slice(i,i+2),16)/255),a=Math.max(R,G,B),b=Math.min(R,G,B),L=(a+b)/2,d=a-b,S=d?d/(1-Math.abs(2*L-1)):0;let u=d?(a===R?((G-B)/d+6)%6:a===G?(B-R)/d+2:(R-G)/d+4)*60:0;
 const by=(c0,m)=>L<m?mix(c0,T.deep,Math.min(.85,(m-L)/m*(lt?.8:1))):mix(c0,lt?T.ink:T.ink,Math.min(.5,(L-m)/(1-m)*.6));let o;
 if(L<.13||L>.87||S<.22)o=mix(T.deep,T.ink,lt?(L<.13?L*.5:.28+.72*L):L);
 else if((u<17||u>345)&&S>.4||u<30&&S>.8)o=by(T.hot,.55);else if(u<75)o=by(T.pale,.68);else if(u>80&&u<235)o=by(T.teal,.55);else o=mix(T.deep,T.ink,lt?.28+.72*L:L);
 return M[x]=o}};
const looks={};
// lettering that is part of a drawing. The outlines come from glyphs.js, and each page only receives the ones that it uses
const used={},w=(font,str,x,y,z,fill,a='start',ex='')=>{const F=(window.GLYPHS||{})[font]||{},k=z/1000,W=[...str].reduce((n,h)=>n+(F[h]?.[0]??300),0)*k;let X=x-(a==='middle'?W/2:a==='end'?W:0),s='';for(const h of str){const g=F[h];if(g){(used[font]??={})[h]=g;if(g[1])s+=`<path transform="translate(${f1(X)} ${f1(y)}) scale(${+k.toFixed(4)})" d="${g[1]}"/>`;X+=g[0]*k}else X+=300*k}return`<g fill="${fill}"${ex}>${s}</g>`};
window.LK={w,used,rnd,f1,r,c,e,p,l,t,arc,O,at,flat,wire,hit,pixel,stitch,tiles,engrave,ascii,mix,lum,toner,who,looks,pts,W,H,texts};
window.look=(id,L)=>{looks[id]=L;if(typeof window.CASE==='undefined')return;
 const T=L.t,tone=toner(T);window.LOOK=L;L.tone=h=>h.replace(/#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b/g,tone);
 const g=(x,y,s,a='#ff5b36',b='#170d1f',op='')=>`<g transform="translate(${x} ${y}) scale(${s})" ${op?`opacity="${op}"`:''}>${who[L.who||'hood'](a,b||a)}</g>`;
 // the actors of the films are printed like the rest of the case
 const K={evil:'thief',crew:'thief',usr:'person',adm:['person',{hs:1}],vic:['person',{h:'long'}],pc:'laptop',mac:'laptop',ph:'phone',srv:['server',{n:4}],kern:'chip',mem:'chip',chip:'chip',db:'db',disk:'db',cloud:'cloud',web:'globe',id:'passport',mail:'env',cal:'cal',crate:'box',box:'box',app:'monitor',page:'monitor',fake:'monitor',shop:'house',repo:'folder',bot:'robot',ai:'robot',plc:'server',ctl:'gauge',tank:'tank',gate:'door',bank:'bank',wallet:'bag',tower:'tower',doc:'paper',log:'book',shield:'shield',cert:'passport',bin:'term',key:'key',eye:'eye',clock:'clock',cam:'cam',coin:'coin',plane:'plane',ship:'ship',
  'i:mail':'env','i:file':'paper','i:key':'key','i:pkg':'box','i:cmd':'term','i:data':'db','i:coin':'coin','i:lock':'lock','i:bug':'bug','i:imp':'thief','i:drv':'chip','i:cert':'passport','i:sms':'bubble','i:talk':'bubble'};
 if(L.P){const N=window.FN={};for(const k in K){const[a,o]=[].concat(K[k]),i=k[0]==='i'&&k[1]===':',z=({ship:.2,plane:.2,door:.24,cam:.36,coin:.5,box:.4,env:.34,book:.24,bag:.36,folder:.38,house:.36,key:.42,lock:.4,laptop:.32}[a]||.27)*(i?.6:1);N[k]=`<g transform="translate(${f1(-170*z)} ${f1((i?16:28)-250*z)}) scale(${z})">${L.P(at(a,170,250,1,o||{}),340,260)}</g>`}}
 window.FI=g;
 window.FT=h=>(L.film?.bg?`<rect x="-20" y="-20" width="600" height="900" fill="${L.film.bg}"/>`:'')+L.tone(h).replace(/\u0001([\w:]+)\u0001/g,(m,k)=>window.FN[k]);if(window.A)A.devil=g};
})();
