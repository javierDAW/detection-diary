(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,hills,devil,desk,mon,mug,lamp,plant,per,lap}=A,p=pal.teal;
const pump=(x,y,s,c='#c33a2a')=>G(x,y,s,R(-44,-170,88,170,c,8)+R(-32,-152,64,50,'#170d1f',4)+T(0,-120,'72%',22,'#7fd6cb')+R(-52,-8,104,12,'#170d1f',3)+L('M44-120q34 6 30 60t-20 40','#170d1f',8)+R(44,-134,16,30,'#170d1f',3));
const station=(x,y,s)=>G(x,y,s,R(-260,-330,520,54,'#f7ecdc',6)+R(-260,-300,520,14,'#ff5b36')+R(-220,-280,18,280,'#cdd6e2')+R(202,-280,18,280,'#cdd6e2')+pump(-80,0,1)+pump(80,0,1)+P('M-250-276H250L330 20H-330z','#ffe9b8','opacity=".14"'));
const tank=(x,y,w,h,f)=>`<clipPath id="tk${x}">${R(x,y,w,h,'#000',h/2)}</clipPath>${R(x-10,y-10,w+20,h+20,'#8791a5',h/2+10)}${R(x,y,w,h,'#101820',h/2)}<g clip-path="url(#tk${x})">${R(x,y+h*(1-f),w,h,'#ffb067')}${P(`M${x} ${y+h*(1-f)}q${w/8}-14 ${w/4} 0t${w/4} 0 ${w/4} 0 ${w/4} 0v20H${x}z`,'#ffb067')}</g>`;
const stick=v=>{const y=60+v*20;return`<svg viewBox="0 0 800 440" role="img" aria-label="A stick goes down into an underground tank">${R(0,0,800,130,'#1f4a55')}${R(0,130,800,310,'#3a2a2c')}${R(0,126,800,10,'#5f6d84')}${tank(140,200,440,190,v>13?.31:0)}${R(330,120,60,90,'#8791a5',4)}${R(342,120,36,90,'#101820')}${G(690,210,1,R(-70,-80,140,130,'#f7ecdc',10)+R(-54,-64,108,60,'#170d1f',5)+T(0,-22,'72%',34,'#7fd6cb')+T(0,30,'The box',17,'#170d1f'))}<g transform="translate(0 ${y-60})">${R(355,-190,10,300,'#ffd9a8')}${[0,1,2,3,4,5,6,7,8].map(i=>R(355,-170+i*32,i%2?6:10,3,'#8a5a2c')).join('')}</g>${v>13?R(355,331,10,59,'#8a4a1c'):''}</svg>`};
play({title:'The tank that never empties',dek:'It has been selling fuel all day. The gauge says 72 percent, the same as this morning.',
alt:'A petrol station at night. Under the ground, a cut shows an almost empty tank, with a horned shape inside.',
cover:sky(p,-300,0,1800,420)+A.stars(0,0,1200,240,40,5)+station(890,400,1)+R(-300,400,1800,340,'#3a2a2c')+R(-300,396,1800,12,'#5f6d84')+tank(700,480,390,190,.2)+devil(895,664,.72,'#ff8a4c','#101820')+R(884,404,20,76,'#8791a5'),
who:{h:'short',hair:'#cdd6e2',skin:'#d99a7a',top:'#c33a2a',cap:'#ff5b36'},
scenes:[
{when:'Wednesday 3 June, 21:40',h:'The night shift at the till',alt:'A petrol station shop at night.',nice:'listened to somebody who was counting cars',
art:room(p)+win(p,80,30,560,230,{stars:1,moon:[.8,.3,22],m:2,city:.5})+pump(260,262,.72)+pump(440,262,.72)+desk(p,320,700,500,120,'#1f4a55','#4c8a99')+per(860,240,.88,{h:'curly',hair:'#5a2433',skin:'#c68a64',top:'#ff5b36'})+R(1000,250,90,70,'#170d1f',6)+R(1010,258,70,30,'#7fd6cb',3),
p:['You keep the computers of a small chain of petrol stations. There are four, and there is no security team: it is you.','Berta, who works nights at one of them, calls you. "I have served fifty-one cars. And the little box still says the same."'],
body:lens([['08:00','<p>Level: <b>72%</b></p><p>Leaks: <b>none</b></p>'],['14:00','<p>Level: <b>72%</b></p><p>Leaks: <b>none</b></p>'],['21:40','<p>Level: <mark>72%</mark></p><p>Leaks: <b>none</b></p>']]),
hint:'That box is an ATG, an automatic tank gauge. It measures the fuel underground, and warns if it is leaking into the soil.',
task:{type:'pick',q:'You control one of these boxes and want to do harm. What do you do?',o:[
['I turn it off.','In ten minutes there is a technician at the door. Silence calls people\'s attention.'],
['I leave it saying that everything is fine.','Yes. A box that is off worries people. One that says 72% sends them to sleep. Not even if the fuel is leaking will anybody come.',1],
['I make it show a skull.','They would put it in the newspaper, and unplug the box. You would have lost it.']]},next:'Measure it yourself'},
{when:'Wednesday 3 June, 22:30',h:'A stick with marks',alt:'A person with a long stick by a tank lid.',nice:'measured the world and not the screen',
art:sky(p,-300,0,1800,330)+hills(250,'#1f4a55',5,40)+station(280,330,.72)+R(-300,326,1800,110,'#26343a')+per(760,240,.88,{h:'short',hair:'#cdd6e2',skin:'#d99a7a',top:'#c33a2a',cap:'#ff5b36'})+R(866,30,9,300,'#ffd9a8')+R(840,326,62,12,'#8791a5',4),
p:['There is a second instrument. It has no screen, no cable and no password. It has been in the shed for years.'],
task:{type:'scrub',q:'Lower the stick until it touches the bottom.',btn:'Take it out and read it',n:16,from:0,hit:[14,15],frame:stick,lab:v=>v<5?'In the pipe':v<14?'Going down':'It touches the bottom',
early:'It has not yet reached the bottom. Keep going down.',late:'',
won:'You take it out. The wet part is a third of the way up, no more. 31%. The box says 72%. One of the two is lying, and the stick has no internet.',
after:film(5,6,'A number that does not move')},next:'Who has been here?'},
{when:'Wednesday 3 June, 23:15',h:'The door that was in sight',alt:'A small box on a wall with a cable.',nice:'found the only change that mattered',
art:room(p)+G(600,190,1.25,R(-100,-100,200,180,'#f7ecdc',12)+R(-80,-80,160,80,'#170d1f',6)+T(0,-26,'72%',48,'#7fd6cb')+[0,1,2,3].map(i=>C(-54+i*36,40,11,i===3?'#ff5b36':'#8791a5')).join(''))+L('M600 290V420','#170d1f',10)+devil(960,336,.85,'#101820','#ff8a4c'),
p:['So that the owner could look at it from home, the box was on the internet. Its PIN was the factory one: eight zeros. More than a thousand boxes like it were in sight all over the world.'],
task:{type:'tap',q:'Which line hid the leak?',rows:[
{t:'1 June',b:'Somebody from the internet asks for the level',s:'port 10001',r:'src=[internet] dport=10001 I20100 (inventory)',why:'It already tells you that anybody can ask it. It is serious, but asking does not change the answer.'},
{t:'2 June',b:'A sign-in with PIN 00000000',s:'correct at the first attempt',r:'login pin=00000000 ok src=[internet]',why:'It is how they came in. There is still something worse further down.'},
{t:'2 June',b:'The limit of the leak alarm goes from 3 to 99,999',s:'nobody at your company asked for it',r:'S60x00 leak_limit 3 -> 99999',hit:1},
{t:'3 June',b:'Berta prints the daily report',s:'72%',r:'local print report',why:'Berta prints it every night. Tonight, besides, she read it.'}],
won:'That one. They did not turn off the alarm, because then it would say "alarm off". They told it to ring only when 99,999 had leaked. It is on, it works, and it will never ring.',
after:film(1,4)},next:'Four stations'},
{when:'Thursday 4 June, 00:10',h:'There are three more',alt:'Five doors',nice:'closed the four before going to sleep',
p:['The day before yesterday, eight US agencies published a warning about these boxes. You have four, and a van.'],
task:{type:'fix',btn:'Get in the van',acts:[['port','Close port 10001 to the internet at all four'],['stick','Measure all the tanks with the stick'],['alarm','Put the alarm limits back, and make each one ring as a test'],['pin','Change the factory PIN'],['log','Copy the log of each box'],['new','Buy newer boxes, and leave the port open']],
stand:[['port','The door','Closed. If the owner wants to look from home, he will use a VPN.','While you were measuring, somebody asked for the level again.'],['stick','What there really is','Two match. In one of the others there is a difference of 4,000 litres.','You are still believing a number that you know is false.'],['alarm','The alarms','You made all four ring at one in the morning. Berta applauded.','They say "on". They also said it yesterday.'],['pin','The PIN','It no longer appears in the manual.','Eight zeros. It is on page 4 of the manual, and the manual is on the internet.']],
all:'At half past three you get home, smelling of petrol. The stick stays in the van.',note:{new:'And you bought new boxes with the port open. It will be the same story with a better screen.',log:'You saved the logs. The agency that wrote the warning asks you for them on Friday.'}}}],
truth:[['A level that does not move.','They had frozen the reading.','Hunt H3 compares what the box says with the real world.','hunts/peak_h3'],
['No leaks.','The alarm had an impossible limit.','This query looks for alarms that somebody has touched.','kql/atg_alert'],
['A box that the owner looked at from home.','So could anybody.','This rule warns if somebody arrives from the internet.','sigma/atg_port'],
['A gauge that starts a conversation.','It measures fuel. It does not need to call anybody.','This one sees it call.','sigma/atg_unexpected']],
rule:'sigma/atg_port',ruleP:'It does not matter whether they managed to come in. Nobody from the internet should be able to ask it.',
keep:['A screen that says that everything is fine is also a piece of data to check.','Keep an instrument that has no cable.','An alarm that is on can be one that will never ring.'],
real:'the attacks on tank gauges of the Veeder-Root brand, linked to Iran, the port 10001, the factory PIN of eight zeros, the alarms with impossible limits, the changed readings and the 1,061 boxes in sight. Eight US agencies warned about it on 2 June 2026.',
made:'Berta, the four stations, the 51 cars, the litres and the lines of the log.'});
})();
