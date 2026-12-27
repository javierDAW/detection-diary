(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,hills,devil,desk,mon,rack,mug,lamp,per,house,tower,ph}=A,p=pal.dusk;
const cam=(x,y,s)=>G(x,y,s,R(-6,10,12,40,'#cdbbd0')+R(-26,46,52,10,'#8f86c9',4)+C(0,0,30,'#f7ecdc')+C(0,0,17,'#170d1f')+C(0,0,8,'#ff5b36','class="lit"'));
const rt=(x,y,s)=>G(x,y,s,L('M-30-10V-60M30-10V-60','#170d1f',6)+R(-50,-14,100,34,'#f7ecdc',7)+[-26,-8,10,28].map((q,i)=>C(q,3,4,i%2?'#ff5b36':'#7fd6cb')).join(''));
const H=[[110,330,'Lab server','A rented machine'],[270,150,'A camera','Flat 3B, Porto'],[420,320,'A router','A family, Lyon'],[560,130,'A router','A bakery, Turin'],[690,310,'You','The office']];
const map=R(0,0,800,430,'#1f1232')+[[60,60],[180,250],[340,60],[480,210],[640,40],[720,180],[330,230],[90,190],[560,330],[230,360]].map(([x,y])=>house(x,y+40,.34,'#3a2350','#4b4478','#2c1a45')).join('');
play({title:'A road made of other people\'s homes',dek:'Somebody is trying your door. According to the address, it is a family with two children and a camera for the baby.',
alt:'A neighbourhood at dusk. A dotted road of light jumps from roof to roof, and at the end of it there is a horned silhouette on the hill.',
cover:sky(p,-300,0,1800,620)+C(1010,170,74,'#ffd9a8')+devil(1010,330,1.15,'#2c1a45','#ff8a4c')+hills(330,'#3a2350',3,70)+hills(440,'#2c1a45',8,60)+[[660,470,.9],[830,520,1.05],[1010,480,.9],[1150,540,1.1]].map(([x,y,s],i)=>house(x,y,s,'#4a2a55','#ffd9a8','#241236')).join('')+P('M1010 300Q1130 340 1150 430Q1080 330 1010 400Q920 330 830 420Q740 340 660 390Q600 420 560 560','none','stroke="#ff8a4c" stroke-width="7" stroke-dasharray="2 20" stroke-linecap="round" class="lit"')+R(-300,600,1800,160,'#1a0f28'),
who:{h:'short',hair:'#170d1f',skin:'#c68a64',top:'#4b8f8c'},
scenes:[
{when:'Thursday 6 August, 08:50',h:'The visitors of the night',alt:'A window over a city at dawn, and a desk.',nice:'did not blame the families',
art:room(pal.dawn)+win(pal.dawn,120,30,960,220,{sun:[.7,.5,36],m:3,seed:4})+desk(pal.dawn,336,-300,1800,90)+per(560,240,.86,{h:'short',hair:'#170d1f',skin:'#c68a64',top:'#4b8f8c'})+mug(740,336,1),
p:['Somebody has been trying the doors of your company all night. They have not got in. You look at where they came from, and expect to see a server in a faraway country.'],
body:ev('Who has tried the VPN tonight','<div>02:10 &nbsp; a home line, <b>Porto</b></div><div>02:31 &nbsp; a home line, <b>Lyon</b></div><div>02:55 &nbsp; a home line, <b>Turin</b></div><div>03:20 &nbsp; a home line, <b>your own city</b></div>'),
task:{type:'pick',q:'Four families, in four cities, the same question. What is happening?',o:[
['They are four attackers who know one another.','At three in the morning, from the living room, and with the same spelling mistake in the request. No.'],
['Somebody goes through their houses.','Yes. A camera, a router: small devices that nobody looks after. The attack comes out of there, and the family sleeps.',1],
['The addresses are false.','To talk to your VPN they need to receive the answer. The addresses are real. What is false is the guest.']],
after:film(1,2)},next:'Go up the road'},
{when:'Thursday 6 August, 10:20',h:'Go up the road',alt:'A map with small houses joined by a dotted line.',nice:'followed the road back to its beginning',
art:sky(p,-300,0,1800,420)+hills(250,'#3a2350',6,50)+[180,400,620,840,1060].map((x,i)=>house(x,350,.75,'#4a2a55','#ffd9a8','#241236')).join('')+L('M180 230Q290 170 400 230T620 230T840 230T1060 230','#ff8a4c',6,'stroke-dasharray="2 18"')+R(-300,345,1800,90,'#1a0f28'),
p:['You have been given permission to look at the notes of an international investigation. Each house only knows the one before it and the one after it.'],
body:ev('Notes','<div>Your visitor came from the <b>bakery</b>.</div><div>The bakery received it from the <b>family with the camera</b>.</div><div>The camera received it from the <b>family with the router</b>.</div><div>The router did not receive it from a house.</div>'),
task:{type:'map',q:'Where did it begin?',w:800,hh:430,svg:map+L('M690 290L560 110L270 130L420 300','#8f86c9',3,'stroke-dasharray="4 10"')+rt(420,300,.8)+rt(560,110,.8)+cam(270,120,.8)+rack(82,250,56,90,{seed:2,bad:1,f:'#0b0718',u:'#3a2350'})+R(650,260,80,60,'#ffd9a8',6)+T(690,298,'You',22,'#170d1f','font-weight="700"')+T(420,350,'Router, Lyon',17,'#ffe9d0')+T(560,160,'Bakery, Turin',17,'#ffe9d0')+T(270,196,'Camera, Porto',17,'#ffe9d0')+T(110,372,'Rented server',17,'#ffe9d0'),rows:[
{b:'The bakery',x:560,y:110,d:110,why:'It is the last step before you, and the one that appears in your log. It is as much a victim as you.'},
{b:'The camera',x:270,y:125,d:110,why:'It received it from somebody. Nobody attacks from a camera: they pass through it.'},
{b:'The router in Lyon',x:420,y:300,d:110,why:'It is the first house, but it did not begin in a house.'},
{b:'The rented server',x:110,y:295,d:120,hit:1}],
won:'There. Three houses to hide one machine. And if you had blocked the bakery, tomorrow it would come through another one.',
after:film(3,4,'A road that is also rented')},next:'And in your house?'},
{when:'Thursday 27 August, 09:00',h:'Three seized domains',alt:'A small meeting room with a camera on the wall.',nice:'found the camera that had its own interests',
art:room(p)+cam(600,150,1.7)+desk(p,336,-300,1800,90)+[250,950].map((x,i)=>per(x,240,.84,{h:i?'curly':'short',hair:'#170d1f',skin:i?'#e8b898':'#c68a64',top:i?'#c33a2a':'#4b8f8c'})).join(''),
p:['Yesterday the FBI seized the domains that ran the road. The devices had them written inside, so they have all been left without orders at once.','They have published the names. You look for them in your own history, just in case.'],
hint:'Before talking to a name on the internet, any device asks for its address. Those questions are the DNS, and it is worth keeping them for a year.',
task:{type:'tap',q:'Who, in your company, has asked for one of those names?',rows:[
{t:'June',b:'Marta\'s laptop',s:'asked for the page of the FBI',r:'LT-MARTA A? www.fbi.gov',why:'She was reading the news. People ask for things out of curiosity. Devices do not.'},
{t:'March to August',b:'The camera of the meeting room',s:'asked for qtproxy[.]xyz, every ten minutes',r:'CAM-MEET-1 A? qtproxy[.]xyz (x25k)',hit:1},
{t:'August',b:'The server of the web page',s:'asked for its certificate provider',r:'WEB-1 A? acme-v02.api.letsencrypt.org',why:'It renews its certificate. It is boring, and it is good that it is.'}],
won:'Your camera. For six months, your meeting room has been one more house on the road. Another person like you has seen your address in their log, and has thought badly of you.',
after:film(5,5)},next:'Put your house in order'},
{when:'Thursday 27 August, 10:00',h:'Get off the road',alt:'A person with a box of old devices.',nice:'closed the doors that they were trying',
art:room(p)+desk(p,336,-300,1800,90)+A.box(600,336,1.5)+rt(560,220,.9)+cam(650,200,.7)+per(860,240,.86,{h:'short',hair:'#170d1f',skin:'#c68a64',top:'#4b8f8c'}),
p:['They had been trying fourteen flaws, and all of them were known. There was not a single new one among those that the notice lists.'],
task:{type:'order',q:'What goes first?',o:['Block the list of addresses that has been published','Close the known flaws that you have open to the internet','Take the camera off the network, and look at what else is like it','Replace the devices that no longer receive updates'],ok:[1,2,3,0],
why:{0:'They are houses, and change every month. It can be done, but it is the last thing, and the one that helps least.',2:'It is no longer receiving orders. The doors that they were trying are still open, for them and for anybody else.',3:'It is what will save you next year. First, what is burning today.'},
won:'That is it. The company that ran the road sold open doors. The best way of not being in its catalogue is not to have any.'}}],
truth:[['Four families at three in the morning.','Their devices were a road. The attacker was behind.','Hunt H3 helps to think about who is really coming in.','hunts/peak_h3'],
['Somebody who tries your doors.','A platform that shared out the work among many machines, and kept the results to use or sell.','K2 tells you which product of yours interested them.','kql/k2'],
['A camera that asks for a domain.','It was part of the road. The domains were written inside.','Sigma 01 knows the seized names.','sigma/01'],
['Unknown programs on a small device.','They were called agent_linux or client_linux.','Sigma 02 looks for those names.','sigma/02']],
rule:'sigma/01',ruleP:'A camera and a router should not have interests of their own. If they ask for one of these names, they were part of the road.',
keep:['The address that you see is the last house, and not the culprit.','Your old devices attack others while you sleep.','Almost nobody needs a new flaw if the old ones are still open.'],
real:'the platforms QScan and QTRouter, the road of domestic devices, the clients who paid for it, the 14 known flaws and the seizure of the domains on 26 August 2026 by the US authorities, who link the company to the Chinese state.',
made:'the four families, the bakery, your camera and your company.'});
})();
