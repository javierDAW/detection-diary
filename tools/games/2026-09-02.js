(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,sea,hills,devil,desk,mon,rack,mug,lamp,per,house,rnd,buzz}=A,p=pal.night;
const light=(x,y,s,o=1)=>`<g opacity="${o}">${P(`M${x} ${y-190*s}L-400 ${y-330*s}V${y-60*s}z`,'#ffe9b8','opacity=".2"')}${P(`M${x} ${y-190*s}L1700 ${y-320*s}V${y-40*s}z`,'#ffe9b8','opacity=".16"')}</g>`+G(x,y,s,P('M-44 0L-28-160H28L44 0z','#f7ecdc')+P('M-40-40L-36-80H36L40-40zM-32-120l4-40h56l4 40z','#ff5b36')+R(-38,-170,76,12,'#1c1530',3)+R(-22,-210,44,42,'#ffe9b8',3,'class="lit"')+P('M-32-208h64l-32-34z','#1c1530')+C(0,-190,13,'#fff'));
const N=[[120,90],[300,60],[480,110],[680,70],[90,230],[270,200],[450,260],[640,210],[180,350],[380,380],[580,350],[720,330]];
const E=[[0,1],[1,2],[2,3],[4,5],[5,6],[6,7],[0,4],[1,5],[2,6],[3,7],[4,8],[5,8],[6,9],[8,9],[9,10],[7,10],[10,11],[7,11]];
const pc=(x,y,c,e)=>G(x,y,1,R(-24,-20,48,32,'#0b0718',4)+R(-20,-16,40,24,c,2)+R(-12,14,24,5,'#0b0718',2)+(e||''));
const net=v=>{let s='';E.forEach(([a,b],i)=>{const cut=i<v*2;s+=L(`M${N[a]}L${N[b]}`,cut?'#2a2147':'#6b5fb0',3,cut?'stroke-dasharray="2 10"':'')});N.forEach((n,i)=>{if(i*1.5<v*2.2)s+=L(`M${n}L400 460`,'#ffe9b8',2,'opacity=".5"')});
 return`<svg viewBox="0 0 800 470" role="img" aria-label="A net of computers that ends up looking at a lighthouse">${R(0,0,800,470,'#0f0a22')}${s}${N.map((n,i)=>pc(...n,i*1.5<v*2.2?'#ffe9b8':'#ff5b36')).join('')}${G(400,470,.42,P('M-44 0L-28-160H28L44 0z','#f7ecdc')+P('M-40-40L-36-80H36L40-40z','#ff5b36')+R(-22,-210,44,42,'#ffe9b8',3))}</svg>`};
play({title:'A rumour among 33,000 machines',dek:'The network has no boss, no centre and no switch. How do you turn off something like that?',
alt:'A lighthouse at night over the sea. In each window of the small houses on the coast there is a light, and a horned shape sinks in the water.',
cover:sky(p,-300,0,1800,520)+A.stars(0,0,1200,340,60,4)+light(960,470,1.45)+hills(500,'#1a1438',4,60)+[640,760,1100,1180].map((x,i)=>house(x,520,.6,'#2a2147','#ffd9a8','#1c1530')).join('')+R(-300,512,1800,300,'#14102c')+devil(740,690,1.05,'#0b0718','#ff8a4c')+sea(600,'#1f1846','#2a2147',160),
who:{h:'cap',hair:'#3a1d2c',cap:'#ff5b36',skin:'#8a5a3c',top:'#3f6fa8'},
scenes:[
{when:'Monday 17 August, 10:00',h:'Nobody to arrest',alt:'A wall with an old network map and three people.',nice:'found the only thing that was not signed',
art:room(p)+R(330,30,540,250,'#0f0a22',8)+`<g transform="translate(340 36) scale(.65)">${E.map(([a,b])=>L(`M${N[a]}L${N[b]}`,'#6b5fb0',4)).join('')}${N.map(n=>pc(...n,'#ff5b36')).join('')}</g>`+per(200,250,.84,{h:'cap',hair:'#3a1d2c',cap:'#ff5b36',skin:'#8a5a3c',top:'#3f6fa8',o:1})+per(1000,250,.84,{h:'long',hair:'#8a3a2c',top:'#2f6f73'}),
p:['You work in the team that wants to take down Sality. It was born in 2003, when some of your colleagues were at primary school. There are 33,000 infected computers, and none is in charge.','Every forty minutes, each one asks its neighbours whether they are still alive. The orders pass from one to the next, like a rumour.'],
body:lens([['The orders','<p>They carry the digital signature of the operator. If you change a letter, the computers throw them away.</p>'],['The lists of neighbours','<p>Each computer accepts as a neighbour <mark>whoever introduces themselves and answers</mark>.</p>'],['The central server','<p>It does not exist.</p>']]),
hint:'This is called a P2P network: all the machines are equal, and they help one another. That is why there is nothing to turn off.',
task:{type:'pick',q:'Where do you push?',o:[
['I falsify an order to delete itself.','You would need the private key of the operator. He has kept it for more than twenty years.'],
['I get into the lists of neighbours.','The orders are well protected. The friendships are not. That is the way in.',1],
['I turn off the computers one by one.','They belong to 33,000 different people, and most of them do not know that they are infected.']],
after:film(1,3)},next:'Start the rumour'},
{when:'Monday 31 August, 16:00',h:'Start the rumour',alt:'A lighthouse whose beam reaches many computers.',nice:'isolated every machine from the others',
art:sky(p,-300,0,1800,420)+A.stars(0,0,1200,200,40,8)+light(600,330,1.05)+R(-300,320,1800,140,'#14102c')+sea(350,'#1f1846','#2a2147',90),
p:['Your team puts its own machine in the network. It is polite: it answers always, and at once. When somebody asks it for neighbours, it only knows people from your team.'],
task:{type:'scrub',q:'Let time go by, and stop when no infected computer talks to another.',btn:'They are alone now',n:10,from:0,hit:[9,9],frame:net,lab:v=>v===0?'The first round':v+(v>1?' rounds':' round')+' of 40 minutes in this drawing',
early:'There are still orange computers with neighbours. If the operator gives an order now, it will reach them.',late:'',
won:'That is it. Nobody has turned anything off. Each computer has forgotten its old friends by itself, because they stopped answering, and now it only knows the lighthouse.',
after:film(4,6,'How a rumour takes down a network')},next:'The other end of the story'},
{when:'Wednesday 2 September, 09:15',h:'Meanwhile, in a town hall',alt:'An office with an old computer.',nice:'understood what the lighthouse was saying',
art:room(pal.sand||p)+win(pal.sand||p,820,30,280,220,{sun:[.4,.4,28],m:1})+desk(pal.sand||p,336,-300,1800,90)+G(560,336,1,R(-110,-170,220,160,'#cdbbd0',10)+R(-92,-154,184,120,'#0b0718',4)+R(-60,-12,120,12,'#a99bb0')+T(0,-86,'2009',34,'#7fd6cb'))+per(260,240,.84,{h:'bald',hair:'#cdbbd0',top:'#6b5fb0',gl:1})+mug(740,336,1),
p:['Now you are on the other side. You look after the network of a town hall, and you look at what has gone out since Monday.'],
task:{type:'tap',q:'Which line needs you today?',rows:[
{t:'x 9',b:'The mayor\'s computer talks to a video call service',s:'many different addresses in a short time',r:'zoom.exe UDP 8801 -> 9 peers',why:'It also talks to many machines, and that is why these rules get it wrong at times. Look at which program it is: it is a meeting.'},
{t:'x 71',b:'The computer of the archive talks to one address, every 40 minutes',s:'188.166.101[.]148',r:'ARCHIVE-02 UDP -> 188.166.101[.]148 every 40m',hit:1},
{t:'x 2',b:'The printer looks for updates',s:'at its manufacturer',r:'PRN-1 443 -> vendor',why:'It has been doing so since 2016, and has never found any.'}],
won:'That one. It is the lighthouse of the defenders. It is not attacking you: it is the notice that the computer of the archive has been infected for years. It is the machine itself that confesses.'},next:'Take care of the archive'},
{when:'Wednesday 2 September, 09:40',h:'"But the network has already fallen, hasn\'t it?"',alt:'Five doors',nice:'cured the machine, and not only the news',
p:['The mayor has read in the newspaper that Sality no longer exists. He is right about the network. The computer of the archive has not read the newspaper.'],
task:{type:'fix',btn:'Do it',acts:[['mem','Save its memory and the suspicious programs'],['re','Install it again, from a clean copy'],['usb','Review the USB drives that have passed through it'],['sig','Check the signature of the programs in the shared folder'],['ask','Ask whether anybody has sent coins to an address that they copied'],['blk','Block the lighthouse']],
stand:[['re','The archive','Clean, and with a Windows from this century.','The virus lives inside its programs. The network has fallen, and it goes on infecting.'],['usb','The USB drives','Two of eleven were infected. They no longer are.','There are eleven in a drawer, without a label. One of them is going to visit another computer.'],['sig','The shared folder','You found three programs whose signature does not match. Out.','A program infected in the folder of everybody is a very sociable program.'],['ask','The addresses that change','Somebody in accounts had noticed it. It is noted down.','One of its tools changed the address of the wallet when you copied it. Nobody has been asked.']],
all:'Now it is over for the town hall as well.',note:{blk:'You blocked the lighthouse. It was the only one who was going to warn you if there was another infected computer.',mem:'You saved the memory. When they ask you since when, you will be able to answer.'}}}],
truth:[['A network without a boss.','The orders were signed, but the lists of neighbours were not. The defenders entered through there.','K3 looks for programs that talk to too many machines.','kql/k3'],
['A computer that talks to the lighthouse.','It is infected. The connection is the notice.','K1 looks for that address.','kql/k1'],
['Safe mode does not work.','The virus deleted it, so that you could not clean.','Sigma 04 sees somebody touch it.','sigma/04'],
['A network that has fallen.','The infected programs are still there, one by one.','Hunt H2 looks for them.','hunts/peak_h2']],
rule:'sigma/01',ruleP:'It is perhaps the easiest rule of the year: only an infected computer calls the lighthouse.',
keep:['If the front door is well locked, look at the list of guests.','That a network falls does not clean any computer.','Do not block the one who is warning you.'],
real:'the Sality network, born in 2003, more than 33,000 infected machines, the check every 40 minutes, the signed orders and the poisoned lists. CrowdStrike, the FBI, the US Department of Justice and Shadowserver carried out the operation on 31 August 2026.',
made:'the meeting, the town hall, the mayor and the computer of the archive. The drawing shortens the time: the real network took longer to forget.'});
})();
