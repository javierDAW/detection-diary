(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,hills,devil,desk,mon,mug,lamp,plant,per,lap,ph,key,rnd}=A,p=pal.night;
const wifi=(x,y,s,c)=>G(x,y,s,L('M-60-40Q0-96 60-40M-38-14Q0-50 38-14M-16 10Q0-4 16 10',c,13)+C(0,30,10,c));
const hotel=(x,y,s)=>{const r=rnd(5);let w='';for(let j=0;j<6;j++)for(let i=0;i<5;i++){const on=r()>.45,X=-150+i*66,Y=-440+j*64;w+=(j===2&&i===3)?R(X,Y,38,44,'#ff5b36',3,'class="lit"')+devil(X+19,Y+42,.15,'#0b0718','#ff5b36'):R(X,Y,38,44,on?'#ffd9a8':'#2a2147',3)}
 return G(x,y,s,R(-180,-470,360,470,'#3a3163',6)+R(-196,-484,392,20,'#241c42',4)+w+R(-190,-52,380,14,'#ff5b36',3)+R(-46,-40,92,40,'#ffd9a8')+R(-2,-40,4,40,'#241c42')+R(-120,-560,240,66,'#1c1530',8)+T(0,-512,'HOTEL',48,'#ffd9a8','font-weight="700" letter-spacing="6" class="lit"'))};
const her={h:'long',hair:'#3a1d2c',skin:'#d99a7a',top:'#a5563f'};
play({title:'The hotel wifi',dek:'Eleven at night, a tired traveller and a page that will not let her through. "Update your browser."',
alt:'A tall hotel at night with a lit sign. In one of the windows, orange, there is a horned figure. Waves of wifi come out of the roof.',
cover:sky(p,-300,0,1800,620)+A.stars(0,0,1200,360,60,9)+C(640,150,44,'#fff3dc')+hills(560,'#1c1530',4,50)+hotel(940,620,1.02)+wifi(1150,230,.8,'#ff8a4c')+wifi(730,230,.8,'#ff8a4c')+R(-300,616,1800,160,'#0b0718')+glow(940,640,260,50,'#ffd9a8',.6),
who:{h:'short',hair:'#6b5fb0',skin:'#e8b898',top:'#2f6f73'},
scenes:[
{when:'Tuesday 21 July, 23:05',h:'Room 412',alt:'A hotel room at night with a bed and a laptop.',nice:'did not paste anything',
art:room(p)+win(p,820,30,280,230,{stars:1,moon:[.5,.35,26],m:1,seed:4,lit:'#ffd9a8'})+R(120,250,420,86,'#f7ecdc',14)+R(100,170,30,166,'#6d3b38',8)+R(150,222,110,44,'#fff',14)+R(270,262,270,74,'#6b5fb0',10)+lamp(620,336,.9)+per(400,200,.74,{...her,sad:1})+lap(420,274,.7,R(20,20,184,20,'#ff5b36',3)),
p:['Your colleague Inés is travelling for work. She has to send a document before midnight. She connects to the wifi of the hotel, and calls you: "It is asking me for something strange."'],
body:sign('Your browser is out of date','<p>To continue to the internet, follow these steps:</p><p><b>1.</b> Press Windows and R. &nbsp; <b>2.</b> Press Control and V. &nbsp; <b>3.</b> Press Enter.</p>'),
hint:'A wifi like this one shows its own page before it lets you browse. The hotel, or whoever is inside its network, decides what that page says.',
task:{type:'pick',q:'What do you tell her?',o:[
['To do it, there is a hurry.','That line is not an update. It is an order that the page has left on her clipboard. She would run it with her own hands.'],
['To close it, and share the internet from her phone.','That is it. The document leaves at 23:40. An update never arrives through your clipboard.',1],
['To press Cancel and try again.','The page will come back. It is not hers: somebody has got into the network of the hotel and decides where everything leads.']],
after:film(1,4,'Before you can browse')},next:'"I had already done it"'},
{when:'Tuesday 21 July, 23:20',h:'"Well, it was the second time"',alt:'A phone call at night between two people.',nice:'asked what she had done before',
art:room(p)+R(590,0,20,420,'#0b0718')+per(330,240,.9,{...her,sad:1})+ph(460,220,.8,wifi(0,0,.4,'#ff5b36'),'#f7ecdc')+`<g transform="translate(610 0)">${R(0,0,700,420,'#163039')}${R(0,336,700,90,'#1f4a55')}</g>`+per(880,240,.9,{h:'short',hair:'#6b5fb0',skin:'#e8b898',top:'#2f6f73',hs:1}),
p:['There is a silence. "Last night I did do it," she says. "And then it asked me to type a code on the page of Microsoft. But that one was the good one, I looked at it carefully."'],
task:{type:'pick',q:'She is right: the page was the good one. What did she do by typing the code there?',o:[
['Nothing, if the page was authentic.','It is what makes this trick so good. She checked what they taught her to check.'],
['Give permission to somebody else\'s device.','Exactly. That code is for signing in on a television, for example. The television shows it, and you type it on your phone. This time, the television was the attacker\'s.',1],
['Give away her password.','She did not even type it. With the permission they do not need it.']],
after:film(6,6)},next:'What is left on the laptop'},
{when:'Friday 24 July, 09:10',h:'She is back at the office',alt:'A laptop on a table with a suitcase next to it.',nice:'found the guest with a number',
art:room(pal.dawn)+win(pal.dawn,80,30,320,220,{sun:[.6,.5,30],m:1})+desk(pal.dawn,336,-300,1800,90)+lap(610,328,1.5,[0,1,2,3].map(i=>R(18,16+i*28,188,18,i===2?'#ff5b36':'#cdbbd0',4)).join(''))+G(920,336,1,R(-60,-130,120,130,'#a5563f',10)+R(-24,-156,48,30,'none',8,'stroke="#6d3b38" stroke-width="8"')+R(-60,-90,120,8,'#6d3b38'))+per(300,240,.8,her),
p:['She did not send you the laptop until Friday. You disconnect it from everything and look at what starts by itself.'],
hint:'svchost.exe is a program of Windows, and there are always many open. The authentic one lives in System32.',
task:{type:'tap',q:'Tap the guest that came from the hotel.',rows:[
{t:'x 74',b:'svchost.exe',s:'C:\\Windows\\System32',r:'C:\\Windows\\System32\\svchost.exe (x74)',why:'Seventy-four, and all of them good. It is the favourite crowd for hiding in.'},
{t:'x 1',b:'OneDrive.exe',s:'C:\\Program Files\\Microsoft OneDrive',r:'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe',why:'It is in its place, and it is what it says.'},
{t:'x 1',b:'svchost32.exe, "Cloud Sync Service"',s:'AppData\\svchost32',r:'%APPDATA%\\svchost32\\svchost32.exe  svc="Cloud Sync Service"',hit:1},
{t:'x 1',b:'The printer program',s:'C:\\Program Files',r:'C:\\Program Files\\...\\hpstatus.exe',why:'It is here because it came with a printer that was thrown away in 2021. It is not guilty of anything else.'}],
won:'That one. The 32 makes it sound official. That program does not exist in any Windows.',
after:film(5,5)},next:'Get her out of there'},
{when:'Friday 24 July, 09:40',h:'In which order?',alt:'Inés gives a key to a colleague.',nice:'cleaned before changing the keys',
art:room(pal.dawn)+desk(pal.dawn,336,-300,1800,90)+per(420,240,.9,her)+per(780,240,.9,{h:'short',hair:'#6b5fb0',skin:'#e8b898',top:'#2f6f73'})+key(600,210,1.1,'#ffc27d',20),
p:['Inés wants to change her password at once, on that laptop. It is what we have always told her to do.'],
task:{type:'order',q:'Tap the four steps in order.',o:['Change the passwords, on another device','Stop what starts svchost32 by itself, and then remove it','Close the sessions, and remove the device that was authorized with the code','Turn off sign-in with a code for whoever does not use it'],ok:[1,2,0,3],
why:{0:'A new password does not remove the device that already has permission. And the guest goes on listening.',2:'Yes, and right after this. But while the guest is alive, it would see the new session too.',3:'It is what will prevent the next one. Inés is still in trouble now.'},
won:'That is the order. The guest, the open sessions, the keys, and then the door through which they came in, for everybody.',
after:film(7,7,'The one who came back with her')}}],
truth:[['A welcome page.','Somebody was inside the network of the hotel, and decided where each address led.','K1 looks for the domains that they used.','kql/captivecrunch'],
['An update.','It was an order on the clipboard, and she ran it.','Sigma sees the browser opened with remote control, to get its passwords.','sigma/proc_chocoshell'],
['The good page of Microsoft.','The code gave permission to the attacker\'s device.','This query looks for sign-ins with a code from strange places.','kql/device_code'],
['One more svchost.','With a 32 at the end, and in the folder of the user.','This rule looks for it by name.','sigma/proc_cornflake']],
rule:'kql/device_code',ruleP:'If nobody in your company signs in with a code, each result deserves a call. And if you can turn it off, even better.',
keep:['An update never arrives through your clipboard.','A code typed on the good page can also open the door to another.','In a strange wifi, your phone is a better network.'],
real:'the attacked networks of hotels and conference venues, the notice to update, the code on the authentic page of Microsoft, and the program svchost32 with its "Cloud Sync Service". Microsoft published it on 31 July 2026, and links it to the Russian group Midnight Blizzard.',
made:'Inés, room 412, the calls, the hours and the printer. No hotel has been named.'});
})();
