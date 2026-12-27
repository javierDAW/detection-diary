(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,shadow,beam,desk,mon,mug,lamp,plant,per,lap,lines,key,lock}=A,p=pal.violet;
const cal=(x,y,s,mark=17,o={})=>G(x,y,s,R(-190,-190,380,380,'#160a28',16)+R(-180,-180,360,360,'#f7ecdc',12)+P('M-180-168q0-12 12-12h336q12 0 12 12v62h-360z','#ff5b36')+T(0,-128,o.m||'September',38,'#170d1f','font-weight="700"')+Array.from({length:30},(_,i)=>{const c=i%7,r=Math.floor(i/7),X=-150+c*50,Y=-70+r*50;return R(X-19,Y-19,38,38,i===mark?'#170d1f':'#e4d6cb',6)+(i===mark?devil(X,Y+15,.115,'#ff5b36','#170d1f'):T(X,Y+6,i+1,16,'#170d1f'))}).join('')+[-110,110].map(q=>R(q-7,-206,14,40,'#160a28',7)).join(''));
const evs={x:[88,212,336,460,584,708],y:[118,208,298,388]};
const grid=R(0,0,800,450,'#f7ecdc')+R(0,0,800,64,'#ff5b36')+T(400,42,'Public calendar: "Team lunches"',26,'#170d1f','font-weight="700"')+[['Mon','Tue','Wed','Thu','Fri','Sat']].flat().map((d,i)=>T(evs.x[i],92,d,17,'#170d1f')).join('')+evs.y.map(y=>evs.x.map(x=>R(x-56,y-12,112,78,'#eaddd2',8)).join('')).join('')
 +[[0,0,'Lunch','14:00','#c08af0'],[2,1,'Birthday','all day','#7fd6cb'],[3,2,'Toria sync','00:00','#ffb067'],[4,0,'Football','20:00','#7fd6cb'],[1,3,'Lunch','14:00','#c08af0']].map(([c,r,n,h,f])=>R(evs.x[c]-50,evs.y[r],100,54,f,7)+T(evs.x[c],evs.y[r]+24,n,17,'#170d1f','font-weight="700"')+T(evs.x[c],evs.y[r]+43,h,14,'#170d1f')).join('');
play({title:'An appointment every day',dek:'Your computer has an appointment on somebody else\'s calendar. It has never missed one.',
alt:'A large wall calendar at night. In one of its squares there are two eyes and two horns.',
cover:room(p,606)+glow(880,330,430,380,'#c08af0',.35)+`<g transform="rotate(3 910 320)">${cal(920,316,1.18)}</g>`+L('M918 20V70','#160a28',8)+C(918,30,9,'#ffc27d'),
who:{h:'long',hair:'#1d0e33',top:'#8a3fa8',skin:'#d99a7a'},
scenes:[
{when:'Monday 14 September, 18:30',h:'A new wallet',alt:'A desk at dusk with a laptop showing a coin.',nice:'noticed what the application took off',
art:room(p)+win(p,60,30,320,230,{sun:[.5,.6,34],m:1,seed:5})+desk(p,336,-300,1800,90,'#2d1259','#c08af0')+lap(640,328,1.45,C(112,66,40,'#ffc27d')+T(112,80,'T',42,'#170d1f','font-weight="700"'))+per(930,240,.84,{h:'long',hair:'#1d0e33',top:'#8a3fa8'})+mug(430,336,.9,'#ff5b36'),
p:['Your friend Noa collects cryptocurrency as others collect stamps. She has installed Toria, a new wallet for Mac. It has a beautiful website, and people talk about it on social networks.','It opened without asking anything. "Others always ask me whether I am sure," she says.'],
hint:'When you download something, macOS puts a mark on it: "this comes from the internet". Because of that mark, it asks you before it opens it for the first time.',
task:{type:'pick',q:'Why did it not ask her?',o:[
['Because Apple has checked it.','It could be. But then the question also appears, with other words. What is strange is the silence.'],
['Because the application took off its own mark.','Yes. The first thing that it did was to clean itself: xattr -cr. Whoever takes off that mark does not want to be asked about.',1],
['Because Noa has already used it.','It was the first time. That is precisely when it has to ask.']],
after:film(1,2)},next:'See what it does at night'},
{when:'Tuesday 15 September, 00:00',h:'It looks at the calendar',alt:'A dark room lit by a laptop screen.',nice:'saw who was reading the calendar',
art:room(p,340)+win(p,820,30,300,220,{stars:1,moon:[.5,.4,28],m:1,city:.5,seed:7})+desk(p,336,-300,1800,90,'#1d0e33','#c08af0')+glow(560,260,320,200,'#c08af0',.5)+lap(560,328,1.5,cal(112,68,.34,17),'#2d1259')+devil(250,336,.9,'#160a28','#ff8a4c'),
p:['Noa leaves the Mac on at night. At midnight, exactly, it wakes up. You look at the connections of that minute. All of them go to well-known places.'],
task:{type:'tap',q:'Which one makes no sense?',rows:[
{t:'00:00',b:'The Calendar application updates itself',s:'to Apple',r:'Calendar -> p52-caldav.icloud.com',why:'It is its job, and it is at home.'},
{t:'00:00',b:'A script reads a public calendar',s:'to Apple',r:'zsh -> curl https://p[..]-caldav.icloud[.]com/published/2/...',hit:1},
{t:'00:01',b:'Time Machine makes a copy',s:'to the disk in the drawer',r:'backupd -> /Volumes/Backup',why:'Every night. It is one of the few things that works without anybody thanking it.'},
{t:'00:02',b:'The browser checks whether there is a new version',s:'to its manufacturer',r:'GoogleUpdater -> update server',why:'The browser asks for itself. It is what it says it is, and it lives in its folder.'}],
won:'That one. The address is good, it is Apple\'s. What is strange is who asks: people open a calendar with the Calendar. A script does not have lunches.',
after:film(3,3,'Orders on a calendar')},next:'Open that calendar'},
{when:'Tuesday 15 September, 09:10',h:'Somebody else\'s calendar',alt:'Two people in front of a wall calendar.',nice:'found the event that was not an event',
art:room(p,350)+cal(600,190,.86,17)+per(300,250,.86,{h:'short',hair:'#3a1d2c',top:'#2f6f73',gl:1})+per(900,250,.86,{h:'long',hair:'#1d0e33',top:'#8a3fa8',o:1}),
p:['It is public, so you can open it as well. It is called "Team lunches", and it seems to belong to an office.'],
task:{type:'map',q:'One of these events is not for people. Tap it.',w:800,hh:450,svg:grid,rows:[
{b:'Monday lunch',x:88,y:146,d:104,why:'Lunch, at two. In the description it says: "whoever comes last pays".'},
{b:'Birthday',x:336,y:236,d:104,why:'Somebody\'s birthday. In the description there is a cake.'},
{b:'Toria sync',x:460,y:326,d:104,hit:1},
{b:'Football',x:584,y:146,d:104,why:'A match on Friday at eight. No need to investigate.'},
{b:'Tuesday lunch',x:212,y:416,d:104,why:'Another lunch. They eat a lot in this office.'}],
won:'That one. At midnight, and with a description that is not a sentence: it is a script. The Mac of Noa reads it and runs it. If the operator wants something else tomorrow, it is enough to edit the event.',
after:film(4,5,'What came next')},next:'Save what can be saved'},
{when:'Tuesday 15 September, 09:40',h:'Before she turns it off',alt:'Five doors',nice:'changed everything that the Mac knew',
p:['One of the pieces that it left is called Finder, like the program for opening folders. Another asked Noa for her password in a window, last night, and she typed it.'],
task:{type:'fix',btn:'Help Noa',acts:[['net','Disconnect the Mac from the network, and leave it on'],['wal','Move the money to a new wallet, from another device'],['pw','Change the passwords of the keychain, from another device'],['dev','Change the keys for programming and the cloud'],['fin','Look for the false Finder, and what makes it start'],['led','Install the application of her hardware wallet again, from the manufacturer'],['ic','Block iCloud at home']],
stand:[['wal','The money','In another wallet, with new keys. The old one is empty when they arrive.','The keys of the wallet travelled last night. It is a race.'],['pw','The keychain','All the passwords changed, from her phone.','They have the file, and the password that opens it.'],['dev','The keys of her work','Changed. She programs for two clients, who did not know that they were in this story.','Noa programs for two clients. Their servers also open with what was on this Mac.'],['fin','The guest','Out. There was a Finder in her user folder. The good one lives in the system.','There is still somebody called Finder who starts with the computer.'],['led','The copy of her wallet application','Installed again from the manufacturer.','In this attack they changed that application for another that looks the same. The next time, she will type the recovery phrase into it.']],
all:'You have arrived in time at everything. Noa is going to buy you lunch.',note:{ic:'You blocked iCloud too. She has lost her photos, her calendar and her patience, and the operator can use another service tomorrow.'}}}],
truth:[['A wallet with a beautiful website.','It did not exist. It was only the first of six stages.','Sigma 02 sees an application take off its own mark.','sigma/02'],
['Traffic to Apple at midnight.','The orders were in the description of an event, on a public iCloud calendar.','Sigma 01 looks for programs that read calendars and are not the Calendar.','sigma/01'],
['A window that asks for the password.','It checked on the spot whether it was the good one, and with it opened the keychain.','Hunt H1 joins the pieces.','hunts/peak_h1'],
['Finder.','The guest had that name, and started with the computer.','Sigma 04 finds Finders that live outside the system.','sigma/04']],
rule:'sigma/01',ruleP:'The address is good and the traffic is encrypted, so only the process gives it away.',
keep:['When something does not ask you, ask yourself why.','A good address does not say anything about who is calling it.','If your computer has an appointment, find out with whom.'],
real:'the false wallet called Toria, the six stages, the public iCloud calendar with the orders in the description, the false Finder, the window for the password and what it takes: keychain, wallets, messages and programming keys. Kaspersky published it on 24 September 2026.',
made:'Noa, the "Team lunches" calendar, the hour of midnight and the rest of the events.'});
})();
