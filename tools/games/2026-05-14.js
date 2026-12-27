(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,desk,mon,mug,lamp,plant,per,lap,box,key,lines,paper}=A,p=pal.moss;
const worm=(x,y,s)=>G(x,y,s,[[230,40,54],[165,20,58],[95,34,62],[25,10,66]].map(([a,b,r],i)=>C(a,b,r,i%2?'#ff8a4c':'#ff7043')+C(a-r*.25,b-r*.3,r*.2,'#ffc27d','opacity=".5"')).join('')+C(-55,-40,84,'#ff5b36')+P('M-112-98q-26-40-6-84 14 40 48 58zM2-104q30-34 16-80-18 36-50 50z','#ff5b36')+P('M-102-62l44 14-40 18zM-6-62l-40 14 36 18z','#170d1f')+P('M-92 0q36 34 78 0-38 14-78 0z','#170d1f'));
const pass=(x,y,s,r)=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">${R(-90,-120,180,240,'#2f6f73',12)}${C(0,-36,40,'none','stroke="#ffc27d" stroke-width="7"')}${L('M-18-36l12 14 26-28','#ffc27d',9)}${T(0,40,'OFFICIAL',26,'#ffc27d','font-weight="700"')}${R(-50,64,100,9,'#ffc27d',4)}${R(-34,84,68,9,'#ffc27d',4)}</g>`;
const locker=(x,y,s)=>G(x,y,s,R(-110,-260,220,260,'#8a5a3c',8)+R(-98,-248,196,236,'#6d3b38',4)+[0,1,2].map(i=>R(-98,-172+i*78,196,8,'#8a5a3c')).join('')+box(-46,-172,.42)+box(40,-172,.42)+box(-40,-94,.42)+box(44,-94,.42,'#ff5b36')+box(-10,-16,.42));
play({title:'The worm with papers',dek:'The certificate is authentic. It was made at the official factory. And inside, there is a worm.',
alt:'An orange worm with horns shows an official passport at a border counter.',
cover:room(p,606)+glow(880,340,380,300,'#ffe9b8',.35)+worm(800,470,1.12)+R(-300,560,1800,180,'#1c3b2f')+R(-300,560,1800,12,'#4c7f63')+pass(1020,440,1,8)+R(600,600,600,60,'#234a3a',4)+T(900,642,'PAPERS, PLEASE',30,'#cfe3d5','font-weight="700" letter-spacing="4"'),
who:{h:'short',hair:'#d9a441',skin:'#e8b898',top:'#3f7a60'},
scenes:[
{when:'Tuesday 12 May, 09:05',h:'Everything has its papers',alt:'A programmer at a desk with two monitors.',nice:'did not confuse the origin with the goodness',
art:room(p)+win(p,820,30,300,220,{sun:[.4,.4,30],m:1})+desk(p,336,-300,1800,90)+mon(480,60,300,200,pass(140,90,.62,0),'#0e1814','#13201b')+per(300,240,.86,{h:'short',hair:'#d9a441',skin:'#e8b898',top:'#3f7a60'})+mug(850,336,1),
p:['Last night, a worm got into hundreds of libraries for programmers. Your team updated yesterday at 21:30. Your boss asks whether you need to worry.','You check the certificate of the library that you installed.'],
body:term('$ npm audit signatures\n  @tanstack/router   verified signature\n  built by:   TanStack, official release\n  built from: the official repository\n  1 package has a valid certificate'),
hint:'That certificate says who built a program and where. It is called provenance, and it is a good idea.',
task:{type:'pick',q:'What do you tell him?',o:[
['That we are fine: it is authentic.','It is authentic. And it is bad. The two things at the same time.'],
['That the certificate says where it comes from, and not what is inside.','Yes. The worm did not falsify the papers. It got into the factory, and the factory gave it the papers.',1],
['That the certificate is false.','You can check it as many times as you like. It is good.']]},next:'How did it get into the factory?'},
{when:'Monday 11 May, a few hours earlier',h:'A shared cupboard',alt:'A cupboard with boxes, one of them orange, and two robots.',nice:'found the shelf that two strangers shared',
art:room(p)+desk(p,336,-300,1800,90)+locker(600,336,1.05)+[[250,'#7fd6cb'],[950,'#ffc27d']].map(([x,c])=>G(x,330,.95,L('M0-150V-182','#8791a5',6)+C(0,-188,9,c)+R(-62,-150,124,96,'#cdd6e2',22)+R(-46,-132,92,50,'#170d1f',14)+C(-20,-107,9,c)+C(20,-107,9,c)+R(-48,-46,96,60,'#aab6c8',16))).join(''),
p:['The project is open: anybody can propose a change. A robot tries it out, without permission to publish. Another robot, with all the permissions, prepares the versions.','A stranger proposed a change. Nobody accepted it.'],
task:{type:'map',q:'How did something that nobody accepted get to the release?',w:800,hh:400,svg:R(0,0,800,400,'#13201b')+[[110,90,'A stranger\'s change'],[110,310,'Robot that tries things']].map(([x,y,t])=>R(x-90,y-44,180,88,'#234a3a',10)+T(x,y+6,t,16,'#cfe3d5')).join('')+locker(400,330,.8)+T(400,364,'Cupboard',18,'#cfe3d5')+R(600,266,180,88,'#234a3a',10)+T(690,316,'Robot that publishes',16,'#cfe3d5')+R(600,46,180,88,'#234a3a',10)+T(690,96,'Accept the change',16,'#cfe3d5')+L('M110 134V264M200 300L300 250M490 250L600 300','#4c7f63',5,'stroke-dasharray="4 12"'),rows:[
{b:'The proposal',x:110,y:90,d:110,why:'Anybody can propose. It is how open projects work, and it is all right.'},
{b:'The robot that tries',x:110,y:310,d:110,why:'It ran the code of a stranger, which is its job. It has no permission to publish. So far, no harm done.'},
{b:'The button to accept',x:690,y:90,d:110,why:'Nobody pressed it. The project\'s log is clean.'},
{b:'The cupboard',x:400,y:226,d:180,hit:1}],
won:'The cupboard. The two robots keep pieces there so as not to repeat work. The one that cannot do anything left a box, and the one that can do everything opened it. Inside its memory was the pass for publishing.',
after:film(1,4)},next:'There is something else on the computer'},
{when:'Tuesday 12 May, 09:40',h:'Your colleague already has her finger on it',alt:'A person about to press a big button.',nice:'did not press the button',
art:room(p)+desk(p,336,-300,1800,90)+G(640,250,1,R(-80,-30,160,116,'#170d1f',12)+C(0,0,62,'#7a1f2c')+C(0,-8,54,'#ff5b36','class="lit"')+T(0,2,'CANCEL',22,'#fff','font-weight="700"'))+per(400,240,.88,{h:'curly',hair:'#170d1f',skin:'#8a5a3c',top:'#c33a2a'})+devil(940,336,.9,'#0e1814','#ff8a4c'),
p:['Leire installed that library. The worm takes keys, so she does what we all have learned: she is going to cancel hers on GitHub. You ask her for ten seconds. You look at what is running on her computer.'],
task:{type:'tap',q:'What tells you that she must not press it yet?',rows:[
{t:'1 min',b:'gh-token-monitor',s:'asks GitHub every minute whether her key is still valid',r:'~/.config/systemd/user/gh-token-monitor.service  poll=60s  on_revoke: rm -rf ~/',hit:1},
{t:'5 min',b:'The mail application',s:'looks for new messages',r:'thunderbird poll=300s',why:'It looks for messages. It is the only thing that it wants from you.'},
{t:'1 day',b:'The system updates',s:'looks for new versions',r:'apt-daily.timer',why:'Once a day, from the system itself. Nothing strange.'}],
won:'Stop! It is a guard. If one day the key is no longer valid, it will know that you have discovered it, and will delete her whole folder. The correct reaction was the trigger.',
after:film(5,6)},next:'Disarm it'},
{when:'Tuesday 12 May, 09:43',h:'First the guard',alt:'Hands over a small device with wires.',nice:'disarmed it in the right order',
art:room(p)+desk(p,336,-300,1800,90)+glow(600,250,280,160,'#ff8a4c',.35)+G(600,260,1,R(-130,-60,260,130,'#170d1f',14)+R(-104,-38,120,60,'#0e2a1c',6)+T(-44,4,'00:41',34,'#ff5b36','font-weight="700"')+L('M40-20q40-60 60 10t-30 50','#ff5b36',8)+L('M40 0q60-10 50 40','#7fd6cb',8)+L('M40 20q30 40 70 20','#ffc27d',8)),
p:['It asks every minute. There are forty-one seconds left until the next question, and right now the answer is still "yes, it is valid".'],
task:{type:'order',q:'Tap the four steps in order.',o:['Cancel the keys, from another computer','Stop and remove gh-token-monitor','Cut the network of Leire\'s computer','Look at whether anything of yours was published with her key'],ok:[2,1,0,3],
why:{0:'Boom. At the next question, GitHub would say "it is no longer valid", and her folder would disappear.',1:'It is the heart of the matter. But with the network cut, it cannot ask anything while you work.',3:'It matters a lot: the worm uses the keys to publish itself in other projects. But the key still works.'},
won:'That is it. Without a network, there is no question. Without a guard, there is no bomb. And now yes, you cancel the keys. Leire breathes. She has not yet made a copy of her photos, by the way.'}}],
truth:[['A certificate in order.','The official factory built it, with a bad piece that was in its cupboard.','This query looks for what was installed during those hours.','kql/mini_shai_hulud_attack'],
['A library that is installed.','While it was being installed, it read more than a hundred places where keys are kept.','This one sees somebody read four or more in a row.','kql/mini_shai_hulud_cred'],
['A Python file in the temporary folder.','It was the second part of the attack.','This rule sees it run.','sigma/mini_shai_hulud_trans'],
['A service with the name of a tool.','It was watching whether you cancelled the key.','This one is the first that you have to look for.','sigma/mini_shai_hulud_gh']],
rule:'sigma/mini_shai_hulud_gh',ruleP:'Look for this before you touch any key. It decides the order of everything else.',
keep:['A certificate says where something comes from, and not whether it is good.','Two robots with different permissions should not share a cupboard.','Before you do the right thing, look at who is watching.'],
real:'the attack of 11 May 2026 at 19:20 UTC, with more than 170 packages and 404 versions, the shared cupboard of TanStack, the valid certificates and the guard gh-token-monitor, which asks every minute and deletes the folder if the key is cancelled.',
made:'your boss, Leire, the forty-one seconds and the output of the first command, which is simplified. The clock with wires does not exist: the real one is a line in a text file.'});
})();
