(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,desk,mon,rack,mug,lamp,per,lines,plant,lap,clock,paper}=A,p=pal.teal;
const mirror=(x,y,w,h,q)=>R(x-24,y-24,w+48,h+48,'#8a5a2c',w/2+24)+R(x-12,y-12,w+24,h+24,'#ffc27d',w/2+12)+`<clipPath id="mir">${R(x,y,w,h,'#000',w/2)}</clipPath><g clip-path="url(#mir)">${R(x,y,w,h,'#1f4a55')}${q}</g>`+P(`M${x+w*.2} ${y+h*.3}l${w*.22}-${h*.16}M${x+w*.2} ${y+h*.42}l${w*.34}-${h*.25}`,'none','stroke="#fff" stroke-width="7" stroke-linecap="round" opacity=".25"');
const me={h:'bun',hair:'#5a2433',skin:'#d99a7a',top:'#a5563f'};
const pg=(v)=>{const y=60;const box=(x,t,s)=>R(x,40,190,210,'#0e1f26',10)+T(x+95,30,t,17,'#ffd9a8','font-weight="700"')+(s||'');
 const sheet=(x,bad)=>G(x,150,1,R(-46,-60,92,120,'#f7ecdc',5)+lines(-32,-42,60,5,'#8f7f90',18,.6)+(bad?R(-46,-60,92,22,'#ff5b36',4)+T(0,-44,'hidden piece',13,'#170d1f','font-weight="700"'):''));
 const x=115+v*28.5;return`<svg viewBox="0 0 800 280" role="img" aria-label="The page travels from the disk to the visitor">${R(0,0,800,280,'#163039')}${box(20,'Disk')}${box(305,'Memory of the server')}${box(590,'The visitor')}${L('M210 150H305M495 150H590','#4c8a99',5,'stroke-dasharray="4 12"')}${sheet(x,v>=10)}</svg>`};
play({title:'The page that is clean on disk',dek:'You compare the file with a good copy, and they are identical. The page that people receive is not.',
alt:'A person looks at herself in a big gold mirror. The reflection has horns and orange eyes.',
cover:room(p,606)+glow(930,320,380,340,'#7fd6cb',.3)+mirror(790,70,300,460,devil(940,530,1.4,'#0b151b','#ff8a4c'))+per(660,520,1.15,{...me,o:1})+desk(p,640,-300,1800,120,'#1f4a55','#4c8a99'),
who:{...me},
scenes:[
{when:'Tuesday 8 September, 09:00',h:'The same, letter by letter',alt:'Two sheets of paper side by side under a lamp.',nice:'did not trust only the disk',
art:room(p)+desk(p,336,-300,1800,90)+paper(500,190,1.35,6,-3)+paper(720,190,1.35,6,3)+T(610,205,'=',70,'#ffd9a8','font-weight="700"')+lamp(320,336,1.1)+per(960,240,.84,me)+plant(150,336,.9),
p:['You look after an F5 appliance: the portal through which the workers from outside come in. In March it had a serious flaw, and it took you two weeks to update it.','Yesterday an analysis was published about an implant for these appliances. You take the three pages of the portal and compare them with the originals.'],
body:term('$ sha256sum webtop_popup_css.php   original   portal\n  9f41c2...e07   9f41c2...e07   OK\n! 3 files checked, 3 identical'),
hint:'A hash is the fingerprint of a file. If a single letter changes, the fingerprint is another one.',
task:{type:'pick',q:'What have you proved?',o:[
['That the portal is clean.','It is what the person who wrote this wants you to say in the meeting.'],
['That the files on the disk are clean.','Exactly that, and nothing more. Between the disk and the visitor there is still a way to go.',1],
['Nothing. A hash can be falsified.','In practice, no. The proof is good. The problem is what you are asking it.']]},next:'Follow the page'},
{when:'Tuesday 8 September, 09:30',h:'Follow the page all the way',alt:'A rack of servers with a glowing middle.',nice:'found the moment in which the page changes',
art:room(p)+rack(220,70,170,266,{seed:4,f:'#0b151b',u:'#1f4a55'})+rack(800,70,170,266,{seed:8,f:'#0b151b',u:'#1f4a55'})+L('M400 200H790','#ffc27d',6,'stroke-dasharray="4 16"')+devil(600,300,.95,'#0b151b','#ff8a4c'),
p:['A page is not born on the screen of the visitor. The server reads it from the disk, prepares it in its memory and hands it over.'],
task:{type:'scrub',q:'Move the page from the disk to the visitor. Stop where it stops being the original.',btn:'It changes here',n:20,from:0,hit:[8,13],frame:pg,lab:v=>v<7?'Reading the disk':v<14?'In memory':'On its way to the visitor',
early:'Here it is still identical to the original. That is what your hash has seen.',late:'It is already bad here. But where did it become so? Go back a little.',
won:'There, in the memory. The implant lives inside the web server. When it reads one of those three pages, it puts a hidden piece in front. It never writes it to the disk.',
after:film(2,4)},next:'Look at the answers'},
{when:'Tuesday 8 September, 10:10',h:'A style sheet with a strange code',alt:'A monitor with a list of answers.',nice:'saw the 201 that should be a 200',
art:room(p)+desk(p,336,-300,1800,90)+mon(420,44,360,226,[0,1,2,3,4].map(i=>R(30,26+i*36,270,20,i===3?'#ff5b36':'#1f4a55',4)).join(''),'#0b151b','#0e1f26')+per(220,240,.84,me)+mug(860,336,1),
p:['If the page is only bad while it travels, then it has to leave a trace in the answers. You open the log of the portal.'],
hint:'Every answer carries a number. 200 means "here you are". 201 means "I have created what you asked me for".',
task:{type:'tap',q:'Which answer does not make sense?',rows:[
{t:'200',b:'The home page',s:'text/html',r:'GET /my.policy 200 text/html',why:'"Here you are, the home page." All in order.'},
{t:'200',b:'The style sheet of the portal',s:'text/css',r:'GET /public/include/css/apm.css 200 text/css',why:'A style sheet, with a 200. That is what it should look like.'},
{t:'201',b:'A style sheet, in answer to data that somebody sends',s:'text/css, from a page in PHP',r:'POST /vdesk/webtop_popup_css.php3 201 text/css',hit:1},
{t:'302',b:'Sent to the sign-in page',s:'without content',r:'GET / 302 /my.policy',why:'"Go over there." It happens to everybody who arrives without a session.'}],
won:'That one. "I have created something", and what it gives is a style sheet. Nobody creates a style sheet by asking for it. Orders go in the question, and results come back dressed as colours and fonts.',
after:film(5,5)},next:'Decide'},
{when:'Tuesday 8 September, 11:00',h:'"We update it, and that is that"',alt:'A person at a counter with three boxes.',nice:'did not trust the update',
art:room(p)+desk(p,300,340,520,130,'#1f4a55','#4c8a99')+A.box(440,300,.9)+A.box(600,300,.9,'#ff8a4c')+A.box(760,300,.9)+per(980,240,.86,me)+clock(180,160,64,11,0),
p:['Your colleague proposes something reasonable: install the last version and restart. Everything that lives in memory disappears.'],
task:{type:'order',q:'Tap the steps in order.',o:['Restart it','Save the memory','Rebuild it from an image that you have just downloaded','Isolate it from the network'],ok:[3,1,0,2],
why:{0:'It would disappear, and with it the only proof. It has never been on the disk.',1:'Yes, and soon. But first close: right now they can be on the other side.',2:'It is what will really cure it. Before that, save what you will not be able to see afterwards.'},
won:'That is it. And the last one matters: the implant had also got into the image that the appliance keeps for the next update. If you update with that one, you install it yourself.',
after:film(6,6,'Why updating was not enough')}}],
truth:[['Three identical files.','The hidden piece was put in front in the memory, when the page was read.','Hunt H1 compares the memory with the disk.','hunts/peak_h1'],
['A style sheet with a 201.','It was the answer to an order.','Sigma 03 looks for that combination.','sigma/03'],
['An appliance with less protection.','SELinux was in its way, and it relaxed it.','Sigma 04 sees that change.','sigma/04'],
['A new version.','The image for the next update was also poisoned.','Sigma 02 finds the files that it leaves behind.','sigma/02']],
rule:'sigma/03',ruleP:'You do not need to see the memory. It is enough to read the answers, and to know that a style sheet does not get created.',
keep:['A test only answers the question that you ask it.','What lives in memory dies when you restart. Save it first.','An up-to-date version does not prove that the appliance is clean.'],
real:'the implant that Sophos and ESET described in September 2026 (PoisonedRefresh), the serious flaw of F5 from March (CVE-2025-53521), the three pages changed in memory, the 201 that pretends to be a style sheet and the poisoned update image.',
made:'your portal, the hashes, the lines of the log and the two weeks that it took you to update.'});
})();
