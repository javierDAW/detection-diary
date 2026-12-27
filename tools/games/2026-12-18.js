(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,shadow,beam,desk,mon,rack,mug,lamp,paper,lines,per,key,clock,grad}=A,p=pal.night;
const ped=(x,y)=>P(`M${x-92} ${y}h184v26h-184z`,'#4a3f7a')+P(`M${x-74} ${y+26}h148v200h-148z`,'#241c42')+P(`M${x-74} ${y+26}h34v200h-34z`,'#1a1433')+P(`M${x-92} ${y}h184v5h-184z`,'#ffd9a8');
const chip=(x,y,s)=>G(x,y,s,R(-150,-34,300,68,'#2f6f73',6)+[-120,-72,-24,24,72].map(q=>R(q,-20,40,40,'#0e0714',3)).join('')+Array.from({length:18},(_,i)=>R(-144+i*16.4,34,9,14,'#ffd9a8')).join(''));
const inside=R(0,0,800,480,'#120c22')+R(30,26,740,428,'#1f1738',16)+R(44,40,712,400,'#171030',12)
 +G(190,140,1,R(-104,-62,208,124,'#4a3f7a',10)+C(-28,0,48,'#cdbbd0')+C(-28,0,14,'#171030')+L('M62-40L4-4','#ffd9a8',9)+T(0,92,'Disk',22))
 +G(570,132,1,chip(0,0,.86)+T(0,78,'Memory',22))
 +G(400,320,1,R(-62,-62,124,124,'#6b5fb0',8)+R(-38,-38,76,76,'#171030',6)+Array.from({length:6},(_,i)=>R(-50+i*18,-76,8,14,'#ffd9a8')+R(-50+i*18,62,8,14,'#ffd9a8')).join('')+T(0,106,'Processor',22))
 +G(160,336,1,R(-84,-30,168,60,'#2f6f73',6)+R(-70,-16,34,32,'#0e0714',3)+R(-26,-16,34,32,'#0e0714',3)+R(18,-16,34,32,'#0e0714',3)+T(0,62,'Network card',22))
 +G(640,330,1,R(-70,-46,140,92,'#3a3163',8)+C(0,0,34,'#171030')+`<g class="turn">${P('M0-30q14 14 0 30-14-16 0-30zM0 30q-14-14 0-30 14 16 0 30zM-30 0q14-14 30 0-16 14-30 0zM30 0q-14 14-30 0 16-14 30 0z','#8f86c9')}</g>`+T(0,78,'Fan',22))
 +L('M294 140H434M400 246V200H520V176M244 336H336','#4a3f7a',5);
play({title:'The file that never changed',
dek:'Somebody became root on your server. The program they used is perfect, byte by byte.',
alt:'A sheet of paper on a museum pedestal, lit from below. The sheet is white and clean. Its shadow on the wall has horns.',
cover:room(p,606)+`<g class="dv" transform="translate(232 0)">`+beam(600,560,270,'#ffd9a8','#6a5fd0','#1f1a4a')+shadow(600,452,1.6,'#0f0a22','#ffd9a8','#0f0a22')+glow(600,540,170,34)+ped(600,556)+paper(600,496,.98,5,0)+`</g>`+R(24,150,10,300,'#4a3f7a',0,'opacity=".25"'),
who:{hair:'#2b2140',top:'#6b5fb0',gl:1},
scenes:[
{when:'Thursday 17 December, 02:10',h:'A shell with no owner',alt:'A dark server room. One small green light in every rack, and one orange.',nice:'found the shell with no owner at the first try',
art:room(p,340)+[60,220,380,700,860,1020].map((x,i)=>rack(x,70,130,274,{seed:i+2,bad:i===3?.4:0,f:'#0b0718',u:'#251c42'})).join('')+glow(765,210,150,170,'#ff5b36',.35)+per(600,250,.86,{hair:'#2b2140',top:'#6b5fb0',gl:1,o:1}),
p:['You are on call. The monitoring tool complains about web-07, a server that runs containers for several clients.','Somebody is root. You read the last twenty minutes of the machine, with the process list and the sign-in log side by side.'],
hint:'root is the account that can do anything on Linux. su is the program that turns you into root, if you know the password. Each time it works, it leaves a line in the sign-in log.',
task:{type:'tap',q:'One of these lines cannot be true. Tap it.',r:'Process events joined with auth.log. Tap the anomaly.',rows:[
{t:'01:52',b:'A timed task runs as root, and ends',s:'sign-in log: session opened and closed by cron',r:'cron[811]: pam_unix(cron:session): session opened for user root<br>parent=cron exe=/usr/bin/logrotate',why:'It is on the list of tasks, and it runs every night. root works a lot when everybody sleeps.'},
{t:'01:58',b:'The deployment account signs in with its key',s:'sign-in log: accepted key for deploy',r:'sshd[9120]: Accepted publickey for deploy from 10.0.4.12<br>parent=sshd exe=/bin/bash uid=1001',why:'A robot that brings new versions. It comes from its usual address, and it is not root.'},
{t:'02:03',b:'Ines uses sudo to look at a log',s:'sign-in log: ines, password correct',r:'sudo: ines : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/journalctl<br>parent=bash exe=/usr/bin/sudo',why:'Ines is your colleague, and she wrote it in the shift chat. There is a sign-in for each time that she was root.'},
{t:'02:07',b:'su opens a root shell for the account of a web page',s:'sign-in log: nothing',r:'parent=/bin/su exe=/bin/sh uid=0 auid=33(www-data)<br>auth.log: no pam_unix(su) record',hit:1},
{t:'02:09',b:'A container is restarted',s:'sign-in log: nothing, and it does not need one',r:'dockerd: container restart shop-front exit=137<br>parent=containerd-shim',why:'Containers restart without anybody signing in. The absence of a line is normal here. In which line is it not normal?'}],
won:'That one. su opened a root shell, and su did not write anything. It is as if somebody had gone through a door that always makes a noise, in silence.'},next:'Look at su'},
{when:'Thursday 17 December, 02:26',h:'The program is innocent',alt:'A desk with a monitor. On the screen, two identical sheets of paper and a green tick.',nice:'did not trust the hash',
art:room(p)+win(p,40,40,260,210,{stars:1,moon:[.6,.35,24],m:1,seed:6})+desk(p,336,-300,1800,90,'#2a2147','#6b5fb0')+mon(420,56,360,220,paper(112,104,.8,5)+paper(248,104,.8,5)+C(180,190,18,'#7fd6cb')+L('M171 190l7 8 13-16','#170d1f',5),"#0b0718","#6b5fb0")+mug(860,336,1.1,'#ff5b36')+lamp(330,336,.86),
p:['If su behaves strangely, perhaps somebody has changed it. You compare it with the original from the distribution.'],
body:term('$ sha256sum /bin/su\n4c1f...a90e  /bin/su\n\n$ dpkg --verify login\n(no output: every file is as it was delivered)'),
hint:'A hash is the fingerprint of a file. If one letter changes, the fingerprint is completely different.',
task:{type:'pick',q:'The fingerprint is correct. What do you conclude?',o:[
['su is clean, so the problem is somewhere else.','It is what the attacker would like you to think. su was clean, and the root shell came out of su. Both things are true.'],
['The hash tool has been changed too.','A good suspicion, and worth checking with a tool of your own. But this time the tool does not lie: it tells the truth about the wrong thing.'],
['The file on the disk is fine. That does not say what was executed.','Exactly. The check answered a question, and it was not yours.',1]],
after:'<p>Linux does not read a program from the disk each time. It keeps a copy in memory, and everybody runs that copy.</p>'+film(1,3,'Two copies of the same program')+'<p>A bug in the part of the kernel that sends encrypted traffic lets a normal user write on top of the copy in memory. The one on the disk is never touched.</p>'},next:'Find the other copy'},
{when:'Thursday 17 December, 02:41',h:'Open the machine',alt:'An open server seen from the side, with a torch that lights its parts.',nice:'knew where the altered copy was',
art:room(p,340)+P('M180 60h840v290H180z','#0b0718')+P('M200 78h800v254H200z','#251c42')+rack(226,96,230,214,{seed:4,f:'#1a1433',u:'#0b0718'})+G(700,190,1.1,chip(0,0,1))+R(520,264,460,44,'#0b0718',6)+P('M1200 420L820 150l120-60 420 250z','#ffd9a8','opacity=".22"')+devil(700,320,.34,'#0b0718','#ff8a4c'),
p:['You have a clean file and a root shell. The altered program is somewhere in this machine, and it will not be there for ever.'],
task:{type:'map',q:'Where is it? Tap the part.',w:800,hh:480,svg:inside,rows:[
{b:'Disk',x:190,y:140,d:180,why:'You have just looked there. The file is the good one, and it always was.'},
{b:'Memory',x:570,y:132,d:200,hit:1},
{b:'Processor',x:400,y:320,d:150,why:'The processor runs whatever it is given. It does not keep it: in an instant it is already doing another thing.'},
{b:'Network card',x:160,y:336,d:150,why:'Nothing travelled. The bug is in the code for encrypted traffic, but the attack happens inside the machine.'},
{b:'Fan',x:640,y:330,d:120,why:'It is only cooling. Although it may be the one who is working most tonight.'}],
won:'In the memory. The kernel keeps there the copy that everybody uses. The next person who runs su, with good or bad intentions, will use the altered one.',
after:film(5,6,'What the integrity check sees')},next:'Decide what to do'},
{when:'Thursday 17 December, 02:55',h:'The fix deletes the evidence',alt:'A large clock on the wall and a red switch below it.',nice:'saved the evidence before the repair',
art:room(p)+clock(600,150,104,2,55)+R(545,284,110,60,'#0b0718',8)+R(578,290,44,40,'#ff5b36',6)+per(330,250,.86,{hair:'#2b2140',top:'#6b5fb0',gl:1,o:1})+per(870,250,.86,{h:'long',hair:'#6b2f1c',top:'#2f6f73',skin:'#e8b898'}),
p:['Ines has found the fix: a new kernel. You have to restart to use it. "Shall I press the button?", she asks.','A restart empties the memory. The altered su will disappear, and so will the only proof that it existed.'],
hint:'The kernel is the heart of Linux. When you install a new one, the machine goes on using the old one until you restart.',
task:{type:'order',q:'Tap the four steps in the order in which you would do them.',o:['Restart with the corrected kernel','Copy the memory of the machine','Change the passwords and keys that were on it','Check which kernel is running, and not only which one is installed'],ok:[1,0,3,2],
why:{0:'If you restart now, the machine is healthy again and you will never know what happened. First, something else.',2:'If you change the keys while they can still become root, they will read the new ones as well.',3:'It is a good check, but it makes sense after the restart: the installed one and the one that is running are often different.'},
won:'That is the order. The memory first, because it is the only witness. Then the repair, and the proof that the repair is really working. And the keys at the end, when nobody can read them any more.'}}],
truth:[['A root shell without a sign-in.','The altered su does not reach the part of the program that writes in the log. That silence is the best clue of the case.','K2 looks for root shells under su without a sign-in record.','kql/k2'],
['A correct fingerprint.','The write only touches the copy in memory. Any tool that reads the disk will say that everything is fine.','Hunt H2 compares the cached program with the one on the disk.','hunts/peak_h2'],
['Encrypted traffic from a web page.','The bug needs the kernel encryption module, called tls. On a server that never uses it, seeing it load is a reason to look.','Sigma 01 sees the module wake up.','sigma/01'],
['A container.','According to its discoverer, from a normal Docker container it is possible to reach root on the host, if the module was already loaded.','Hunt H3 lists the container hosts at risk.','hunts/peak_h3']],
rule:'kql/k2',ruleP:'It looks for root shells that come out of su and have no sign-in behind them. It is behaviour, and not proof: no trace of the exploit has been published.',
keep:['A correct hash tells you about the disk. It does not tell you what was executed.','When something normal leaves no line in the log, the missing line is the clue.','Before you repair, ask yourself what the repair is going to delete.'],
real:'the bug in the kernel (CVE-2026-145930), that it writes only in memory, the public exploit against /bin/su, the module it needs, the fixed versions and that a restart restores the file. Juan Agustin Niccolini published it on 16 December 2026.',
made:'web-07, Ines, the shift, the times and the log lines. No real intrusion with this bug has been described, and the missing sign-in is deduced from how the exploit works.',src:['oss-security, 16 December 2026','https://openwall.com/lists/oss-security/2026/12/16/3']});
})();
