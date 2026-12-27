(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,shadow,beam,desk,mon,rack,mug,lamp,per,clock}=A,p=pal.moss;
const curt=(x,w,d)=>{let s='';for(let i=0;i<w;i+=34)s+=P(`M${x+i} -10h34v640q-17 18-34 0z`,i/34%2?'#7a1f2c':'#9c2c36');return s+P(`M${x} -10h${w}v60h${-w}z`,'#5a1a2b')};
const coin=(x,y,r)=>C(x,y,r,'#8a5a2c')+C(x-2,y-2,r*.92,'#ffc27d')+C(x-2,y-2,r*.6,'none',`stroke="#8a5a2c" stroke-width="${r*.14}"`);
const pick=(x,y,s,r)=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">${R(-6,-90,12,180,'#8a5a3c',4)}${P('M-80-84q80-50 160 0-80-22-160 0z','#cdbbd0')}</g>`;
const tm=(v,open)=>{let d='M0 0';const r=A.rnd(v+3);for(let i=0;i<30;i++)d+='L'+(i*8.6).toFixed(0)+' '+(-(v+(r()*8-4))).toFixed(0);return`<svg viewBox="0 0 300 150" style="display:block;width:100%;max-width:420px;margin-top:12px" role="img" aria-label="Processor at ${v} percent">${R(0,0,300,150,'#0e1814',6)}${L('M20 40h260M20 75h260M20 110h260','#1c3b2f',2)}<g transform="translate(22 134)">${L(d.replace('M0 0L','M'),v>50?'#ff5b36':'#7fd6cb',4)}</g></svg>`};
play({title:'The backup server earns money for others',dek:'It is slow all day. Each time that you go and look, it behaves perfectly.',
alt:'A theatre curtain that opens a little. Behind it, a horned figure with a pickaxe stands on a pile of coins, in front of a server.',
cover:R(-300,0,1800,720,'#0e1814')+R(-300,600,1800,160,'#13201b')+rack(760,170,210,440,{f:'#0b0718',u:'#1c3b2f',bad:.5,seed:6})+glow(860,480,330,220,'#ffb067',.55)+devil(860,560,1.35,'#0b0718','#ffc27d')+pick(1010,420,1.25,34)+[[770,600],[810,606],[860,600],[910,606],[950,600],[790,576],[840,574],[890,576],[930,574]].map(([x,y])=>coin(x,y,24)).join('')+curt(520,140)+curt(1050,260),
who:{h:'short',hair:'#6b2f1c',top:'#4c7f63',skin:'#e8b898',gl:1},
scenes:[
{when:'Thursday 8 October, 09:20',h:'Slow, but not today',alt:'A small server room with one rack, and a person who scratches their head.',nice:'understood that looking changed the answer',
art:room(p,350)+rack(480,60,240,290,{seed:3,f:'#0b0718',u:'#1c3b2f'})+per(870,246,.86,{h:'short',hair:'#6b2f1c',top:'#4c7f63',skin:'#e8b898',gl:1,o:1})+clock(200,150,60,9,20)+devil(360,346,.6,'#0e1814','#ff8a4c'),
p:['You keep the backup server of a company. The copies used to finish at six in the morning. This week they end at ten.','You sign in to see what is happening. You open the Task Manager, and the processor is resting. You close it, and go for a coffee. The graph that the monitoring system draws from outside does not agree.'],
body:lens([['With the Task Manager open','<p>Processor: <b>3%</b></p>'+tm(6)],['The monitoring system, from outside','<p>Processor: <mark>97%</mark></p>'+tm(96)]]),
hint:'The Task Manager is the Windows program that shows what is running and how much it uses.',
task:{type:'pick',q:'How can both be true?',o:[
['The monitoring system is broken.','It is the comfortable answer. But the copies really do take four hours more, and the clock does not lie.'],
['Something stops when I open the Task Manager.','It is that. There is a script that only does one thing: look at whether somebody is looking.',1],
['The server only works when it is alone.','You laugh, and yet you are quite close.']],
after:film(6,7,'Why it is only slow when you are not there')},next:'Look without being seen'},
{when:'Thursday 8 October, 10:05',h:'Look without being seen',alt:'A torch behind a curtain.',nice:'looked at the folder and not at the name',
art:R(0,0,1200,420,'#0e1814')+R(0,350,1200,80,'#13201b')+[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17].map(i=>P(`M${i*68} -10h68v376q-34 18-68 0z`,i%2?'#1c3b2f':'#234a3a')).join('')+C(760,190,120,'#ffe9b8','opacity=".22"')+C(760,190,80,'#ffe9b8','opacity=".25"')+devil(760,270,.8,'#0e1814','#ff8a4c')+per(270,250,.86,{h:'short',hair:'#6b2f1c',top:'#4c7f63',skin:'#e8b898',gl:1}),
p:['You take the list of processes from another computer, without opening anything on the server. Now you see what it does when it thinks that it is alone.'],
task:{type:'tap',q:'Which one is an impostor?',rows:[
{t:'41%',b:'AhsayCBS, the backup console',s:'C:\\Program Files\\AhsayCBS',r:'cbssvc.exe 41% C:\\Program Files\\AhsayCBS\\bin',why:'It is the program that you bought. It is making copies, as best it can.'},
{t:'2%',b:'Edge update service',s:'C:\\Program Files (x86)\\Microsoft\\EdgeUpdate',r:'MicrosoftEdgeUpdate.exe C:\\Program Files (x86)\\Microsoft\\EdgeUpdate',why:'The authentic one. It lives where it should, and hardly does anything.'},
{t:'52%',b:'Edge',s:'C:\\Windows\\Temp\\edge',r:'msedge.exe 52% C:\\Windows\\Temp\\edge\\<br>service=MicrosoftEdgeUpdateSvc',hit:1},
{t:'1%',b:'Windows Defender',s:'C:\\ProgramData\\Microsoft\\Windows Defender',r:'MsMpEng.exe 1%',why:'It is awake, and it has not seen anything strange. A program called Edge does not surprise anybody.'}],
won:'That one. Nobody browses on a backup server, and less so from the temporary folder. The name is copied in a second. The place gives it away.',
after:film(4,5,'What it does with your electricity')},next:'Find the door'},
{when:'Thursday 8 October, 11:30',h:'Where did it come in?',alt:'A server door ajar with an orange light.',nice:'found the request that opened the door',
art:room(p,350)+A.door(520,60,170,290,{open:1,dv:1,c:'#1c3b2f'})+rack(180,60,180,290,{seed:9,f:'#0b0718',u:'#1c3b2f'})+rack(860,60,180,290,{seed:2,f:'#0b0718',u:'#1c3b2f'}),
p:['You go back to the first strange hour, last night. The log of the console has few visits, because nobody ever enters it.'],
hint:'SYSTEM is the most powerful account of Windows. A backup program usually has it, because it has to be able to read everything.',
task:{type:'tap',q:'Which request opened the door?',rows:[
{t:'22:00',b:'The daily job starts',s:'from the server itself',r:'127.0.0.1 job=daily-22h start',why:'Every night at ten. It is the only thing that this console does.'},
{t:'23:14',b:'Somebody looks at the sign-in page',s:'from the internet',r:'GET /cbs/Logon.do 200 src=[internet]',why:'It is the knock at the door, and the first thing that should worry you: that page should not be on the internet. But it did not open.'},
{t:'23:20',b:'A new server for copies is added, with an order instead of a name',s:'from the internet, without signing in',r:'POST /rps/api/json/UpdateReceivers.do 200<br>name="x & powershell ..." user=(bypass)',hit:1},
{t:'23:31',b:'The console answers with a page that did not exist yesterday',s:'/cbs/help/s.jsp',r:'GET /cbs/help/s.jsp 200 (created 23:29)',why:'It is a second door, which they left later in order to come back. Write it down: you will have to close it. But they were already inside.'}],
won:'There. The first flaw let them pass without a password. The second took the name of the "new server" and gave it to the system, which obeyed with all the permissions.',
after:film(2,3)},next:'Take them out'},
{when:'Thursday 8 October, 12:15',h:'It is not only a miner',alt:'Five doors',nice:'did not stop at the miner',
p:['A miner uses your electricity, and it is a nuisance. But whoever put it there could read every backup of the company.'],
task:{type:'fix',btn:'Clean it',acts:[['mem','Save the memory, the logs and the temporary folders'],['min','Take off the false Edge, and the script that watches the Task Manager'],['jsp','Look for new web pages in the console, and delete them'],['ssh','Look for an SSH server that nobody installed'],['upd','Close the console to the internet, and install the last version, not the first fix'],['key','Change the passwords that the console kept'],['cpu','Limit the processor to 50 percent']],
stand:[['min','The miner','Gone. The copies finish at six again.','It is still earning coins for somebody.'],['jsp','The second door','Deleted. It was called s.jsp.','A page on your own console obeys whoever knows its name.'],['ssh','The third door','There was one. It is no longer there.','Nobody has looked. In some of the real cases they also left an SSH server.'],['upd','The flaw','Closed, and out of sight. You did not settle for the first version that was announced as the fix, because it was not enough.','They can come in again tonight in the same way.'],['key','What it knew','Changed. The old passwords no longer open anything.','The console kept the passwords of all the servers that it copies.']],
all:'Clean. It is no longer slow, and this time it is not because you are looking.',note:{cpu:'You also limited the processor. The miner thanks you: now nobody will notice it.'}}}],
truth:[['A slow server that behaves well when you look at it.','A script watches whether the Task Manager is open, and stops the miner.','Sigma 06 finds that kind of script.','sigma/06'],
['Edge, on a server.','It was a false service, with the program in a temporary folder.','Sigma 03 looks at the folder and not at the name.','sigma/03'],
['A new page on the console.','The hidden pages let them come back without using the flaw.','Sigma 07 sees the console write web pages.','sigma/07'],
['A quiet console.','Two flaws that nobody knew, one after another, and the backup program opened a shell as SYSTEM.','Sigma 01 sees that first step.','sigma/01']],
rule:'sigma/01',ruleP:'A backup program copies files. If it opens a shell or downloads something, somebody else is giving it orders.',
keep:['If the answer changes when you look, look from another place.','A name can be copied. A folder is harder.','The machine that nobody visits is the one that you should visit more.'],
real:'the two flaws in AhsayCBS (CVE-2026-105133 and CVE-2026-105134), the false Edge service, the miner that hides from the Task Manager, the hidden pages and the SSH servers. Huntress saw the first attack on 7 October 2026 at 23:20 UTC, and counted five organizations by the next day.',
made:'your server, the percentages, the hours of the log and the name of the page. It has not been reported that backups were stolen.'});
})();
