(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,shadow,beam,desk,mon,rack,mug,lamp,per,tower,house,lines,lap}=A,p=pal.steel;
const rc=(x,y,s,c,r=0)=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">`+R(-34,-100,68,200,c,16)+C(0,-70,12,'#ff5b36')+[0,1,2,3,4,5,6,7,8].map(i=>R(-23+i%3*17,-40+Math.floor(i/3)*20,12,11,'#0e0714',3)).join('')+C(0,52,20,'#0e0714')+C(0,52,8,c)+'</g>';
const pcs=[[120,110],[270,80],[420,120],[570,80],[700,130],[190,250],[350,260],[510,240],[660,270]];
play({title:'The second remote control',dek:'Your technicians have a control for every computer of every client. Tonight, somebody else has one too.',
alt:'Two identical remote controls on a table. Only one of them throws a horned shadow.',
cover:room(p,606)+desk(p,560,-300,1800,170,'#39414f','#d9c7a8')+`<g transform="translate(236 0)">`+beam(610,552,260,'#fff1d0','#5f6d84','#2a3140')+shadow(610,436,1.56,'#121419','#ff8a4c','#121419')+glow(610,540,170,34)+rc(610,476,.9,'#8791a5')+`</g>`+rc(985,500,.72,'#8791a5',9),
who:{h:'cap',cap:'#5f6d84',skin:'#c68a64',top:'#39414f'},
scenes:[
{when:'Wednesday 11 November, 20:05',h:'Ninety minutes',alt:'A map of small offices joined to one tower.',nice:'stopped the orders before you looked for the culprit',
art:room(p,350)+tower(600,346,1.2,'#0e0714')+[80,230,380,820,970,1120].map((x,i)=>house(x,350,.86,['#39414f','#5f6d84'][i%2])).join('')+L('M130 270Q360 60 590 130M280 270Q420 120 590 140M1070 270Q840 60 612 130M920 270Q780 120 612 140','#ff8a4c',3,'stroke-dasharray="2 12"'),
p:['You work for a company that looks after the computers of forty-eight small businesses. You do it from one panel, with a support program called ScreenConnect.','At five past eight, the panel sends the same order to dozens of computers. Then to dozens more. Nobody on the shift has written it.'],
body:ev('History of orders, last minutes',[['Order','Install a program, without asking'],['Permission','The highest of Windows'],['Sent to','61 computers, and counting'],['Signed in to the panel','Only you']],'20:05:11  RunCommand  hosts=14  user=(none)\n20:05:58  RunCommand  hosts=22  user=(none)\n20:06:41  RunCommand  hosts=25  user=(none)\ncontext   NT AUTHORITY\\SYSTEM'),
hint:'A remote support program lets a technician use a computer from far away. If somebody takes over the panel, they take over all the computers at once.',
task:{type:'pick',q:'What is the first thing that you do?',o:[
['Connect to one of the computers, to see what is happening.','It is what the body asks you to do. Keep it in mind, because it is also what they expect you to do.'],
['Turn off the panel, from the provider\'s own page.','Yes. While you investigate, the order is still reaching more computers. First close the tap.',1],
['Look for who has signed in.','You will spend an hour and find nobody. There was no sign-in. In the meantime, 288 computers.']],
after:film(1,3,'The panel and its clients')},next:'Look at one of the computers'},
{when:'Wednesday 11 November, 20:40',h:'It is the same program',alt:'A laptop with two identical icons.',nice:'looked at the address and not at the name',
art:room(p)+win(p,60,40,240,200,{stars:1,m:1,seed:7,lit:'#fff1d0'})+desk(p,336,-300,1800,90,'#39414f','#d9c7a8')+lap(600,328,1.5,R(0,0,224,134,'#2a3140')+rc(74,68,.44,'#d9c7a8')+rc(150,68,.44,'#d9c7a8'))+mug(850,336,1,'#ff5b36')+per(1010,236,.8,{h:'cap',cap:'#5f6d84',skin:'#c68a64',top:'#39414f'}),
p:['You ask a client, by phone, to read you the list of programs. "There is your support program," she says. "Twice."'],
hint:'ScreenConnect is a good program. Each copy obeys the server that is written in its settings.',
task:{type:'tap',q:'Which of the two obeys somebody else?',r:'Two client services. Which relay is not yours?',rows:[
{t:'First',b:'ScreenConnect Client (a41f...)',s:'installed in March 2025, obeys: support.yourcompany.example',r:'svc: ScreenConnect Client (a41f22c0)<br>&h=support.yourcompany.example&p=8041',why:'This one is yours: it has been there for a year and a half, and it obeys your address. If you uninstall it in a hurry, you are left without a way in, and they are not.'},
{t:'Second',b:'ScreenConnect Client (77d0...)',s:'installed today at 20:06, obeys: an address that is not yours',r:'svc: ScreenConnect Client (77d0e9b1)<br>&h=[unknown relay]&p=443  install=20:06:02',hit:1}],
won:'The second one. The same name, the same icon, the same signature. The only thing that changes is whom it obeys. The antivirus sees a program that you use every day.',
after:film(4,4,'Two remote controls')},next:'Go and help'},
{when:'Wednesday 11 November, 21:10',h:'They are waiting for you',alt:'A bait hanging in front of a door.',nice:'did not walk into the trap',
art:room(p,350)+R(420,60,360,290,'#121419',8)+mon(470,96,260,170,G(130,84,1.1,R(-60,-34,120,68,'#ff5b36',8)+T(0,8,'Connect',24,'#170d1f','font-weight="700"')),'#0e0714','#fff1d0')+devil(960,346,1.05,'#121419','#ff8a4c')+per(230,250,.86,{h:'cap',cap:'#5f6d84',skin:'#c68a64',top:'#39414f'})+L('M780 200q60-60 110-20','#ff8a4c',4,'stroke-dasharray="2 11"'),
p:['Your clients call: they want you to connect and take it off. The panel is back, and your session is ready. One click.','On one of the computers there is a folder called RelayTrap, and a task that watches what happens when a technician arrives.'],
task:{type:'pick',q:'How do you get in to clean?',o:[
['As always, through the panel. It is urgent.','When you connect, the trap tries to steal the cookie of your session. With it they would have the panel again, and this time with your name. The researchers did not see it work, but it was there waiting for you.'],
['By another way: a visit, or another tool that does not go through the panel.','It is slower, and it is the good one. The trap was made for somebody in a hurry who wants to help.',1],
['Ask each client to uninstall "ScreenConnect".','Half of them will uninstall yours. They have the same name.']],
after:film(5,6,'The trap for the technician')},next:'Finish the job'},
{when:'Thursday 12 November, 08:00',h:'Take back all the controls',alt:'Five doors',nice:'took back every control',
p:['It has been a long night. The attacker has come back in other cases two days later, so what you leave open matters.'],
task:{type:'fix',btn:'Do it',acts:[['ses','Close all the sessions of the panel, from a clean computer, and change its passwords'],['ext','Update the panel, and take off the extensions that you do not use'],['sec','Take the second program off each computer, looking at the address that it obeys'],['trp','Look for the RelayTrap folder and its task'],['his','Export the history of orders, and mark the ones that nobody wrote'],['av','Look at whether the antivirus has new exceptions'],['un','Uninstall everything that is called ScreenConnect']],
stand:[['ses','The panel','Everybody out, and new passwords.','Somebody may still have a session. The panel does not know who should be there.'],['ext','The way in','Updated. The extension that they suspect no longer accepts an empty key.','It is still like yesterday. In the real case there was a second wave two days later.'],['sec','The second control','Gone from all the computers. You looked at the address of each one.','Still there. It does not need your panel for anything.'],['trp','The trap','Removed, together with its task.','It is waiting for the next technician who connects to help.'],['av','The blind spots','There were exceptions so that the antivirus did not look in their folder. No longer.','Nobody has looked. There is a folder that the antivirus has orders not to see.']],
all:'You have all the controls again, and only one for each computer.',note:{un:'You also uninstalled your own. Now you cannot reach any client without visiting them.',his:'With the history you know exactly which computers received the order. It is the list of whom to call.'}}}],
truth:[['An order that nobody wrote.','They got into panels in the cloud. How, is not confirmed: the researchers suspect an extension that accepted an empty key.','K3 compares the orders with your calendar.','kql/k3'],
['Your support program.','They install a second client of the same brand, that obeys another server.','K1 finds computers with two.','kql/k1'],
['A client who needs help.','A trap waits for the technician, to take the cookie of the session.','Sigma 02 looks for its folder.','sigma/02'],
['One bad night.','On 11 November there were at least 288 computers in 48 organizations, in 90 minutes. On the 13th, another 205 in 41.','K2 looks for the kit on each computer.','kql/k2']],
rule:'kql/k1',ruleP:'It counts the support programs of each computer, and looks at which server each one obeys. Nobody needs two.',
keep:['A known name does not tell you who is on the other side.','When there is a fire, first close the tap.','If something invites you to come in quickly to help, stop for a moment.'],
real:'the 288 computers in 48 organizations in 90 minutes, the second wave, the second ScreenConnect client, the RelayTrap folder, the antivirus exceptions and that there was no sign-in to the panel. Huntress called the kit SCKit.',
made:'your company, the telephone conversation, the two codes of the clients and the hours of the story.'});
})();
