(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,desk,mon,mug,lamp,plant,per,lap,ph,paper,house}=A,p=pal.dawn;
const bub=(x,y,w,h,c,r)=>R(x,y,w,h,c,h*.32)+(r?P(`M${x+w-70} ${y+h-6}l50 44-6-54z`,c):P(`M${x+70} ${y+h-6}l-50 44 6-54z`,c));
const her={h:'bun',hair:'#8f86a8',skin:'#d99a7a',top:'#7a1f2c',gl:1};
play({title:'Weeks of conversation',dek:'He never asked for anything. That was why you trusted him.',
alt:'A big speech bubble with a friendly smile. The shadow that it casts on the wall has horns.',
cover:room(p,606)+glow(860,330,420,320,'#fff3dc',.3)+devil(960,600,2.3,'#1f1230','')+bub(660,170,400,250,'#f7ecdc')+C(790,270,13,'#170d1f')+C(930,270,13,'#170d1f')+L('M790 320q70 56 140 0','#170d1f',11)+bub(880,470,250,90,'#2f6f73',1)+[950,1005,1060].map(x=>C(x,515,9,'#f7ecdc','class="lit"')).join(''),
who:{h:'short',hair:'#170d1f',skin:'#8a5a3c',top:'#6d6397'},
scenes:[
{when:'Monday 13 July, 18:00',h:'Twenty-three days',alt:'A woman with a phone in a quiet living room.',nice:'saw that patience was the attack',
art:room(p)+win(p,60,30,320,230,{sun:[.5,.6,32],m:1,seed:4})+desk(p,336,-300,1800,90)+per(600,240,.9,her)+ph(800,230,1,[0,1,2,3].map(i=>R(i%2?-6:-32,-56+i*28,38,18,i%2?'#7fd6cb':'#f7ecdc',8)).join(''),'#241c42')+plant(1020,336,1.1)+mug(470,336,.9),
p:['You protect people who hold important positions. One of them, a retired official who still gives lectures, asks you to look at something "that is probably nothing". She has been talking to the organizer of a conference.','Slide through the days.'],
body:lens([['Day 1',chat('Prof. A.',[[0,'Good morning. We met briefly in Vienna. I am preparing a panel on regional security.'],[1,'Of course. How can I help?']])],['Day 9',chat('Prof. A.',[[0,'Did your daughter get over her cold?'],[1,'Yes, thank you for asking!']])],['Day 17',chat('Prof. A.',[[0,'Your last article helped me a lot. I have quoted it.'],[1,'You are very kind.']])],['Day 23',chat('Prof. A.',[[0,'The agenda, at last. Only you and two others have it.'],['-','link to a document']])]]),
task:{type:'pick',q:'On what day did the attack begin?',o:[
['On day 23, with the link.','That is when your tools could have seen something for the first time. He had been working for weeks.'],
['On day 1, or before.','Yes. He had already studied where she works, who her family is and which conferences she goes to. The link is only the last page.',1],
['It has not begun.','She has already asked you. Listen to her: people usually notice before the machines do.']],
after:film(1,2,'Why so much time for one person')},next:'"I opened it on Saturday"'},
{when:'Monday 13 July, 18:20',h:'An agenda in a folder',alt:'A monitor with a folder and a single file.',nice:'read the name of the file to the end',
art:room(p)+desk(p,336,-300,1800,90)+mon(410,40,380,230,G(164,96,1.1,R(-44,-58,88,116,'#fff',6)+R(-30,-40,60,14,'#c33a2a',3)+A.lines(-30,-14,60,4,'#8f7f90',16,.6)+C(-34,48,17,'#3f6fa8')+L('M-42 56l14-14M-38 41h11v11','#fff',4)))+per(200,240,.84,her)+lamp(900,336,.9),
p:['The page asked for permission to open the Windows Explorer. She accepted. A folder appeared, with a document in it, and she opened it.','You ask Windows to write all the letters.'],
body:term('$ dir \\\\datadrift[.]example@SSL\\agenda\n  agenda.pdf.lnk      2 KB\n! 1 file. The folder is not on this computer.'),
hint:'.lnk is the ending of a shortcut. Windows never shows it, not even when you ask it to show all the endings.',
task:{type:'tap',q:'There are three strange things here. Which one makes it dangerous?',rows:[
{t:'1',b:'The folder is on the internet',s:'and Windows shows it as if it were here',r:'\\\\host@SSL\\agenda -> WebDAV (rundll32 davclnt.dll,DavSetCookie)',why:'It is strange, and your rules can see it. But a remote folder does not run anything by itself.'},
{t:'2',b:'It weighs 2 KB',s:'little for an agenda',r:'size 2048',why:'A good detail. Something so small only has room for an address. It is a clue, not the danger.'},
{t:'3',b:'It ends in .lnk',s:'agenda.pdf.lnk',r:'agenda.pdf.lnk -> cmd /c curl ...',hit:1}],
won:'It is not a document. It is a shortcut with the picture of a document. When she opened it, it did not show an agenda: it gave an order.',
after:film(3,4)},next:'Look for what is not on the disk'},
{when:'Tuesday 14 July, 08:30',h:'The word that is not written',alt:'A wall with letters cut from newspapers.',nice:'recognized an order written as a riddle',
art:room(p)+desk(p,336,-300,1800,90)+[['g','#f7ecdc',330,120,-8],['c','#ffb067',420,170,6],['m','#7fd6cb',520,120,-4],['i','#f7ecdc',630,180,9],['*','#ff5b36',730,120,-6],['x','#ffd9a8',840,170,7]].map(([t,c,x,y,r])=>`<g transform="translate(${x} ${y}) rotate(${r})">${R(-42,-50,84,100,c,4)}${T(0,22,t,64,'#170d1f','font-weight="700"')}</g>`).join('')+per(160,250,.8,{h:'short',hair:'#170d1f',skin:'#8a5a3c',top:'#6d6397'}),
p:['There is no new program on her computer. The spy lives in the memory, inside PowerShell. The only thing that is left are the lines that PowerShell wrote down.'],
hint:'PowerShell is the tool with which administrators give orders to Windows. If you ask it to, it keeps a copy of everything that it runs.',
task:{type:'tap',q:'Which line was written so that nobody would understand it?',rows:[
{t:'08:01',b:'Get-Process | Sort-Object CPU',s:'lists what is running',r:'Get-Process | Sort-Object CPU',why:'It is written so that people read it. It says what it does.'},
{t:'08:14',b:'.(gcm i*x) $a',s:'runs what is in the box called a',r:'.(gcm i*x) $a',hit:1},
{t:'08:30',b:'Import-Module ActiveDirectory',s:'loads a tool of the company',r:'Import-Module ActiveDirectory',why:'It is from your own support team. You recognize the hour: it is when they arrive.'}],
won:'That one. The forbidden word is "iex", which means "run this". So it does not write it. It asks: "give me an order that begins with i and ends with x." To avoid one word that all the antivirus programs know, it uses a phrase that nobody else in the world would write.',
after:film(5,6)},next:'Talk to her'},
{when:'Tuesday 14 July, 10:00',h:'How do you tell her?',alt:'Two people sitting in a living room.',nice:'took care of the person as well as the computer',
art:room(p)+win(p,820,30,300,220,{sun:[.4,.4,28],m:1})+per(420,240,.9,{...her,sad:1})+per(720,240,.9,{h:'short',hair:'#170d1f',skin:'#8a5a3c',top:'#6d6397'})+plant(150,336,1.2)+desk(p,336,-300,1800,90),
p:['She has twenty-three days of messages, a computer that somebody has been looking at, and a daughter who also received a message from the professor.'],
task:{type:'pick',q:'What do you do first?',o:[
['I write to her on WhatsApp so that she does not turn on the computer.','They may be reading that phone or that account too. You would tell them before anybody else.'],
['I go to see her, I tell her that it is not her fault, and I ask about her family.','Yes. She tells you about her daughter, and a former colleague. They are now three to protect. If you had scolded her, she would have told you half.',1],
['I send her the security policy.','She knows it by heart. She has even given lectures on it. It does not say what to do when the thief asks after your daughter.']]}}],
truth:[['Three weeks of kind messages.','The group studied her, invented somebody and worked without haste.','Hunt H1 looks for the first technical trace that they leave.','hunts/peak_h1'],
['A folder with an agenda.','It was on the internet, and what was in it was a shortcut.','This rule sees Windows open that kind of folder.','sigma/webdav'],
['A computer without viruses.','The spy lived in PowerShell and in the memory.','This one recognizes the riddle.','sigma/tamecat_inmemory'],
['Traffic to Telegram and Discord.','They were its orders. The services are normal, and who was calling was not.','This query looks at who is talking.','kql/tamecat_cloud']],
rule:'sigma/tamecat_inmemory',ruleP:'It hides a word that everybody looks for. The way of hiding it is what nobody else uses.',
keep:['Patience is also a technique.','Read the name of a file to the last letter.','Whoever has been deceived is your best witness. Treat them like that.'],
real:'the campaign that Israel\'s National Digital Agency calls SpearSpecter, and links to the Iranian group APT42: the weeks of conversation, the messages to relatives, the remote folder with the shortcut, the spy that lives in memory (TAMECAT) and its use of Telegram and Discord.',
made:'the official, her daughter, Professor A., the messages, the days and the file name. The first line of the folder uses an invented address.'});
})();
