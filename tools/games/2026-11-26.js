(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,shadow,beam,desk,mon,rack,mug,per,key,clock,box,shield}=A,p=pal.moss;
const shelf=(x,y,k)=>R(x,y,230,10,'#0e1814')+Array.from({length:k},(_,i)=>box(x+36+i*54,y,.52,['#c98a52','#a86c3c','#d9a066'][i%3])).join('');
const M=[['18:16','The first request arrives. The server opens the package, and obeys.',1,0,0],['18:18','Orders on three web servers. They read the variables of the process.',3,0,0],['18:21','Somebody on the team sees errors that make no sense.',3,0,0],['18:24','Reading of the database. No table says who read what.',3,0,0],['18:26','The team is preparing a corrected version.',3,0,0],['18:28','The servers restart. Three new ones come up.',3,3,0],['18:29','Commands on the three new ones as well.',3,3,1],['18:30','The corrected version is being deployed.',3,3,1],['18:31','All the servers have been replaced.',0,0,0]];
const frame=v=>{const m=M[v];return`<svg viewBox="0 0 800 260" role="img" aria-label="Servers at that minute">${R(0,0,800,260,'#0e1814')}${[0,1,2,3,4,5].map(i=>{const on=i<3||m[1],bad=i<3?i<m[2]&&v<8:m[4],nw=i>2;return G(150+i*100,150,1,`<g opacity="${on||v===8?1:.16}">${rack(-38,-86,76,130,{seed:i+2,f:v===8?'#2f6f73':bad?'#5a1f2c':'#1c3b2f',u:'#0e1814',bad:bad?.9:0})}${bad?devil(0,-18,.24,'#0e1814','#ff8a4c'):''}${T(0,74,nw?'New '+(i-2):'Web '+(i+1),17,'#cfe3d6')}</g>`)}).join('')}${T(400,40,m[0],34,'#ffe9b8','font-weight="700"')}</svg>`};
play({title:'Thirteen minutes at the warehouse',dek:'At 18:16 somebody breaks into the place where thousands of programs get their pieces. At 18:31 it is over.',
alt:'A warehouse full of boxes. A clock on the wall throws a horned shadow over the shelves.',
cover:room(p,606)+`<g transform="translate(240 0)">`+beam(600,560,270,'#ffe9b8','#4c7f63','#173029')+shadow(600,446,1.6,'#13201b','#ffe9b8','#13201b')+glow(600,552,180,40)+box(600,606,1.7)+`</g>`+clock(1100,130,64,6,16),
who:{h:'bun',hair:'#6b2f1c',top:'#4c7f63'},
scenes:[
{when:'Friday 20 November, 11:00',h:'A very curious customer',alt:'The counter of a warehouse, with a parcel and a queue of people.',nice:'saw the rehearsal',
art:room(p)+shelf(40,120,4)+shelf(40,220,4)+shelf(930,120,4)+shelf(930,220,4)+desk(p,300,300,600,130,'#1c3b2f','#7fb08a')+box(600,300,1.4)+per(420,200,.8,{h:'bun',hair:'#6b2f1c',top:'#4c7f63'})+per(780,200,.8,{h:'hood',hair:'#1c3b2f',top:'#13201b'}),
p:['You look after a warehouse of packages. Programmers of two languages, Elixir and Erlang, fetch their pieces from you. Everything that you keep is public, and downloading it is free.','This week, one address has downloaded something unusual: not the packages of others, but the pieces with which the warehouse itself is made.'],
task:{type:'pick',q:'It is allowed, and it is public. What can it be for?',o:[
['Somebody is learning how it is made.','It is the most common reason. In this case, not only that.'],
['Somebody is making a copy at home, in order to practise.','Yes. At home you can fail a hundred times without leaving a line in the log of anybody. On the day of the attack it worked almost at once.',1],
['It is a mistake by a robot.','Robots download everything. This one chose.']],
after:film(1,1)},next:'Go to Monday'},
{when:'Monday 23 November, 18:16',h:'A parcel for the warehouse itself',alt:'A parcel on the counter with a horned shadow.',nice:'found the parcel at once',
art:room(p)+shelf(40,130,4)+shelf(930,130,4)+desk(p,300,-300,1800,130,'#1c3b2f','#7fb08a')+devil(620,300,1.1,'#0e1814','#ff8a4c')+box(600,300,1.5)+glow(600,280,200,90,'#ffe9b8',.4),
p:['The error log begins to move. In the same second, the web servers receive all this.'],
hint:'The type of a request says what language it is written in. Web pages use forms or JSON. Erlang has a format of its own, to pass complete objects from one program to another.',
task:{type:'tap',q:'Which request should not even be opened?',rows:[
{t:'GET',b:'A programmer looks for a package',s:'/packages?search=json',r:'GET /packages?search=json 200',why:'This is what the warehouse lives on. Thousands like it each hour.'},
{t:'POST',b:'A sign-in, with a form',s:'type: web form',r:'POST /login application/x-www-form-urlencoded 302',why:'A form arrives at the page that expects a form. It is in its place.'},
{t:'POST',b:'Without signing in, an object in the format of Erlang',s:'type: vnd.hex+erlang, 500 as an answer',r:'POST /api/... Content-Type: application/vnd.hex+erlang 500<br>unauthenticated',hit:1},
{t:'GET',b:'A page that does not exist',s:'/wp-login.php, 404',r:'GET /wp-login.php 404',why:'It is a robot that looks for another type of website. It knocks on all the doors, and here it has received a no.'}],
won:'That one. It comes from somebody who has not signed in, and it does not bring text: it brings an object, already made, for the server to open. When you open other people\'s parcels, you accept what is inside.',
after:film(2,3,'What happens when the parcel is opened')},next:'Watch the thirteen minutes'},
{when:'Monday 23 November, 18:16 to 18:31',h:'Do not switch the old one on again',alt:'A clock and a row of servers.',nice:'saw the mistake of 18:28',
art:room(p,340)+clock(600,160,110,6,28)+[80,220,820,960].map((x,i)=>rack(x,80,120,264,{seed:i+3,f:'#0e1814',u:'#1c3b2f',bad:i>1?.6:0})).join(''),
p:['This is the reconstruction of the whole attack, minute by minute. The team was quick. Even so, there is a moment at which the problem grows instead of shrinking.'],
task:{type:'scrub',q:'Move the time. Stop at the minute in which the defenders give the attacker three more servers without wanting to.',n:9,from:0,hit:[5,6],frame,lab:v=>M[v][0],txt:v=>M[v][1],
early:'In this minute the attacker is working with what he already had. Look for the moment at which something new appears.',late:'By then it had been corrected. It was a little before.',
won:'At 18:28. The restart brought up three clean servers, but they were made from the same copy with the same flaw. They lasted clean for about a minute. Three minutes later, the good version arrived.'},next:'Write the report'},
{when:'Tuesday 24 November, 09:30',h:'What can you promise?',alt:'A press room with a microphone.',nice:'did not promise more than you knew',
art:room(p)+win(p,60,40,300,210,{sun:[.7,.4,30],m:1,seed:5})+per(660,220,.9,{h:'bun',hair:'#6b2f1c',top:'#4c7f63'})+R(420,300,480,130,'#1c3b2f',8)+R(420,300,480,6,'#7fb08a')+G(560,300,1,L('M0 0l-20-60','#0e1814',7)+R(-34,-92,26,40,'#ff5b36',12))+shield(980,190,1.1,'#2f6f73'),
p:['The team has compared all the packages, one by one. None has been changed. But the attacker was inside several servers, with the database and the key for signing within reach, and nothing recorded what was read.','Thousands of people are waiting for your message.'],
task:{type:'pick',q:'What do you write?',o:[
['"No data has been stolen."','You cannot know it. You have not found proof that it happened, and that is another sentence. If it comes out later, nobody will believe you any more.'],
['"The packages have not been changed. We cannot rule out that data has been read, and we are changing all the keys."','It says what you know, what you do not know and what you are doing. It is less pleasant, and it is what the real team did.',1],
['"We are investigating. There will be news."','It is true, and useless. Those who depend on you need to know today whether they have to change something.']]}}],
truth:[['A curious customer.','For days they downloaded the pieces of the warehouse, to build a copy and rehearse.','It leaves no alarm: downloading is what the warehouse is for.',''],
['An error in the log.','The server opened the object. When it failed, it tried to write down the error, looked at the object, and looking at it fired the trap.','Sigma 01 finds that format where it does not belong.','sigma/01'],
['Strange processes.','There were commands on six web servers.','Sigma 02 sees the Erlang process opening a shell.','sigma/02'],
['Three new servers, clean.','They came from the same faulty copy.','Hunt H1 looks for the same flaw in your own copies.','hunts/peak_h1']],
rule:'sigma/02',ruleP:'The Erlang process is called beam.smp. A web server has no reason to open a shell.',
keep:['Do not open objects that come from strangers. Ask for text, and build the object yourself.','Before you bring up a new server, ask yourself what it is made from.','"We have found nothing" and "there was nothing" are two different sentences.'],
real:'the 69 requests, the hours (18:16, 18:28 and 18:31, UTC), the six servers, the three that came up faulty, the flaw of ten years (CVE-2026-129514), the check of all the packages and the warning that reading cannot be ruled out. The Hex team told it.',
made:'the exact content of the minutes in between, the error log, the date of the first downloads and you.'});
})();
