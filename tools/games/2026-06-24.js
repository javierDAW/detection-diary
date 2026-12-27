(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,desk,mon,mug,lamp,plant,per,lap,ph,paper,clock,house,rnd}=A,p=pal.dusk;
const glass=(x,y,s,f)=>G(x,y,s,R(-150,-270,300,34,'#8a5a2c',8)+R(-150,236,300,34,'#8a5a2c',8)+R(-136,-236,14,472,'#6d3b38')+R(122,-236,14,472,'#6d3b38')+P('M-110-236H110Q110-60 14 0 110 60 110 236H-110Q-110 60-14 0-110-60-110-236z','#cfe3e6','opacity=".22"')+f+P('M-110-236H110Q110-60 14 0 110 60 110 236H-110Q-110 60-14 0-110-60-110-236z','none','stroke="#f7ecdc" stroke-width="6"'));
const pp=(x,y,r,s=.34)=>paper(x,y,s,4,r);
const D=[1,1,1,1,2,1,1,2,3,18,31,38,42,40,44,41,45,43,39,30,4,1,1,1,1,1,1,1,1,1];
const gr=v=>`<svg viewBox="0 0 800 330" role="img" aria-label="Data that goes out, minute by minute">${R(0,0,800,330,'#1f1232')}${L('M40 290H770','#6d6397',3)}${D.map((d,i)=>i<=v?R(46+i*24,290-d*5.4,18,d*5.4,d>9?'#ff5b36':'#7fd6cb',3):R(46+i*24,286,18,4,'#4b4478',2)).join('')}${T(60,316,'0',15,'#cdbbd0')}${T(290,316,'10',15,'#cdbbd0')}${T(530,316,'20',15,'#cdbbd0')}${T(752,316,'29',15,'#cdbbd0')}${T(400,34,'Data that goes out of her computer',18,'#ffe9d0')}</svg>`;
play({title:'Half an hour',dek:'A call from "IT", a tool that everybody uses, and a law firm full of secrets. The clock is already running.',
alt:'A big hourglass. Instead of sand, sheets of paper fall, and at the bottom there is a face with horns.',
cover:room(p,606)+glow(890,350,360,330,'#ffb067',.4)+glass(890,350,1.12,pp(-54,-190,-12)+pp(10,-200,8)+pp(60,-180,20)+pp(-20,-140,-20)+pp(34,-130,14)+pp(4,-76,30,.28)+pp(-4,10,-24,.24)+pp(6,66,16,.26)+devil(0,232,.92,'#1f1232','#ff8a4c')+pp(-70,212,-18)+pp(70,214,14)),
who:{h:'long',hair:'#8a3a2c',skin:'#e8b898',top:'#2f6f73'},
scenes:[
{when:'Wednesday 17 June, 11:02',h:'"It is only a moment"',alt:'A lawyer on the phone at her desk, with shelves of files.',nice:'hung up and rang back',
art:room(p)+R(80,60,360,14,'#6d3b38')+Array.from({length:14},(_,i)=>R(90+i*24,10+(i%3)*6,18,50-(i%3)*6,['#7a1f2c','#2f6f73','#c9803f','#4b4478'][i%4],2)).join('')+win(p,820,30,300,220,{sun:[.4,.5,32],m:1})+desk(p,336,-300,1800,90)+per(560,240,.9,{h:'bun',hair:'#170d1f',skin:'#c68a64',top:'#4b4478'})+ph(700,220,.8,C(0,-14,18,'#2f6f73')+C(-14,34,9,'#7fd6cb')+C(14,34,9,'#ff5b36'),'#f7ecdc'),
p:['You look after the computers of a law firm. In the corridor you hear Nadia, a lawyer, talking on the phone. This morning she received a message about an invoice.'],
body:chat('IT support, on the phone',[[0,'We have seen that a message with an invoice has arrived. We are cleaning the computers.'],[1,'Is it going to take long? I have a trial.'],[0,'Five minutes. Go to this page and install the support tool.']]),
hint:'The tool is authentic: thousands of companies use it to help at a distance. That is why no antivirus says anything.',
task:{type:'pick',q:'Your team has not called anybody. What do you do?',o:[
['I sign to her to hang up, and I ask her to call us on the number of always.','Well done. But she covers the phone with her hand and whispers: "The other one, yesterday, was much slower." Yesterday?',1],
['I check whether the tool is a virus.','It is not. It is the same one that you use. What is bad is who is at the other end.'],
['I let her finish, so as not to be rude.','She will finish quickly. That is the bad thing.']],
after:film(1,2)},next:'What happened yesterday?'},
{when:'Tuesday 16 June, one day earlier',h:'A clock that begins at zero',alt:'A clock and a computer sending papers.',nice:'saw the half hour in which everything happened',
art:room(p)+clock(600,160,120,11,30)+[[320,120,-14],[260,210,10],[380,250,-6],[830,130,12],[900,220,-10],[800,270,8]].map(([x,y,r])=>pp(x,y,r,.6)).join(''),
p:['You look for the call of the day before. The tool was installed at 10:14. That is your minute zero.'],
task:{type:'scrub',q:'Let the clock run. Stop when the theft has already begun and has not yet finished.',btn:'Now, cut the cable',n:30,from:0,hit:[9,19],frame:gr,lab:v=>'Minute '+v+' (10:'+(14+v)+')',
early:'They are only looking. For nine minutes they opened folders until they found the one of the clients.',late:'It has already finished. What had to go out has gone out. A few minutes earlier, there was still something to save.',
won:'From minute nine to minute nineteen. Ten minutes in which cutting the cable would have been worth something. They did not look for passwords, or servers. They went straight to the folder with the clients.',
after:film(3,3,'Why there is no virus')},next:'The message'},
{when:'Wednesday 17 June, 11:30',h:'The message that nobody mentioned',alt:'A letter on a table with a seal.',nice:'knew what they were really selling',
art:room(p)+desk(p,336,-300,1800,90)+A.env(600,200,1.7)+C(600,214,26,'#ff5b36')+devil(600,232,.22,'#170d1f','')+lamp(330,336,1.1)+per(900,240,.86,{h:'short',hair:'#cdbbd0',top:'#170d1f',skin:'#e8b898',sad:1}),
p:['It arrived yesterday at 10:44, exactly half an hour after the tool was installed. One of the partners has kept it to himself until now. "Pay, or we will publish the papers of your clients." He asks you whether you can recover the files.'],
task:{type:'pick',q:'What do you answer him?',o:[
['Yes, we have backups.','You do, and they are of no use to you. They have not deleted or blocked anything. The files are all here. The problem is that they are also there.'],
['It is not about recovering them. They have a copy.','Exactly. A law firm lives on secrets. Threatening to tell them is worth more than blocking a computer, and is faster too.',1],
['If we do not answer, they will forget.','In the real case, more than 38 firms that did not pay ended up on their page.']],
after:film(4,4)},next:'Take down their page?'},
{when:'Wednesday 17 June, 12:10',h:'The page that moves house every minute',alt:'A street at night with houses; one glows and then another.',nice:'did not waste time chasing houses',
art:A.sky(p,-300,0,1800,420)+A.hills(270,'#3a2350',5,50)+[120,330,540,750,960,1140].map((x,i)=>house(x,350,.85,'#4a2a55',i===2?'#ff5b36':'#ffd9a8','#241236')).join('')+R(-300,346,1800,90,'#1a0f28')+devil(540,196,.3,'#241236','#ff5b36'),
p:['The partner wants you to have their page taken down. You ask for its address. You ask again a minute later.'],
body:term('$ 12:10  who is [their page]?   a home router, Argentina\n$ 12:11  who is [their page]?   a home router, Poland\n$ 12:12  who is [their page]?   a camera, Vietnam\n! Valid for: 60 seconds'),
task:{type:'order',q:'You are not going to win that race. What do you spend the day on?',o:['Tell the lawyers exactly what has gone out, so that they can warn their clients','Remove the tool from both computers and block all those that you do not use','Save the log of the tool itself: it says which files were taken','Ask reception whether there has been any visit that nobody was expecting'],ok:[1,2,0,3],
why:{0:'It is the most important thing. But if you do it now, you will have to tell them "I do not know what".',2:'Do it very soon. But Nadia still has the other one open, and at this moment somebody is at the other end.',3:'Do not forget it: when the phone does not work, they send somebody with a USB drive. First, the ones who are inside.'},
won:'That is it. Cut, save, tell, and look at the door as well. The page belongs to thousands of people who do not know that their router works at night.',
after:film(5,6)}}],
truth:[['A call from IT.','It is where everything was decided. No tool of yours was listening.','Hunt H2 goes from the call to the tool.','hunts/peak_h2'],
['A support tool.','It was authentic. It was downloaded from the browser, as your support team never does.','This query looks for that.','kql/srg_rmm'],
['Ten minutes with a lot of data.','They went out through the tool itself.','This one measures what goes out in the first half hour.','kql/srg_bulk'],
['A page that is always in another place.','Their network uses devices from 18 countries, and changes address every minute.','This rule looks for names that change too much.','sigma/srg_fast']],
rule:'kql/srg_bulk',ruleP:'A new support tool, and a lot of data in the half hour that follows. It is the whole case in one question.',
keep:['If IT calls you, hang up and call IT.','A thief with no virus sets off no alarm.','A backup does not give you back a secret.'],
real:'the Silent Ransom Group (Luna Moth), the invoice and the call, the authentic support tools, the 30 minutes until the threat, the more than 38 firms published, the visits with a USB drive and the network of devices in 18 countries. The FBI warned about it on 26 May 2026.',
made:'Nadia, the partner, the firm, the graph, the hours and the three countries of the last scene.'});
})();
