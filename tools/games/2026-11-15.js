(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,stars,moon,beam,desk,mon,rack,mug,lamp,per,tower,hills,sky,city,clock}=A,p=pal.night;
const plane=(x,y,s,c='#8f86c9',r=0)=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">`+P('M-110 0q0-13 24-14H70q34 2 44 14-10 12-44 13H-86q-24 0-24-13z',c)+P('M-10 4L-50 60h24L44 4zM-10-4L-40-46h20L36-6z',c)+P('M-92-6L-116-46h20l28 38z',c)+[0,1,2,3,4,5].map(i=>C(-50+i*18,-4,3,'#ffd9a8')).join('')+'</g>';
const ctl=(x,y,s,lit=1)=>G(x,y,s,P('M-34 0l10-270h48L34 0z','#241c42')+P('M-34 0l10-270h14L-12 0z','#fff','opacity=".07"')+P('M-84-340h168l-22 72H-62z',lit?'#ffd9a8':'#3a3163',lit?'class="lit"':'')+L('M-42-340l12 72M0-340v72M42-340l-12 72','#241c42',6)+R(-92,-356,184,18,'#241c42',4)+R(-50,-376,100,22,'#1a1433',4)+L('M-44-376V-430M44-376V-430','#241c42',7)+L('M-44-430q-20-6-22-30M44-430q20-6 22-30','#241c42',7));
play({title:'The day nobody attacked',dek:'Thousands of flights are on the ground, and everybody wants a culprit. You have to say what you can prove.',
alt:'A control tower at night. Its two aerials look like horns against the moon. Planes wait on the ground.',
cover:sky(p,-300,0,1800,720)+stars(-200,0,1600,420,70,3)+moon(850,220,150,'#fff3dc')+hills(560,'#1a1d49',4,50)+R(-300,560,1800,200,'#0e0918')+ctl(850,566,1.08)+[0,1,2,3,4,5,6,7,8].map(i=>C(420+i*100,596,4,'#ff8a4c','class="lit"')).join('')+plane(560,630,.9,'#6b5fb0')+plane(1080,640,1,'#4a3f7a'),
who:{h:'long',hair:'#3a1d2c',top:'#6b5fb0'},
scenes:[
{when:'Friday, 20:15',h:'The screens go black',alt:'A control room with three dark screens and one that works.',nice:'saved the machines before restarting them',
art:room(p)+win(p,60,30,300,220,{stars:1,m:1,city:0,in:plane(210,170,.5,'#0e0918')})+desk(p,336,-300,1800,90,'#2a2147','#6b5fb0')+mon(430,90,190,150,'','#0b0718','#171030')+mon(660,90,190,150,'','#0b0718','#171030')+mon(890,90,190,150,C(95,75,52,'none','stroke="#7fd6cb" stroke-width="3"')+C(95,75,26,'none','stroke="#7fd6cb" stroke-width="3"')+L('M95 75L132 38','#7fd6cb',4),'#0b0718','#102529')+per(300,240,.8,{h:'long',hair:'#3a1d2c',top:'#6b5fb0',hs:1,o:1}),
p:['You are the investigator of a network that joins control centres for air traffic. The controllers hear noise on the line, and some screens go out. They stop the flights, because that is the safe thing to do.','The machines that have failed are routers of an old model. They are about twenty years old. Each minute, somebody new asks you whether it is an attack.'],
hint:'A router decides which way the data goes. When it restarts, it forgets what was happening to it a moment before.',
task:{type:'pick',q:'What do you ask for first?',o:[
['Restart all the routers. We have to fly.','Some would come back. And with each restart the reason for the failure would be deleted. If it happened again tomorrow, you would start from zero.'],
['Stop all the changes, and save the logs and the memory of the ones that have failed.','Now nobody will move the evidence. The flights are already on the ground, so these ten minutes do not cost safety, and they may save you days.',1],
['A statement: we are suffering a cyberattack.','You have a black screen and a feeling. If you say it and it is not true, you will spend the week denying it.']],
after:film(3,4,'What was happening on the network')},next:'Listen to the theories'},
{when:'Friday, 21:30',h:'Everybody has a theory',alt:'A board with photos and threads.',nice:'recognized the only fact among the theories',
art:room(p)+R(250,40,700,270,'#4a2838',8)+R(264,54,672,242,'#8a5a3c',4)+[[330,90],[520,80],[760,100],[420,200],[640,196],[840,206]].map(([x,y],i)=>`<g transform="rotate(${[-4,3,-2,5,-3,2][i]} ${x} ${y})">${R(x-50,y-24,100,70,'#f7ecdc',2)}${i%2?C(x,y+8,16,'#6b5fb0'):R(x-34,y-6,68,8,'#170d1f')+R(x-34,y+10,46,8,'#170d1f')}${C(x,y-24,6,'#ff5b36')}</g>`).join('')+L('M330 66L520 56 640 172 420 176 330 66M760 76L840 182 640 172','#ff5b36',3)+devil(1060,330,.6,'#120c22','#ff8a4c',.5),
p:['The meeting has twelve people, and thirteen opinions. You write everything on the board. A theory explains something. A fact can be checked, even if it does not suit you.'],
task:{type:'tap',q:'Which of these sentences is a fact that you can use?',rows:[
{t:'Director',b:'"It is too much of a coincidence, on a Friday the 13th."',s:'nothing behind it',why:'Coincidences are what a coincidence looks like. And the date does not appear in any log.'},
{t:'Press',b:'"Sources say that it is a foreign group."',s:'a headline, without a name or proof',why:'They may be quoting somebody who is quoting another. Ask where the first one got it from.'},
{t:'Technician',b:'"This afternoon a change was installed, and these routers received it."',s:'change request, with time, model and list of machines',hit:1},
{t:'Supplier',b:'"Our equipment does not fail."',s:'said very quickly',why:'It is an opinion, with a contract behind it. He may be right, but this does not prove it.'}],
won:'That one. It has a time, a list and somebody who signed it. It does not mean that it is the cause. It means that you can compare it with something.'},next:'Compare three lists'},
{when:'Saturday, 00:40',h:'Three lists on a table',alt:'Three sheets of paper under a lamp.',nice:'read the three lists together',
art:room(p)+desk(p,290,-300,1800,140,'#2a2147','#6b5fb0')+[[380,-5],[600,1],[820,6]].map(([x,r],i)=>`<g transform="translate(${x} 230) rotate(${r})">${R(-78,-110,156,214,'#f7ecdc',4)}${R(-60,-90,90,12,'#ff5b36',3)}${A.lines(-60,-62,120,8,'#170d1f',19)}</g>`).join('')+lamp(170,290,1.1)+mug(1050,290,1.1,'#ff5b36'),
p:['What changed, what failed, and who came in. Each list alone tells you little.'],
body:lens([['What changed','<dl style="display:grid;gap:10px"><div><b>19:20</b> New patch and new equipment, group A: 14 routers</div><div><b>19:50</b> The same, group B: 11 routers</div><div><b>21:00</b> Group C: 12 routers. <mark>Cancelled</mark></div></dl>'],['What failed','<dl style="display:grid;gap:10px"><div><b>20:06 to 20:15</b> Restarts in group A: 13 of 14</div><div><b>20:31 to 20:44</b> Restarts in group B: 11 of 11</div><div>Group C: <mark>none</mark></div><div>Before they fell: memory and processor at 100%</div></dl>'],['Who came in','<dl style="display:grid;gap:10px"><div><b>19:18</b> Technician of the contractor, with a request</div><div><b>19:48</b> The same technician, with a request</div><div>Failed attempts: 3, all of them that technician</div><div>Unknown accounts or addresses: <mark>none</mark></div></dl>']]),
task:{type:'pick',q:'Open the three lists. What do they say together?',o:[
['That the technician did it on purpose.','They say that he came in with a request, and did what the request said. Doing damage on purpose and applying a bad change leave the same line. To accuse him you would need something more.'],
['That the failures follow the change, and not a person.','That is it. Those that received the change fell, in the same order and within the hour. Those that did not receive it are still standing. And nobody unknown appears.',1],
['Nothing. It could still be anything.','It could, but not with the same probability. The group that did not receive the change is your best witness.']],
after:film(5,6,'How to ask the question')},next:'Speak to the press'},
{when:'Saturday, 07:00',h:'Say only what you know',alt:'A microphone in front of a window at dawn.',nice:'said what you knew, and nothing more',
art:room(pal.dawn)+win(pal.dawn,120,30,960,240,{sun:[.7,.55,40],m:3,city:0,in:plane(420,150,.7,'#4b4478',-8)})+desk(pal.dawn,340,-300,1800,90,'#4a2838','#ffb067')+G(600,340,1.3,L('M0 0V-50','#0e0714',8)+R(-15,-120,30,72,'#ff5b36',15)+R(-30,-4,60,8,'#0e0714',4))+per(330,250,.86,{h:'long',hair:'#3a1d2c',top:'#6b5fb0'}),
p:['You have slept for forty minutes. There are thirty cameras, and one question.'],
task:{type:'pick',q:'"Was it a cyberattack?"',o:[
['"No. It is impossible."','You do not have proof that it is impossible. You have proof that it is not necessary: the change explains it on its own.'],
['"We do not rule out anything."','It is the sentence that starts the rumours. You have ruled out quite a lot, and you can say it.'],
['"The failures match a change that we made ourselves. We have not found any access without an explanation. We are still looking at why the change was too much."','It has what you know, how you know it and what is missing. If tomorrow something new appears, you will not have lied.',1]]}}],
truth:[['Machines that restart at the same time.','One is a breakdown. Many of the same model are a common cause.','K1 finds many restarts at the same time.','kql/k1'],
['A change, minutes before.','An hour between the two things, on the same machine, is the first thing to look for. Whether it was an accident or not.','K2 joins changes and restarts.','kql/k2'],
['Some that did not complain.','The worst failure does not send any message. You only see it because something is missing.','K3 looks for machines that have gone silent.','kql/k3'],
['A warning that nobody read.','They usually complain about memory and processor before they fall.','Sigma 03 listens to them.','sigma/03']],
rule:'kql/k2',ruleP:'It joins each change with the restart that comes after it, on the same machine and within sixty minutes.',
keep:['Before you repair, freeze. Each restart deletes a reason.','What did not fail is your best witness.','"I do not know yet" is an answer. "It was them" without proof is not.'],
real:'on Friday 13 November 2026, air traffic in the whole of the United States was stopped for more than four hours, and 9,159 flights were cancelled that day. The authorities said that it was not a cyberattack, and pointed to new patches and equipment on an old network. The exact cause was not confirmed when the case was written.',
made:'your network, the meeting, the three lists with their numbers and the technician. It is an exercise about how to investigate, and not the reconstruction of what happened inside the real network.',ruleH:'The query that joins the lists'});
})();
