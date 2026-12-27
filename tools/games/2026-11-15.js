(()=>{const{C,pal,room,moon,lamp,tower}=A,p=pal.night;
play({title:'The day nobody attacked',dek:'Thousands of flights are on the ground, and everybody wants a culprit. You have to say what you can prove.',
alt:'A control tower at night. Its two aerials look like horns against the moon. Planes wait on the ground.',
who:{h:'long',hair:'#3a1d2c',top:'#6b5fb0'},
scenes:[
{when:'Friday, 20:15',h:'The screens go black',alt:'A control room with three dark screens and one that works.',nice:'saved the machines before restarting them',
p:['You are the investigator of a network that joins control centres for air traffic. The controllers hear noise on the line, and some screens go out. They stop the flights, because that is the safe thing to do.','The machines that have failed are routers of an old model. They are about twenty years old. Each minute, somebody new asks you whether it is an attack.'],
hint:'A router decides which way the data goes. When it restarts, it forgets what was happening to it a moment before.',
task:{type:'pick',q:'What do you ask for first?',o:[
['Restart all the routers. We have to fly.','Some would come back. And with each restart the reason for the failure would be deleted. If it happened again tomorrow, you would start from zero.'],
['Stop all the changes, and save the logs and the memory of the ones that have failed.','Now nobody will move the evidence. The flights are already on the ground, so these ten minutes do not cost safety, and they may save you days.',1],
['A statement: we are suffering a cyberattack.','You have a black screen and a feeling. If you say it and it is not true, you will spend the week denying it.']],
after:film(3,4,'What was happening on the network')},next:'Listen to the theories'},
{when:'Friday, 21:30',h:'Everybody has a theory',alt:'A board with photos and threads.',nice:'recognized the only fact among the theories',
p:['The meeting has twelve people, and thirteen opinions. You write everything on the board. A theory explains something. A fact can be checked, even if it does not suit you.'],
task:{type:'tap',q:'Which of these sentences is a fact that you can use?',rows:[
{t:'Director',b:'"It is too much of a coincidence, on a Friday the 13th."',s:'nothing behind it',why:'Coincidences are what a coincidence looks like. And the date does not appear in any log.'},
{t:'Press',b:'"Sources say that it is a foreign group."',s:'a headline, without a name or proof',why:'They may be quoting somebody who is quoting another. Ask where the first one got it from.'},
{t:'Technician',b:'"This afternoon a change was installed, and these routers received it."',s:'change request, with time, model and list of machines',hit:1},
{t:'Supplier',b:'"Our equipment does not fail."',s:'said very quickly',why:'It is an opinion, with a contract behind it. He may be right, but this does not prove it.'}],
won:'That one. It has a time, a list and somebody who signed it. It does not mean that it is the cause. It means that you can compare it with something.'},next:'Compare three lists'},
{when:'Saturday, 00:40',h:'Three lists on a table',alt:'Three sheets of paper under a lamp.',nice:'read the three lists together',
p:['What changed, what failed, and who came in. Each list alone tells you little.'],
body:lens([['What changed','<dl style="display:grid;gap:10px"><div><b>19:20</b> New patch and new equipment, group A: 14 routers</div><div><b>19:50</b> The same, group B: 11 routers</div><div><b>21:00</b> Group C: 12 routers. <mark>Cancelled</mark></div></dl>'],['What failed','<dl style="display:grid;gap:10px"><div><b>20:06 to 20:15</b> Restarts in group A: 13 of 14</div><div><b>20:31 to 20:44</b> Restarts in group B: 11 of 11</div><div>Group C: <mark>none</mark></div><div>Before they fell: memory and processor at 100%</div></dl>'],['Who came in','<dl style="display:grid;gap:10px"><div><b>19:18</b> Technician of the contractor, with a request</div><div><b>19:48</b> The same technician, with a request</div><div>Failed attempts: 3, all of them that technician</div><div>Unknown accounts or addresses: <mark>none</mark></div></dl>']]),
task:{type:'pick',q:'Open the three lists. What do they say together?',o:[
['That the technician did it on purpose.','They say that he came in with a request, and did what the request said. Doing damage on purpose and applying a bad change leave the same line. To accuse him you would need something more.'],
['That the failures follow the change, and not a person.','That is it. Those that received the change fell, in the same order and within the hour. Those that did not receive it are still standing. And nobody unknown appears.',1],
['Nothing. It could still be anything.','It could, but not with the same probability. The group that did not receive the change is your best witness.']],
after:film(5,6,'How to ask the question')},next:'Speak to the press'},
{when:'Saturday, 07:00',h:'Say only what you know',alt:'A microphone in front of a window at dawn.',nice:'said what you knew, and nothing more',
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
