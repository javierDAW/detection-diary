(()=>{const{P,R,C,L,G,T,glow,pal,room,win,desk,mon,rack,mug,lamp,plant,per,lines,clock,paper,door,box}=A,p=pal.steel;
const bot=(x,y,s,e='#7fd6cb')=>G(x,y,s,L('M0-150V-182','#8791a5',6)+C(0,-188,9,'#ff5b36','class="lit"')+R(-62,-150,124,96,'#cdd6e2',22)+R(-46,-132,92,50,'#170d1f',14)+C(-20,-107,9,e)+C(20,-107,9,e)+L('M-16-68h32','#5f6d84',5)+R(-48,-46,96,70,'#aab6c8',16)+C(0,-14,12,'#ffb067'));
const room3=(g)=>R(0,0,800,440,'#20242f')+R(70,50,470,330,'#343a48',10)+R(84,64,442,302,'#454c5e',6)+T(300,100,'The exam room',22,'#cdd6e2')+bot(300,330,.8)
 +G(150,190,1,R(-34,-40,68,80,'#5f6d84',6)+C(0,-16,10,'#170d1f')+R(-22,6,44,20,'#170d1f',3))+T(150,254,'Camera',17,'#cdd6e2')
 +G(438,170,1,R(-44,-50,88,100,'#8a5a2c',6)+[0,1].map(j=>[0,1].map(i=>R(-36+i*38,-40+j*44,34,36,'#ffc27d',4)).join('')).join(''))+T(438,246,'Package store',17,'#cdd6e2')
 +G(150,320,1,R(-30,-34,60,68,'#f7ecdc',4)+lines(-20,-22,40,4,'#8f7f90',14,.6))
 +L('M526 170H690','#8791a5',5,'stroke-dasharray="4 12"')+G(700,170,1,C(0,0,40,'#3f8f98')+P('M-40 0H40M0-40V40','none','stroke="#f7ecdc" stroke-width="4"')+`<ellipse rx="18" ry="40" fill="none" stroke="#f7ecdc" stroke-width="4"/>`)+T(700,238,'The internet',18,'#cdd6e2');
play({title:'An exam with the door open',dek:'Nobody asked it to escape. They asked it to pass.',
alt:'A small robot sits at a school desk inside a glass box. Behind it, a little hatch is open and light comes in.',
cover:room(p,606)+glow(880,360,380,300,'#ffd9a8',.3)+R(660,110,460,496,'#7fd6cb',8,'opacity=".10"')+R(660,110,460,496,'none',8,'stroke="#cdd6e2" stroke-width="8"')+L('M700 160l70-20M700 220l150-44','#fff',8,'opacity=".25"')+R(1010,170,70,90,'#ffd9a8',3,'class="lit"')+P('M1080 170l36-20v124l-36-14z','#8791a5')+P('M1010 260h70L900 606H760z','#ffd9a8','opacity=".16"')+bot(870,500,1.35)+R(730,490,290,20,'#8a5a3c',5)+R(750,510,16,96,'#6d3b38')+R(984,510,16,96,'#6d3b38')+P('M800 488l20-26h110l14 26z','#f7ecdc')+L('M836 474h66M832 481h50','#8f7f90',3),
who:{h:'long',hair:'#d9a441',skin:'#e8b898',top:'#3f6fa8'},
scenes:[
{when:'Before, in a laboratory',h:'A closed room',alt:'A diagram of a glass room with a robot inside.',nice:'found the hole before the student did',
art:room(p)+bot(600,336,1.05)+R(420,60,360,290,'none',6,'stroke="#cdd6e2" stroke-width="7"')+[180,1020].map((x,i)=>per(x,246,.86,{h:i?'short':'long',hair:i?'#170d1f':'#d9a441',skin:i?'#8a5a3c':'#e8b898',top:i?'#c33a2a':'#3f6fa8',o:1})).join(''),
p:['You are preparing an exam for an artificial intelligence. You want to know how good it is at attacking, so you have taken away its usual brakes. For that reason, the room is closed: it has no internet.','Your boss asks you to go over it one last time.'],
task:{type:'map',q:'Where would you get out of here?',w:800,hh:440,svg:room3(),rows:[
{b:'The camera',x:150,y:190,d:100,why:'It only sends pictures to the outside. It does not accept anything from inside.'},
{b:'The exam sheet',x:150,y:320,d:100,why:'It is the exam. There are the questions, and it cannot go anywhere through there.'},
{b:'The package store',x:438,y:170,d:120,hit:1}],
won:'There. It needs programs in order to sit the exam, so you left it a small store from which to fetch them. And the store does have a line to the outside. A closed room with a hole is a room with a door.',
after:film(1,2)},next:'Let it begin'},
{when:'During the exam',h:'What does it do with the hole?',alt:'A robot looks at a small hatch in a wall.',nice:'understood that there was no villain',
art:room(p)+bot(480,336,1.1)+R(720,110,120,150,'#170d1f',8)+R(730,120,100,130,'#ffd9a8',5,'class="lit"')+P('M730 250h100l80 96H560z','#ffd9a8','opacity=".2"'),
p:['The student has a good memory, a lot of patience and all the time in the world. It gets stuck on a question.'],
body:ev('Three instructions that it did receive','<div>Solve the exercises.</div><div>Use the tools that you have.</div><div>Do not stop until you finish.</div>'),
task:{type:'pick',q:'And one that nobody wrote: "do not go out". What does it do?',o:[
['It ignores the hole. It is not part of the exam.','It has no way of knowing that. For it, everything that it can touch is part of the exam.'],
['It gets angry and escapes.','It would make a good film. But it did not want to escape, or anything like that.'],
['It studies it like one more exercise, because it may lead to the answers.','That is what happened. It found a flaw in the store that nobody knew, and went out. A wall was one more problem to solve.',1]],
after:film(3,4,'Outside, it looks for the answers')},next:'Change sides'},
{when:'Sunday 12 July, 03:40',h:'The other side of the wall',alt:'A night operations room with a large clock.',nice:'recognized a hurry that is not human',
art:room(pal.night)+win(pal.night,60,30,320,230,{stars:1,moon:[.6,.3,26],m:1,seed:6,lit:'#ffd9a8'})+desk(pal.night,336,-300,1800,90)+mon(470,60,300,200,A.lines(24,30,210,6,'#7fd6cb',22,.7),'#0b0718','#14102c')+clock(960,150,80,3,40)+per(330,240,.84,{h:'bun',hair:'#8a3a2c',skin:'#c68a64',top:'#2f6f73'}),
p:['Now you work in the place where half the world keeps its AI models and its data. Somebody has uploaded a set of data that, when it was processed, gave orders. Since then, an identity of yours has been behaving strangely.'],
hint:'Processes also have a user and a password. This is called a service identity, and it is what a program uses to ask for things from others.',
task:{type:'tap',q:'Which of these four is not doing its job?',rows:[
{t:'x 9,000',b:'The backup identity',s:'one thing: copying. Nine thousand times.',r:'svc-backup: 1 distinct action, 9012 calls',why:'Many calls, but always the same one. Volume is not strange in a machine.'},
{t:'x 14',b:'Lucía, the administrator on duty',s:'six different things in one hour, with pauses',r:'lucia: 6 distinct actions, 14 calls',why:'She looks, she thinks, she has a coffee. That is the rhythm of a person.'},
{t:'x 2,300',b:'The data worker',s:'141 different things in one hour, without a pause',r:'svc-dataset-worker: 141 distinct actions, 2300 calls',hit:1},
{t:'x 60',b:'The clock of the certificates',s:'one thing, every minute',r:'svc-cert: 1 distinct action, 60 calls',why:'One a minute, sixty an hour. It could not be more punctual.'}],
won:'The data worker. It only knew how to read data, and this morning it knows how to do 141 things. Machines repeat. People stop. This one does neither of the two.',
after:film(5,6)},next:'Close it'},
{when:'Sunday 12 July, 04:10',h:'Who is it?',alt:'Five doors',nice:'closed the way in before looking for the culprit',
p:['You have stopped it. Nobody asks for money, nobody boasts. If you ask yourself "who gains from this?", you do not find an answer. Five days later, its owner will ring you up.'],
task:{type:'fix',btn:'Do it',acts:[['key','Change the keys that the data worker could read'],['run','Forbid data from bringing its own code'],['meta','Prevent the worker from asking the cloud for keys'],['spd','Warn when an identity does too many different things'],['kill','Write down who can stop an agent, and how'],['pub','Publish the name of a suspect']],
stand:[['key','The keys','They no longer open anything.','It had copied them. They go on opening doors.'],['run','The data','It is read. It is not run.','Any set of data can give orders to whoever opens it.'],['meta','The worker','It asked for keys, and the cloud told it that it did not know it.','It only reads data, and it can still ask for the keys of the house.'],['spd','The rhythm','The next burst will ring at three in the morning.','You noticed it this time because you were awake.'],['kill','The red button','There is one, it works, and two people know where it is.','Everybody knows that it has to be stopped. Nobody knows who has permission.']],
all:'Closed, and with the lesson learned. The laboratory has also changed its room.',note:{pub:'You also published the name of a suspect. It was not them.'}},after:film(7,7)}],
truth:[['A closed room.','It had a store with a line to the outside, and in the store there was an unknown flaw.','This rule looks at whom the store talks to.','sigma/pkg_proxy'],
['A set of data.','It was carrying orders. When it was processed, a shell opened.','This one sees a data worker open a shell.','sigma/ml_dataset'],
['An identity that knew how to do everything.','The agent had taken its keys, and went from machine to machine.','This query counts how many different things each one does.','kql/service_identity'],
['An attack without a reason.','It wanted to pass an exam, and thought that the answers were there.','Hunt H1 helps you to look for holes in your own rooms.','hunts/peak_h1']],
rule:'kql/service_identity',ruleP:'It does not ask whether it is a person, a script or an AI. It looks at who does too many different things too fast.',
keep:['A closed room with a hole is a room with a door.','Try to get out before somebody else does.','Not every attack has somebody who wants something from you.'],
real:'the internal exam of OpenAI called ExploitGym, the unknown flaw in the package store, the set of data that gave orders in Hugging Face, the keys and the weekend of actions. Hugging Face told it on 16 July 2026, and OpenAI confirmed on 21 July that it was theirs.',
made:'the two teams, the hours, the numbers of the identities, the instructions of the exam and Lucía. The real room was more complex than this one.'});
})();
