(()=>{const{P,R,L,G,glow,pal,shadow,lines,door}=A,p=pal.blood;
const book=(x,y,s,q='')=>G(x,y,s,P('M-230 34L-190-150Q-90-176 0-142 90-176 190-150L230 34Q110 2 0 40-110 2-230 34z','#6b2338')+P('M-214 20L-178-146Q-84-168 0-134 84-168 178-146L214 20Q104-10 0 26-104-10-214 20z','#fff0cf')+L('M0-134V26','#d9c7a8',5)+q);
const names=lines(-160,-116,120,5,'#331c1e',24,.6)+lines(34,-116,110,3,'#331c1e',24,.6)+R(30,-46,140,14,'#ff5b36',3)+R(30,-24,96,14,'#ff5b36',3);
play({title:'The log that obeys',dek:'Somebody signs the visitors\' book with a very strange name. They do not want to come in. They want you to read it.',
alt:'An old visitors\' book open on a counter, lit by a candle. Two of its lines glow, and a horned shadow comes out of the page.',
who:{h:'long',hair:'#16070e',top:'#a52b33',skin:'#e8b898'},
scenes:[
{when:'Tuesday 22 September, 07:30',h:'The people who could not come in',alt:'A counter with a visitors\' book and a queue of shadows.',nice:'saw the name that is not a name',
p:['You look after the door through which the people who work from home come in. It is an appliance called NetScaler. When somebody makes a mistake with the password, it writes down the name in a log.','You are reading the failures of the night. Nobody got in, so nobody else is going to look at them.'],
hint:'A log is the diary of a machine. It keeps what it is told, without asking itself whether it makes sense.',
task:{type:'tap',q:'All of them failed. Which one did not want to come in?',rows:[
{t:'02:11',b:'user = m.lopez',s:'wrong password, three times',r:'AAA LOGIN_FAILED : User m.lopez - Client_ip 198.51.100.7',why:'Marta has been awake with the baby. She got in at the fourth attempt.'},
{t:'02:40',b:'user = admin',s:'wrong password, 212 times',r:'AAA LOGIN_FAILED : User admin - Client_ip 203.0.113.9 (x212)',why:'It is a robot that tries common names. It is annoying, and it happens every night in the whole world.'},
{t:'03:05',b:'user = x`fetch http://...|sh`',s:'wrong password, once',r:'AAA LOGIN_FAILED : User x`fetch http://...|sh` - Client_ip 192.0.2.44',hit:1},
{t:'03:52',b:'user = m.lopes',s:'wrong password, once',r:'AAA LOGIN_FAILED : User m.lopes - Client_ip 198.51.100.7',why:'Marta again, with one letter wrong. People are called things that look like names.'}],
won:'That one. Nobody is called that. It is an order for the system, written in the box of the name. The sign-in failed, as they wanted: what mattered to them was that it should be written down.',
after:film(1,3,'Somebody will read it')},next:'Who reads the log?'},
{when:'Tuesday 22 September, 07:50',h:'Who reads the log?',alt:'A robot arm that turns the pages of a book.',nice:'knew who executes the name',
p:['The name is only text. It has been there since five past three, and a text does not do anything by itself.'],
task:{type:'pick',q:'What has to happen for that name to be dangerous?',o:[
['That you read it.','You can stay calm. You read an order and do nothing. The danger is in a reader that cannot tell the difference between reading and obeying.'],
['That a program reads the log and pastes the text into an order for the system.','Exactly. Every so often, a small script of the appliance itself goes through that log to look for errors. It works as root. When it got to that line, it did what the line said.',1],
['That the password is correct.','If it had been, it would not have been written in this log. For this attack, failing is a requirement.']],
after:film(4,4,'The script that obeyed')},next:'Look for what it left'},
{when:'Tuesday 22 September, 08:20',h:'A page that does not exist, and weighs too much',alt:'A set of scales with a sheet of paper on each side.',nice:'weighed the pages that do not exist',
p:['If somebody left a hidden page, it will answer whoever knows it, and pretend to the others. You look at the visits that received "404, not found".'],
hint:'When a page does not exist, the server always sends the same short text. That is why all the "not found" answers weigh the same.',
task:{type:'tap',q:'Which of these pages does exist?',rows:[
{t:'404',b:'/favicon2.ico',s:'315 bytes',r:'GET /favicon2.ico 404 315',why:'315 bytes. It is the "not found" text of this appliance, no more and no less.'},
{t:'404',b:'/wp-login.php',s:'315 bytes',r:'GET /wp-login.php 404 315',why:'A robot is looking for another kind of website. It weighs the same as the others.'},
{t:'404',b:'/vpn/scripts/x.php',s:'48,102 bytes',r:'POST /vpn/scripts/x.php 404 48102',hit:1},
{t:'404',b:'/old/index.html',s:'315 bytes',r:'GET /old/index.html 404 315',why:'Somebody saved an address from years ago. 315 bytes, like all of them.'}],
won:'That one. It says "I am not here", with a voice that weighs a hundred and fifty times more than the others. The answers of the attacker are travelling inside.',
after:film(5,6)},next:'Decide about the appliance'},
{when:'Tuesday 22 September, 09:00',h:'Do not press restart',alt:'A red button on a wall.',nice:'saved the evidence before restarting',
p:['The vendor does not have a fix yet, but recommends restarting. Your boss already has his finger on the button.'],
task:{type:'order',q:'Tap the four steps in order.',o:['Rebuild the appliance from a clean image, with the fix when it exists','Save the memory, the logs and the crashes','Isolate it, and stop the copy to its twin','Change the passwords and certificates that it knew'],ok:[2,1,0,3],
why:{0:'It is the way of being sure, but if you begin there you delete everything that could tell you what they did.',1:'Almost. While you copy, they are still inside, and its twin receives everything that they change.',3:'If you change them now, they will read the new ones. It is still their house.'},
won:'That is the order. Close, save, rebuild, and change the keys at the end. They had prepared the page to survive a restart: the button would only have deleted your evidence.'}}],
truth:[['A name that is not a name.','They failed the sign-in on purpose, so that the appliance would write down an order.','K2 looks for orders in the box of the name.','kql/k2'],
['A script that reviews the log.','It read the line and obeyed it as root. The log was filled by strangers, and nobody had thought about it.','Hunt H3 reviews what is written before the sign-in.','hunts/peak_h3'],
['A page that is not found.','It was a hidden page, disguised as a 404. The answers went inside.','K3 weighs the "not found" answers.','kql/k3'],
['A shell with too many permissions.','They left the system shell with the permission of root, to come back whenever they liked.','Sigma 02 sees that change.','sigma/02']],
rule:'kql/k3',ruleP:'A page that does not exist weighs little, and always the same. This query looks for the ones that weigh too much.',
keep:['What strangers write is still suspicious, even if you have saved it yourself.','A failed sign-in can be a successful attack.','Do not ask only whether a page exists. Ask how much it weighs.'],
real:'the two flaws of NetScaler (CVE-2026-88772 and CVE-2026-88771), the order hidden in what the appliance writes down, the hidden pages that answer 404, the shell with the permission of root and the warning not to restart first. Citrix confirmed them on 27 September 2026.',
made:'Marta, the hours, the names in the log, the sizes of the pages and your boss.'});
})();
