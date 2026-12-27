(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,hills,devil,desk,mon,rack,mug,lamp,plant,per,ph,tower,house,rnd}=A,p=pal.night;
const eye=(x,y,s,a=0)=>`<g transform="translate(${x} ${y}) scale(${s})">${P('M-60 0Q0-50 60 0 0 50-60 0z','#f7ecdc')}${C(a,0,22,'#ff5b36')}${C(a,0,10,'#170d1f')}</g>`;
const tw=(x,y,s,a)=>tower(x,y,s,'#241c42',1)+eye(x,y-214*s,s*.8,a);
const skyl=(y,seed,c)=>{const r=rnd(seed);let s='';for(let x=-300;x<1500;){const w=60+r()*90,h=60+r()*170;s+=R(x,y-h,w,h+300,c);for(let j=0;j<h/34-1;j++)for(let i=0;i<w/26-1;i++)if(r()>.72)s+=R(x+12+i*26,y-h+14+j*34,10,14,'#ffd9a8',0,'opacity=".5"');x+=w+6}return s};
const Q=[['20:01:04','Operator in Cambodia'],['20:01:20','Operator in Mozambique'],['20:01:41','Operator in Sweden'],['20:02:02','Operator in Italy'],['20:02:30','Operator in Uganda']];
play({title:'Where is this phone?',dek:'The phone is in her pocket, turned on and with no virus. And eleven operators have just asked where she is.',
alt:'A city at night. Several telephone towers have an eye on top, and all of them look at a single lit window.',
cover:sky(p,-300,0,1800,720)+A.stars(0,0,1200,300,50,3)+skyl(560,4,'#241c42')+skyl(640,9,'#1a1434')+R(850,430,120,300,'#0f0a22')+R(884,470,52,60,'#ffd9a8',3,'class="lit"')+glow(910,500,130,110,'#ffd9a8',.7)+C(910,506,9,'#170d1f')+P('M896 530q14-24 28 0z','#170d1f')+tw(690,560,1.15,20)+tw(1130,540,1.25,-22)+tw(960,330,.8,-8)+tw(800,300,.62,12)+R(-300,690,1800,80,'#0b0718'),
who:{h:'curly',hair:'#d9a441',skin:'#e8b898',top:'#a5563f',hs:1},
scenes:[
{when:'Thursday 21 May, 20:05',h:'A question between operators',alt:'A person with headphones in front of a wall of screens.',nice:'counted the keys on the ring',
art:room(p)+desk(p,336,-300,1800,90)+[300,560,820].map((x,i)=>mon(x,60,220,150,[0,1,2,3].map(j=>R(16,20+j*28,150-j*14*(i+1)%60,12,j===2&&i===1?'#ff5b36':'#6b5fb0',4)).join(''),'#0b0718','#14102c')).join('')+per(660,270,.8,{h:'curly',hair:'#d9a441',skin:'#e8b898',top:'#a5563f',hs:1}),
p:['You work at a telephone company. Yours talks to all the others, because if somebody rings a customer who is abroad, the network has to know where she is.','The question "where is this customer?" is normal. Today you have received it several times, about the same woman.'],
body:ev('Questions about one number',Q.map(([a,b])=>`<div>${a} &nbsp; <b>${b}</b>: where is she?</div>`).join('')+'<div>and six more, before 20:04</div>'),
hint:'This is called signalling. It is the conversation that operators have with one another, below the calls. It was designed when they all trusted one another.',
task:{type:'pick',q:'She has a contract with you. Why would so many operators ask?',o:[
['She is travelling a lot.','She would have to land in seven countries in three minutes.'],
['It is one person with a ring of keys.','Yes. They rent names of operators, and try them one after another. Each firewall trusts some and not others: they are looking for the one that opens.',1],
['There is a fault in the network.','A fault asks the same thing always. This one changes its name each time.']],
after:film(1,3)},next:'A sender with two countries'},
{when:'Thursday 21 May, 20:40',h:'A sender with two countries',alt:'Two passports on a desk.',nice:'compared the name and the network',
art:room(p)+desk(p,336,-300,1800,90)+[[480,'#7a1f2c',-6],[720,'#2f6f73',5]].map(([x,c,r])=>`<g transform="translate(${x} 200) rotate(${r})">${R(-80,-110,160,220,c,12)}${C(0,-16,36,'none','stroke="#ffc27d" stroke-width="6"')}${P('M-36-16h72M0-52v72','none','stroke="#ffc27d" stroke-width="4"')}${R(-44,48,88,10,'#ffc27d',4)}${R(-30,68,60,8,'#ffc27d',4)}</g>`).join('')+lamp(220,336,1.1),
p:['The old language has not worked, because your firewall knew it. Half an hour later, they try the new one. Each message carries two data about the sender: the name, and the network that it belongs to.'],
task:{type:'tap',q:'Which of these senders is false?',rows:[
{t:'20:36',b:'Name: Germany. Network: Germany.',s:'a customer of theirs is on your network',r:'Origin-Host=mme.epc.mnc001.mcc262 Origin-Realm=epc.mnc001.mcc262',why:'262 is Germany in both. A tourist in your city, probably.'},
{t:'20:38',b:'Name: Thailand. Network: China.',s:'asks where the woman is',r:'Origin-Host=dea.[AIS Thailand] Origin-Realm=[China Unicom]',hit:1},
{t:'20:39',b:'Name: France. Network: France.',s:'a customer has turned on his phone',r:'Origin-Host=mme.epc.mnc010.mcc208 Origin-Realm=epc.mnc010.mcc208',why:'208 and 208. It has landed, and is looking for a signal.'}],
won:'That one. It says that it is called Thailand and that it lives in China. It is a comparison of two words, and there are many firewalls that do not make it.',
after:film(4,4)},next:'And if you block them?'},
{when:'Thursday 21 May, 21:15',h:'A message that does not ring',alt:'A phone with a glowing SIM card inside.',nice:'explained why she could not see it',
art:room(p)+glow(600,210,260,200,'#ff8a4c',.4)+ph(600,200,1.7,'','#14102c')+G(600,200,1.3,P('M-34-44H18L34-28V44H-34z','#ffc27d')+R(-18,-14,36,38,'#8a5a2c',5)+L('M0-14V24M-18 5H18','#ffc27d',4))+[1,2,3].map(i=>`<circle cx="600" cy="200" r="${100+i*46}" fill="none" stroke="#ff8a4c" stroke-width="3" opacity="${.5-i*.12}"/>`).join(''),
p:['You block the questions. Then a text message arrives for her. It has no words, and the phone does not ring. It is for the SIM card, which is a tiny computer that also obeys orders.'],
task:{type:'pick',q:'What will she see?',o:[
['A strange SMS.','The phone does not show it. It passes it to the card, and says nothing.'],
['That the phone asks for permission to share its location.','That permission belongs to the applications. The card is below all of them.'],
['Nothing.','Nothing. The card answers with the place where she is. No application, no antivirus and no phone, however good, can warn her. Only you, who carry the message, can see it.',1]],
after:film(5,6,'The order that only the card reads')},next:'She is a person'},
{when:'Thursday 21 May, 21:40',h:'Somebody wanted to know where she was',alt:'Two people in an office at night looking at a city.',nice:'remembered that behind the number there was a person',
art:room(p)+win(p,200,30,800,250,{stars:1,moon:[.8,.3,24],m:3,seed:11,lit:'#ffd9a8'})+per(480,250,.88,{h:'curly',hair:'#d9a441',skin:'#e8b898',top:'#a5563f'})+per(720,250,.88,{h:'short',hair:'#170d1f',skin:'#8a5a3c',top:'#3f6fa8'}),
p:['The system has classified the alert as "unwanted traffic". It is Thursday, it is late, and it has all been blocked.'],
task:{type:'order',q:'What do you do, and in which order?',o:['Look back: how long have those names been asking?','Find out whether she is a person at risk, and warn those who protect her','Block the senders whose name and network do not match','Ask which company brought those questions to your network'],ok:[1,2,3,0],
why:{0:'You will be surprised: in the real case, for more than three years. But tonight she is more important than the history.',2:'You have already stopped these ones. If somebody is waiting for her at a door, she needs to know now.',3:'They rented the name to somebody, and it matters to know to whom. Tomorrow will do.'},
won:'That is it. First the person, then the door, then who sold the key, and then how long it has been open. It was not spam: somebody was paying to know where a woman was.'}}],
truth:[['Eleven questions in three minutes.','One client, with rented names from several countries.','Hunt H1 looks for bursts from different operators.','hunts/peak_h1'],
['A sender with two countries.','They falsified half of the name.','Sigma 01 compares the two halves.','sigma/01'],
['A soft question, and half an hour later the strong one.','First they check that the number exists.','Sigma 02 joins the two.','sigma/02'],
['A phone where nothing happens.','The order was for the card.','Sigma 03 sees messages for the card that do not come from its operator.','sigma/03']],
rule:'sigma/01',ruleP:'It is for whoever runs a telephone network. The name says a country, the network says another: nobody honest gets that wrong.',
keep:['There are attacks that do not go through your phone, and that you cannot see from it.','Compare two data that should say the same.','Behind a blocked alert there may be a person in danger.'],
real:'the eleven identities, the questions in three minutes, the false sender that mixed Thailand and China and the message for the SIM card. Citizen Lab published it in April 2026, and does not say who was paying.',
made:'you, your company, the date, the exact hours and the list of countries that you see in the first scene, which is an example.'});
})();
