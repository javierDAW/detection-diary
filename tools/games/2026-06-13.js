(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,devil,desk,mon,mug,lamp,plant,per,ph,lock}=A,p=pal.violet;
const card=(x,y,s,r)=>`<g transform="translate(${x} ${y}) rotate(${r}) scale(${s})">${R(-90,-56,180,112,'#ff8a4c',12)}${R(-90,-26,180,18,'#7a1f2c')}${R(-70,8,34,26,'#ffd9a8',5)}${L('M40 4q12 14 0 30M54-4q20 22 0 46','#fff',5)}${R(-24,22,48,7,'#fff',3,'opacity=".6"')}</g>`;
const atm=(x,y,s,q='')=>G(x,y,s,R(-130,-400,260,400,'#4b8f98',12)+R(-130,-400,260,60,'#2f6f73',12)+T(0,-358,'CASH',36,'#ffe9b8','font-weight="700"')+R(-96,-322,192,120,'#0e1f26',8)+q+R(-96,-186,120,90,'#2f6f73',6)+[0,1,2,3,4,5,6,7,8].map(i=>R(-84+i%3*36,-176+Math.floor(i/3)*26,28,19,'#cdd6e2',3)).join('')+R(44,-176,52,14,'#170d1f',4)+R(-80,-70,160,20,'#170d1f',5)+P('M-60-60h120v34H-60z','#8fc7a0'));
const her={h:'short',hair:'#cdbbd0',skin:'#d99a7a',top:'#7a1f2c',gl:1};
play({title:'Your card is far away',dek:'It is on the kitchen table. It is also taking out money at a cash machine, in another city.',
alt:'A bank card on a kitchen table. A dotted line joins it to a phone, in front of a cash machine, held by a horned figure.',
cover:sky(pal.night,-300,0,1800,720)+R(-300,606,1800,160,'#1d0e33')+glow(900,330,300,280,'#ffe9b8',.35)+atm(900,606,1.2,T(0,-250,'300',52,'#7fd6cb','font-weight="700"'))+devil(1100,640,1.25,'#160a28','#ff8a4c')+L('M1050 560Q1010 500 990 480','#160a28',34)+A.ph(976,452,.42,C(0,0,20,'#ff8a4c'),'#f7ecdc')+P('M560 640h300l60 80H520z','#6d3b38')+card(690,674,.62,-8)+P('M730 640Q820 520 960 452','none','stroke="#ff8a4c" stroke-width="7" stroke-dasharray="2 18" stroke-linecap="round" class="lit"'),
who:{h:'short',hair:'#170d1f',skin:'#c68a64',top:'#2f6f73'},
scenes:[
{when:'Saturday 14 March, 12:10',h:'Your aunt and the bank',alt:'A kitchen with a woman, a phone and a card.',nice:'stopped the tap',
art:room(p)+win(p,820,30,300,220,{sun:[.4,.4,32],m:1,seed:4})+desk(p,336,-300,1800,90,'#6d3b38','#a5563f')+per(420,240,.9,her)+A.ph(600,226,1.05,R(-32,-52,64,24,'#ff8a4c',5)+C(0,14,22,'#cdbbd0')+L('M-30 52h60','#8f7f90',6),'#f7ecdc')+card(760,304,.5,-10)+mug(260,336,1),
p:['You are eating at your aunt Carmen\'s. She has received a message from the bank: the card needs a security update. The application was in the link.','It fills the whole screen. "Bring your card close to the back of the phone and do not move it."'],
body:sign('Security update','<p>Bring your card close to the phone.</p><p><b>Do not close this window.</b></p>'),
hint:'NFC is the radio of the cards without contact. A phone can speak it in order to pay, and also in order to listen to a card.',
task:{type:'pick',q:'She already has the card in her hand. What do you do?',o:[
['I let her finish: it only reads the number.','The number is printed on it. If they wanted that, they would have asked for a photo.'],
['I take the card off her, and turn on airplane mode.','Good. She says that yesterday she did it with the other card, and that nothing happened. Hold on to the table.',1],
['I press the back button.','It does nothing. The application has put itself in a mode for shop tablets, from which you cannot leave.']],
after:film(1,2)},next:'What happened yesterday'},
{when:'Friday 13 March, 19:02',h:'A conversation with two rooms',alt:'A kitchen on one side and a cash machine on the other.',nice:'saw the card in two places at once',
art:room(p)+desk(p,336,-300,900,90,'#6d3b38','#a5563f')+R(590,0,16,420,'#160a28')+`<g transform="translate(606 0)">${R(0,0,900,420,'#14102c')}${R(0,346,900,90,'#0b0718')}</g>`+card(300,250,.9,-8)+A.ph(470,230,.9,C(0,0,24,'#ff8a4c'),'#f7ecdc')+atm(860,350,.8,T(0,-250,'PIN?',46,'#7fd6cb','font-weight="700"'))+devil(1070,350,.9,'#0b0718','#ff8a4c'),
p:['A card does not give a number and that is it. When it pays, it talks: the machine asks it a question, and the card answers with a signature that only it can make, and which is of use only once.','Nobody can copy that. But it can be carried to another place.'],
body:lens([['In the kitchen','<div>19:02:04 &nbsp; the phone asks: <b>who are you?</b></div><div>19:02:05 &nbsp; the card answers</div><div>19:02:09 &nbsp; the phone asks: <b>sign this</b></div><div>19:02:10 &nbsp; the card signs</div>'],['At the cash machine','<div>19:02:04 &nbsp; the machine asks: <b>who are you?</b></div><div>19:02:05 &nbsp; the thief\'s phone answers</div><div>19:02:09 &nbsp; the machine asks: <b>sign this</b></div><div>19:02:10 &nbsp; the thief\'s phone gives the signature</div>']]),
task:{type:'pick',q:'Something is still missing for the machine to give out money. How do they get it?',o:[
['They already have it: it is on the chip.','The chip never says the PIN. It only answers whether you are right.'],
['The application asks her for it, just when the machine does.','That is it. "To finish the verification, type the PIN of your card." She typed it. The machine counted the notes.',1],
['They try until they are right.','At the third attempt, the machine would swallow the card. In this case, a phone.']],
after:film(3,5,'A card in two places')},next:'The bank\'s point of view'},
{when:'Friday 13 March, 19:03',h:'What the bank saw',alt:'A bank office with a person who looks at a map.',nice:'found the only thing that was strange',
art:room(pal.steel)+desk(pal.steel,336,-300,1800,90)+mon(420,44,360,226,C(80,140,9,'#7fd6cb')+C(270,50,9,'#ff5b36')+L('M80 140Q160 40 270 50','#ffd9a8',4,'stroke-dasharray="3 10"')+P('M20 180q60-60 110-40t90-60 100-30v140H20z','#2b3f5c','opacity=".6"'),'#0b0718','#16283f')+per(240,240,.86,{h:'long',hair:'#3a1d2c',skin:'#e8b898',top:'#3f6fa8'}),
p:['You ring the bank. An operator looks at yesterday\'s withdrawal. "Good card, good chip, good PIN," she says. "It was you."'],
task:{type:'tap',q:'She reads you the last four operations. Which one could not have been Carmen?',rows:[
{t:'13:40',b:'Supermarket, 31.20',s:'in her street, card with PIN',r:'POS 5411 auth=chip+pin geo=home',why:'It was her. She still has the lentils.'},
{t:'18:15',b:'Chemist, 9.80',s:'in her street, without contact',r:'POS 5912 auth=contactless geo=home',why:'It was her as well. It is on the corner.'},
{t:'19:03',b:'Cash machine, 300.00',s:'600 kilometres away, card with PIN',r:'ATM 6011 auth=chip+pin(NFC) geo=+600km dt=48min',hit:1},
{t:'20:10',b:'Bakery, 2.10',s:'in her street, without contact',r:'POS 5462 auth=contactless geo=home',why:'It was her. And it is the best proof: an hour later, the card was still at home.'}],
won:'That one. Everything is correct, except the place and the time. Chemist, 600 kilometres, bakery, all in less than two hours. No card runs so fast.',
after:film(6,6)},next:'Help her'},
{when:'Saturday 14 March, 12:40',h:'In which order?',alt:'Two people at a kitchen table.',nice:'closed the tap before crying over the milk',
art:room(p)+win(p,60,30,320,220,{sun:[.7,.5,30],m:1})+desk(p,336,-300,1800,90,'#6d3b38','#a5563f')+per(480,240,.9,{...her,sad:1})+per(740,240,.9,{h:'short',hair:'#170d1f',skin:'#c68a64',top:'#2f6f73'})+mug(610,336,.9)+card(900,310,.4,12),
p:['She wants to throw the phone in the bin. She feels ashamed, and says that at her age she should have known. Remind her that the thief had to invent an application, two servers and an accomplice in another city.'],
task:{type:'order',q:'Tap the four steps in order.',o:['Report it to the police, with the hour and the place of the cash machine','Block both cards with the bank','Change the bank password, from your phone','Keep the application and the messages, without opening them again'],ok:[1,2,3,0],
why:{0:'You will do it, and you need the data. In the meantime, the cards are still working.',2:'Soon. The application also reads her messages, with the codes. But a card that works is money that goes out today.',3:'It is the proof that the bank is going to ask you for. First, what is still open.'},
won:'That is it. The machine keeps recordings for a few weeks, so the hour is valuable. And Carmen has told it in her group of friends. Two had received the same SMS.'}}],
truth:[['A message from the bank.','The application was not in the store. It came through a link.','This rule looks for applications that imitate cards and come from outside.','sigma/android_nfc'],
['A window that does not close.','It used a mode of shop tablets, so that nobody could leave.','This one looks for that mode.','sigma/android_kiosk'],
['A card that is read.','What it said travelled live to another phone, next to a cash machine.','Hunt H3 looks for that road.','hunts/peak_h3'],
['A verification code.','The application read the messages and sent them on.','This one sees the permission.','sigma/android_sms']],
rule:'sigma/android_nfc',ruleP:'It needs a tool that manages the phones of your company. On a private phone, the only defence is to know that this exists.',
keep:['Never bring your card close to a phone because a message asks for it.','They do not copy the card. They borrow it while you hold it.','If it does not let you leave, turn on airplane mode.'],
real:'the two families, DevilNFC and NFCMultiPay, aimed at clients of banks in Europe and Latin America, the window that does not close, the live conversation of the card, the PIN asked for at the right moment and the reading of the messages. Cleafy published it on 18 May 2026, after an incident in March.',
made:'Carmen, the kitchen, the dates, the amounts, the 600 kilometres and the seconds of the conversation.'});
})();
