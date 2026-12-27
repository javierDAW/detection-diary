(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,desk,mon,rack,mug,lamp,plant,per,lap,paper}=A,p=pal.sand;
const pics=[0,1,2,3,4,5];
const inner=(i,w,h)=>i===0?P(`M0 ${h}L${w*.35} ${h*.35} ${w*.55} ${h*.65} ${w*.7} ${h*.45} ${w} ${h}z`,'#2f6f73')+C(w*.75,h*.25,h*.1,'#ffd9a8'):i===1?C(w/2,h*.45,h*.2,'#ff8a4c')+R(w/2-4,h*.6,8,h*.4,'#2f6f73')+[0,60,120,180,240,300].map(a=>`<ellipse cx="${w/2}" cy="${h*.22}" rx="${h*.06}" ry="${h*.12}" fill="#f7ecdc" transform="rotate(${a} ${w/2} ${h*.45})"/>`).join('')+C(w/2,h*.45,h*.1,'#ff8a4c'):i===2?R(w*.2,h*.45,w*.6,h*.55,'#a5563f')+P(`M${w*.12} ${h*.48}L${w/2} ${h*.16} ${w*.88} ${h*.48}z`,'#7a1f2c')+R(w*.42,h*.66,w*.16,h*.34,'#ffd9a8'):i===3?P(`M0 ${h*.6}h${w}v${h*.4}H0z`,'#3f6fa8')+P(`M${w*.25} ${h*.6}h${w*.5}l-${w*.1} ${h*.14}h-${w*.3}z`,'#f7ecdc')+P(`M${w*.5} ${h*.2}v${h*.36}h${w*.2}z`,'#ff5b36'):i===4?P(`M${w*.2} ${h}q0-${h*.7} ${w*.3}-${h*.7}t${w*.3} ${h*.7}z`,'#6d3b38')+P(`M${w*.27} ${h*.42}l${w*.02}-${h*.24} ${w*.14} ${h*.14}zM${w*.73} ${h*.42}l-${w*.02}-${h*.24}-${w*.14} ${h*.14}z`,'#6d3b38')+C(w*.42,h*.5,4,'#ffd9a8')+C(w*.58,h*.5,4,'#ffd9a8'):C(w/2,h*.55,h*.28,'#c33a2a')+R(w/2-3,h*.16,6,h*.16,'#6d3b38')+P(`M${w/2} ${h*.22}q${w*.14}-${h*.12} ${w*.2} 0q-${w*.1} ${h*.1}-${w*.2} 0z`,'#2f6f73');
const fr=(x,y,w,h,q,c='#8a5a2c')=>R(x-10,y-10,w+20,h+20,c,4)+R(x-4,y-4,w+8,h+8,'#ffc27d')+`<svg x="${x}" y="${y}" width="${w}" height="${h}">${R(0,0,w,h,'#cfe3e6')}${q}</svg>`;
play({title:'Everything looks the same',dek:'The photos are in their place, with the same name. None of them opens.',
alt:'A wall full of framed pictures: a mountain, a flower, a house, a boat. In one of the frames, just the same as the others, there is a horned face.',
cover:room(p,680)+[0,1,2,3,4,5,6,7,8].map(k=>{const x=640+k%3*186,y=50+Math.floor(k/3)*196;return fr(x,y,146,150,k===4?R(0,0,146,150,'#5a3a2c')+devil(73,136,.62,'#170d1f','#ff8a4c'):inner([0,1,2,3,0,4,5,2,0][k],146,150))}).join(''),
who:{h:'cap',cap:'#2f6f73',hair:'#3a1d2c',skin:'#e8b898',top:'#a5563f'},
scenes:[
{when:'Friday 8 May, 16:20',h:'"This photo does not open"',alt:'A help desk with a person on the phone.',nice:'asked how many',
art:room(p)+win(p,60,30,320,220,{sun:[.5,.5,32],m:1})+desk(p,336,-300,1800,90)+lap(620,328,1.4,G(0,0,1,`<svg x="62" y="20" width="100" height="84">${inner(0,100,84)}</svg>`)+L('M70 30l84 66M154 30L70 96','#ff5b36',7))+per(380,240,.86,{h:'cap',cap:'#2f6f73',hair:'#3a1d2c',skin:'#e8b898',top:'#a5563f',hs:1})+mug(860,336,1),
p:['You attend to the calls for help at an architects\' studio. It is Friday, and it is twenty past four. Julia, from the first floor, calls: "I have a photo that does not open. I think it is damaged. It is not urgent."'],
body:term('$ dir "Site visit"\n  facade.jpg     2.4 MB   16:09\n  stairs.jpg     2.1 MB   16:09\n  roof.jpg       2.7 MB   16:09\n  plan.pdf       5.0 MB   16:09\n  4 files'),
task:{type:'pick',q:'What do you ask her?',o:[
['"Do you have another copy of the photo?"','A kind and practical question. It would close the call in two minutes, and the building would go on burning.'],
['"Does another one open?"','Neither that one, nor the next. "None opens," she says, and her voice changes. That question is worth more than any alarm.',1],
['"Has it got a strange ending, such as .locked?"','No. It is still called facade.jpg. And so, with that question, you would have discarded the right answer.']],
after:film(1,1,'What your alarm is looking for')},next:'Look inside'},
{when:'Friday 8 May, 16:24',h:'Look inside, not at the label',alt:'Two jars with the same label and different contents.',nice:'opened the jar instead of reading the label',
art:room(p)+desk(p,336,-300,1800,90)+[[460,'#ffb067'],[740,'#170d1f']].map(([x,c],i)=>G(x,336,1,R(-70,-200,140,200,'#cfe3e6',18,'opacity=".35"')+R(-60,-150,120,142,c,12)+(i?devil(0,-20,.42,'#ff5b36','#170d1f'):[0,1,2,3,4,5,6].map(j=>C(-36+j%3*36,-120+Math.floor(j/3)*38,15,'#c9803f')).join(''))+R(-78,-222,156,30,'#a5563f',6)+R(-54,-80,108,40,'#f7ecdc',3)+T(0,-53,'photo.jpg',21,'#170d1f'))).join(''),
p:['Each kind of file begins with the same letters, always. It is its signature. The name is only a label that anybody sticks on.'],
hint:'A JPG photo always begins with the bytes FF D8 FF. A PDF, with the letters %PDF. You can see it with any hexadecimal viewer.',
task:{type:'tap',q:'This is how four files begin. Which one is still a photo?',rows:[
{t:'16:09',b:'facade.jpg',s:'9A 41 C7 0E ...',r:'facade.jpg  9A 41 C7 0E 77 B2',why:'That is noise. It is called jpg, and inside there is no photo.'},
{t:'16:09',b:'stairs.jpg',s:'03 F1 6B D8 ...',r:'stairs.jpg  03 F1 6B D8 1C 90',why:'It has a D8, by chance and in the wrong place. The signature has to be at the beginning.'},
{t:'2025',b:'team-dinner.jpg',s:'FF D8 FF E0 ...',r:'team-dinner.jpg  FF D8 FF E0 00 10',hit:1},
{t:'16:09',b:'plan.pdf',s:'E7 5A 22 9F ...',r:'plan.pdf  E7 5A 22 9F 04 6D',why:'It should begin with %PDF. The plan is not there.'}],
won:'That one, and it has the date of last year. The others were written at 16:09. It has not damaged them: somebody has encrypted them without touching the name or the ending. That is why your alarm for .locked has not rung.',
after:film(2,4)},next:'Which computer is it?'},
{when:'Friday 8 May, 16:28',h:'Nobody edits three hundred photos in a minute',alt:'A long corridor of offices.',nice:'found it by its speed',
art:room(p)+desk(p,336,-300,1800,90)+[0,1,2,3].map(i=>mon(150+i*240,110,190,130,[0,1,2,3,4].map(j=>R(16+j*32,104-(i===2?86-j*6:14+(j*7+i*5)%16),22,i===2?86-j*6:14+(j*7+i*5)%16,i===2?'#ff5b36':'#7fd6cb',2)).join(''),'#0b0718','#241318')).join(''),
p:['The photos are on the shared drive, and anybody could have done it. You count how many files each computer has written in the last minute.'],
task:{type:'tap',q:'Which one do you disconnect?',rows:[
{t:'x 3',b:'Julia\'s computer',s:'a letter, twice, and an e-mail',r:'PC-JULIA winword.exe modified=3/min',why:'Julia is the one who called. She has it bad, but she is not the one who is doing it.'},
{t:'x 900',b:'The backup server',s:'reads nine hundred, and writes none of them',r:'BKP-01 read=900/min modified=0',why:'It reads. It is what it does every Friday. Though you should make sure that it does not copy the damaged ones on top of the good ones.'},
{t:'x 312',b:'The model-making computer',s:'one single program, 312 different files',r:'PC-MODEL unknown.exe modified=312/min distinct=312',hit:1},
{t:'x 40',b:'The rendering computer',s:'forty images, new ones',r:'PC-RENDER render.exe created=40/min modified=0',why:'It creates images. It does not change those of others. Forty Fridays a year like this.'}],
won:'Pull the cable. One program, 312 files in one minute. It does not matter what it is called, nor what ending it leaves: nobody works like that.',
after:film(5,6)},next:'How far did it go?'},
{when:'Friday 8 May, 16:45',h:'How do you know which ones they are?',alt:'Five doors',nice:'counted the damage without trusting the names',
p:['With another ransomware, you would look for the ending and you would have the list. Here all of them look good. And you have to tell Julia something.'],
task:{type:'fix',btn:'Do it',acts:[['note','Look for the ransom note in all the folders'],['time','Make a list of what was changed between 16:05 and 16:30'],['usb','Collect the USB drives that were plugged in'],['bkp','Protect the last copy from before 16:05'],['keep','Keep the encrypted files, and restore elsewhere'],['re','Restart the model-making computer']],
stand:[['note','How far it went','The note is in 41 folders. It is the only mark that it leaves.','Nobody knows which folders are bad. People are opening files one by one.'],['time','The list','1,204 files, with name and hour.','You will restore too much, or too little.'],['usb','The USB drives','One was in Julia\'s bag. It was not going to be a good weekend.','One goes home in a bag. It also travels through USB drives.'],['bkp','The backup','Yesterday\'s is good, and nobody is going to write on top of it.','Tonight the backup would copy the damaged files, with their good names.'],['keep','The damaged files','Saved. If somebody finds a flaw in this family some day, you will have something to recover.','They restored on top. If a piece was missing from the copy, it no longer exists anywhere.']],
all:'On Monday they are all working. Julia brings you a cake shaped like a photo.',note:{re:'You restarted that computer. What was in its memory, perhaps the key, is lost.'}}}],
truth:[['A photo that does not open.','It was encrypted, with its name intact.','K4 counts how many files one program changes, and does not look at the names.','kql/k4'],
['A quiet alarm.','It was looking for strange endings, and there were none.','Hunt H2 looks for this kind of writing.','hunts/peak_h2'],
['An order that nobody saw.','First it deleted the shadow copies.','Sigma 01 sees that order, and it comes before the damage.','sigma/01'],
['A text file.','The note is the only mark that shows how far it went.','Sigma 02 looks for it.','sigma/02']],
rule:'kql/k4',ruleP:'It does not ask what the file is called now. It asks who has written on so many in a row. That works with families that do not exist yet.',
keep:['A name is a label. Look inside the jar.','When something does not open, ask how many.','Look for the behaviour, and not for the ending.'],
real:'the ransomware Aur0ra, which encrypts without changing the name or the ending, deletes the shadow copies, looks for USB drives and shared folders and leaves the note !!!README!!!DO_NOT_DELETE.txt. Pcrisk and CYFIRMA described it in May 2026.',
made:'the studio, Julia, the numbers and the beginnings of the files. No victim has been published. The cake is also invented.'});
})();
