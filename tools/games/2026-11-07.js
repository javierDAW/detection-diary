(()=>{const{P,R,C,L,G,T,glow,pal,room,win,devil,shadow,beam,desk,mon,mug,lamp,per,gauge,clock,city,stars}=A,p=pal.ice;
const bag=(x,y,s=1,c='#ffc27d')=>G(x,y,s,L('M0-34v-16','#cfe3f2',4)+R(-24,-34,48,66,'#e6eef2',9)+R(-19,-14,38,40,c,6)+R(-12,-8,24,14,'#fff',2,'opacity=".7"')+L('M-8 32v12M8 32v12','#cfe3f2',4));
const frz=(x,y,w,h,k,c)=>R(x,y,w,h,'#2b4670',10)+R(x+12,y+12,w-24,h-24,'#a9cbe6',6)+[0,1,2].map(r=>R(x+12,y+12+(h-24)/3*(r+1)-6,w-24,6,'#40618f')+Array.from({length:k},(_,i)=>bag(x+12+(w-24)/(k)*(i+.5),y+12+(h-24)/3*(r+1)-42,.72,c)).join('')).join('')+P(`M${x+20} ${y+20}l60 0-70 ${h*.5}z`,'#fff','opacity=".25"');
const dial=(x,y,s,a)=>G(x,y,s,C(0,0,92,'#141f36')+C(0,0,82,'#e6eef2')+Array.from({length:25},(_,i)=>`<g transform="rotate(${-140+i*11.6})">${R(-2,-76,4,i%4?10:18,i>16?'#ff5b36':'#2b4670')}</g>`).join('')+C(0,0,50,'#40618f')+`<g transform="rotate(${a})">${R(-6,-46,12,34,'#ff5b36',5)}</g>`);
const tp=v=>v<4?-31+v*.2:-30.2+(v-4)*1.15,X=i=>70+i*31,Y=t=>40+(-8-t)*8.6;
const frame=v=>{let d='';for(let i=0;i<=v;i++)d+=(i?'L':'M')+X(i)+' '+Y(tp(i)).toFixed(0);return`<svg viewBox="0 0 800 280" role="img" aria-label="Temperature of the freezer">${R(0,0,800,280,'#141f36')}${[-30,-25,-20,-15].map(t=>L(`M70 ${Y(t)}H700`,'#2b4670',2)+T(40,Y(t)+6,t+'°',17,'#a9cbe6')).join('')}${R(70,Y(-8),630,Y(-25)-Y(-8),'#ff5b36',0,'opacity=".13"')}${L(`M70 ${Y(-25)}H700`,'#ff5b36',3,'stroke-dasharray="2 12"')}${T(560,Y(-25)-9,'Above here, the plasma is at risk',17,'#ff8a6b')}${L(d,'#a9cbe6',6)}${C(X(v),Y(tp(v)),9,'#fff')}${bag(748,150,1.5,v>12?'#ff5b36':v>7?'#ff9d63':'#ffc27d')}</svg>`};
const tm=v=>{const m=23*60+v*15;return`${String(Math.floor(m/60)%24).padStart(2,'0')}:${String(m%60).padStart(2,'0')}`};
play({title:'Someone turns up the thermostat',dek:'The freezer says that everything is fine. The blood inside does not agree.',
alt:'A freezer full of bags of plasma, and a thermostat that throws a horned shadow on the wall.',
cover:room(p,606)+`<g transform="translate(150 0)">`+beam(600,520,250,'#f2f8ff','#7fa6cf','#2a4672')+shadow(600,392,1.5,'#141f36','#ff8a4c','#141f36')+glow(600,500,180,90,'#cfe3f2',.6)+dial(600,500,.88,80)+`</g>`+frz(960,190,210,416,3,'#ffc27d'),
who:{h:'scarf',hair:'#40618f',skin:'#c68a64',top:'#7fa6cf'},
scenes:[
{when:'Monday 2 November, 23:50',h:'Two thermometers',alt:'A cold room at night. Two displays on the wall show different things.',nice:'believed the thermometer that nobody can touch from outside',
art:room(p)+frz(60,40,250,290,4,'#ffc27d')+frz(890,40,250,290,4,'#ffc27d')+G(460,110,1,R(-80,-44,160,88,'#141f36',8)+T(0,14,'OK',44,'#7fd6cb','font-weight="700"')+T(0,68,'Controller',18,'#cfe3f2'))+G(740,110,1,R(-80,-44,160,88,'#141f36',8)+T(0,14,'-28.1°',40,'#ff8a4c','font-weight="700" class="lit"')+T(0,68,'Our own probe',18,'#cfe3f2'))+per(600,246,.86,{h:'scarf',hair:'#40618f',skin:'#c68a64',top:'#7fa6cf',o:1}),
p:['You are on the night shift at a blood bank. The freezers keep plasma, which has to stay frozen. Another company looks after them from a distance.','The controller of the freezer says: no alarms. But your own system, the one that the bank installed on its own, has just rung. The temperature is going up.'],
hint:'Plasma is the liquid part of the blood. If it is not kept cold enough, it cannot be used for patients.',
task:{type:'pick',q:'Which of the two do you believe?',o:[
['The controller. It is the one that governs the freezer.','Precisely for that reason it cannot be the only witness. It decides, and it also says that it has decided well.'],
['Neither. I go there with a thermometer in my hand.','The best answer. A thermometer that has no cable cannot be changed by anybody from their house. It says -28, and it is going up.',1],
['Our own system. It is newer.','You are right to pay attention to it, although not because of its age. What matters is that it does not depend on the other one. Even so, go and look.']],
after:film(1,2,'Who governs the freezer')},next:'Look at the controller'},
{when:'Tuesday 3 November, 00:05',h:'It has not broken',alt:'A close view of a thermostat turned too far.',nice:'saw what had been changed',
art:room(p)+dial(600,190,1.5,80)+glow(600,190,300,240,'#ff8a4c',.25)+devil(980,330,.9,'#141f36','#ff8a4c')+per(240,240,.86,{h:'scarf',hair:'#40618f',skin:'#c68a64',top:'#7fa6cf'}),
p:['You open the page of the controller and compare it with the sheet that hangs beside the freezer, signed by the technician in September.'],
task:{type:'tap',q:'Which line explains that it is warming up, and that nobody complains?',rows:[
{t:'Fan',b:'Fan: on',s:'sheet: on',r:'evap_fan = 1 (ref 1)',why:'It is on, as it should be. It is moving air that is less and less cold.'},
{t:'Clock',b:'Time of the controller: two minutes slow',s:'sheet: does not say',r:'rtc_offset = -120 s',why:'It will be corrected some day. It does not warm anything.'},
{t:'Limit',b:'It warns from: +60 degrees',s:'sheet: from -27 degrees',r:'hi_alarm_sp = 60.0 (ref -27.0)<br>defrost_term = 60.0 (ref 8.0)',hit:1},
{t:'Door',b:'Door: closed',s:'sheet: closed',r:'door_sw = 0 (ref 0)',why:'Good idea. An open door warms a freezer. But it is closed, and the alarm of the door is working.'}],
won:'That one. Nobody has turned off anything. Somebody has changed the number from which the machine has to worry. For the controller, everything is within the limits. The limits are the lie.',
after:film(3,4)},next:'Decide about the plasma'},
{when:'Tuesday 3 November, 00:20',h:'How long do you have?',alt:'A clock and bags of plasma.',nice:'moved the plasma in time',
art:room(p,340)+clock(600,150,104,0,20)+[180,280,380].map(x=>bag(x,230,1.6)).join('')+[820,920,1020].map((x,i)=>bag(x,230,1.6,['#ffb067','#ff9d63','#ff8a4c'][i])).join(''),
p:['Moving it all to another freezer takes half an hour, and it needs three people. If you move it too soon because of a false alarm, you also run a risk: each move warms it a little.','Your own probe has drawn the line of the night, and an estimate of how it goes on.'],
task:{type:'scrub',q:'Move the time. Stop at the last moment at which you can start, with half an hour to spare before the red line.',n:20,from:0,hit:[5,7],btn:'Start to move it now',frame,lab:v=>`${tm(v)}, ${tp(v).toFixed(1)} degrees`,
early:'At that hour it was not yet clear that anything was happening. There was no reason to touch it.',late:'It is late. You need half an hour, and in half an hour it would be above the red line.',
won:'That is it. At that hour you know that it is not a mistake, and there is still time. By one o\'clock everything is in another freezer, one that nobody can reach from outside.'},next:'Close the doors'},
{when:'Tuesday 3 November, 01:30',h:'It is not only a freezer',alt:'Five doors',nice:'did not forget the other cold stores',
p:['The plasma is safe. It is not known how they came in: a password, a flaw or the company that does the maintenance. You have to close everything that could be the way.'],
task:{type:'fix',btn:'Do it',acts:[['net','Take the controllers off the internet, without turning them off'],['lim','Save the settings, and put back the limits of the signed sheet'],['oth','Look at all the freezers of the other sites, by hand'],['sup','Call the maintenance company, and cut its remote access until it is clear'],['ind','Keep a second alarm that does not depend on the first'],['off','Turn off the controller']],
stand:[['net','The page of the controllers','It no longer answers from outside.','It is still on the internet. They can move the number again tonight.'],['lim','The limits','Back to those on the sheet, and with a copy of the false ones as evidence.','The machine still thinks that 60 degrees is cold.'],['oth','The other sites','Checked by hand. In two more, the limits had been changed.','Nobody has looked. Their controllers say that there are no alarms. Like yours.'],['sup','The supplier\'s door','Closed until they check their own house.','If they came in through there, they still have the key.'],['ind','The second witness','It stays. It is what has saved the night.','If you only have one alarm, it is enough to deceive one.']],
all:'Everything closed. The blood reaches the hospitals, and nobody there will know what happened.',note:{off:'You also turned off the controller. With that, the freezer has stopped making cold. Somebody has to turn it on again, quickly.'}}}],
truth:[['A freezer without alarms.','During the night, somebody raised the limits of temperature and defrosting to absurd values. The machine did what it was told.','No rule here compares the limits with the approved ones. A saved copy does.',''],
['A second system that rang.','The blood bank had its own monitoring, separate from the controller. That is why the staff arrived in time.','It is the best defence of the case, and it is not a computer rule.',''],
['A maintenance page.','Many controllers of this type answer from the internet. Flaws of two known brands were published in the summer, but it is not confirmed that they were used here.','Sigma 02 sees somebody new reach the controller.','sigma/02'],
['A supplier that enters from outside.','The controllers were looked after by another company.','K3 finds suppliers who enter at odd hours.','kql/k3']],
rule:'sigma/02',ruleP:'These machines receive few visits, and always from the same people. The list fits on a piece of paper.',
keep:['An alarm that can be changed from a distance is not an alarm. It is an opinion.','Two measurements that do not agree are a signal, and not a nuisance.','The person who goes there with a thermometer is also part of the security.'],
real:'on the night of 2 November 2026, somebody raised the limits of the plasma freezers of the French blood bank. Its own monitoring noticed, and the staff arrived before the blood was lost. One publication speaks of three sites. It is not known who it was, or how they came in.',
made:'you, the freezer, the temperatures, the hours, the values of the limits and what was found at the other sites.'});
})();
