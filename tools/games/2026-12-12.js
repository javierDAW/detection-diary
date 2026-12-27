(()=>{const{P,R,C,L,G,T,pal,room,shadow,gauge,hills}=A,p=pal.teal;
const pipe=(d,w=30,c='#2f7f80')=>L(d,'#0a1a1e',w+8)+L(d,c,w)+L(d,'#ffffff',w*.18,'opacity=".16"');
const plant=(y,s=1)=>G(0,y,s,[[120,150,90],[300,190,110],[860,170,100],[1050,130,80]].map(([x,h,w])=>R(x-w,-h,w*2,h,'#1f5558',10)+R(x-w,-h,w*.5,h,'#000',10,'opacity=".16"')+P(`M${x-w-8} ${-h}h${w*2+16}l-14-20h${-w*2+12}z`,'#143b40')+R(x-w,-h*.45,w*2,8,'#ffc27d',0,'opacity=".45"')).join(''));
const lv=i=>i<6?2.6+i*.05:Math.min(4.75,2.9+(i-6)*.13),Y=v=>250-(v-2)*70,X=i=>70+i*30;
const frame=v=>{let d='';for(let i=0;i<=v;i++)d+=(i?'L':'M')+X(i)+' '+Y(lv(i)).toFixed(0);const h=lv(v);
return`<svg viewBox="0 0 800 300" role="img" aria-label="The level of the tank over time">${R(0,0,800,300,'#0a1a1e')}${[2,3,4,5].map(k=>L(`M70 ${Y(k)}H700`,'#1f5558',2)+T(44,Y(k)+6,k+' m',17,'#9cc8c4')).join('')}${L(`M70 ${Y(4)}H700`,'#ff5b36',3,'stroke-dasharray="2 12"')}${T(622,Y(4)-10,'High level alarm',17,'#ff8a6b')}${L(d,'#7fd6cb',6)}${C(X(v),Y(h),9,'#ffd9a8')}${R(724,40,54,220,'#143b40',6)}${R(730,254-Math.min(200,(h-1.6)*66),42,Math.min(200,(h-1.6)*66),'#2f7f80',3)}${R(724,Y(4)-1,54,4,'#ff5b36')}</svg>`};
const tm=v=>{const m=2*60+v*15;return`${String(Math.floor(m/60)).padStart(2,'0')}:${String(m%60).padStart(2,'0')}`};
play({title:'The numbers that lie',dek:'The pumps are running, the screen is green, and nobody has touched anything. According to the screen.',
alt:'A large pressure gauge on a pipe, lit from below. Its shadow on the wall of the plant has horns.',
who:{h:'bald',skin:'#8a5a3c',top:'#2f7f80'},
scenes:[
{when:'Monday 27 July, 06:40',h:'It is happening to others',alt:'A water plant at dawn, with round tanks and hills behind.',nice:'checked your own door while it was still quiet',
p:['You work at the water company of a medium-sized town. The radio says that in other towns hundreds of old controllers have been locked: they stopped, and somebody put a password on them.','The operators there are opening valves by hand. Your controllers are a newer model, and they are all running.'],
body:ev('Notice from the sector',[['Affected','MicroLogix 1100 and 1400, about 1,800'],['What happens','They stop, and their memory is locked'],['Way in','Port 44818, open to the internet'],['Your model','CompactLogix']],'ports        tcp/44818 (EtherNet/IP)\ntargets      MicroLogix 1100/1400, ~1800\nobserved     stop, memory erase, password set\nyour fleet   CompactLogix 5370'),
hint:'A controller is a small computer that opens valves and starts pumps. It asks nobody: it reads some numbers and obeys them.',
task:{type:'pick',q:'What do you do this morning?',o:[
['Nothing special. Ours is another model.','The noise is on the old ones. That is why everybody is looking there, and nobody is looking at yours. Yours speak the same language, through the same port.'],
['Restart ours, just in case.','A restart in a plant is not free: water stops moving. And if somebody were already inside, you would lose what tells the story.'],
['Check whether ours can be reached from the internet.','Good question, and the answer is not pleasant: one of them can. It has a mobile modem for the technician, and it answers whoever calls. You ask for it to be closed. They will come on Friday.',1]],
after:film(1,1,'What the first wave was for')},next:'Go to Friday'},
{when:'Friday 31 July, 05:20',h:'Everything is running',alt:'A control room at night with two screens full of green lights.',nice:'told a setting from a measurement',
p:['The technician has arrived to close the modem. While he works, you do something that nobody asked you for: you compare what the controller has inside with the copy that the engineers approved in spring.'],
hint:'Some numbers are measurements, and change all the time. Others are settings: somebody decided them, and they only change if somebody changes them.',
task:{type:'tap',q:'Five numbers are different from the copy. Only one should worry you. Tap it.',rows:[
{t:'Level',b:'Water in the tank: 3.1 metres',s:'approved copy: 2.8 metres',r:'TK1_LT_PV        REAL  3.10   (copy 2.80)',why:'It is a measurement. The water goes up and down during the day, so it would be strange if it were the same as in spring.'},
{t:'Hours',b:'Pump 1 has worked for 10,498 hours',s:'approved copy: 8,210 hours',r:'P1_RUNTIME       DINT  10498  (copy 8210)',why:'It is a counter. It only knows how to go up, and that is what it has done.'},
{t:'Delay',b:'High level alarm: waits 9,000 seconds',s:'approved copy: 10 seconds',r:'TK1_LAH_DLY.PRE  DINT  9000000  (copy 10000)',hit:1},
{t:'Chlorine',b:'Chlorine in the water: 0.61',s:'approved copy: 0.58',r:'CL2_AIT_PV       REAL  0.61   (copy 0.58)',why:'Another measurement, and a normal one. Look for something that a person has to decide.'},
{t:'Clock',b:'The clock is four seconds slow',s:'approved copy: does not say',r:'WCT.offset       -4 s',why:'All the clocks in the plant are a bit off. It is annoying, but it does not open or close anything.'}],
won:'That one. Nobody measures a delay: somebody decides it. With 9,000 seconds, the tank can be overflowing for two and a half hours before the alarm says anything.',
after:film(2,4,'How somebody without a password writes in your controller')},next:'Find out what it has hidden'},
{when:'Friday 31 July, 05:45',h:'The alarm that did not ring',alt:'A tank seen from below, with a red light that is off.',nice:'found the exact moment of the silence',
p:['The tank keeps its own history. You put it on the screen, from two in the morning on. The alarm has not rung all night.'],
task:{type:'scrub',q:'Move the time. Stop at the moment when the alarm should have rung.',n:20,from:2,hit:[14,16],frame,lab:v=>`${tm(v)}, ${lv(v).toFixed(1)} metres`,
early:'At that hour the water was still below the red line. There was nothing to warn about.',late:'Go back a bit. By then the water had been above the line for quite a while.',
won:'There. The water crossed the line at that point, and for the controller everything was still correct: it had started to count its 9,000 seconds. Nothing broke. It obeyed a number.'},next:'Act'},
{when:'Friday 31 July, 05:58',h:'Close what is open',alt:'Five doors',
p:['The night operator lowers the level by hand, and there is no flood. Now it is time to decide. In a plant, the safety of the process goes first.'],
nice:'left nothing open',
task:{type:'fix',btn:'Do it',acts:[['net','Close port 44818 to the internet, on all the controllers'],['exp','Save a copy of what the controller has now, before you correct anything'],['val','Compare every setting with the approved copy, and correct it with the engineers'],['phy','Send somebody to look at the real alarms and valves'],['oth','Look at the other controllers too, although they are running'],['rst','Restart the controller'],['pw','Look for the person who gave away the password']],
stand:[['net','The way in','Closed. From outside, nobody can talk to the controllers.','Still there. Whoever wrote the number can write it again tonight.'],['val','The settings','Checked one by one. There were three more: two limits and a safety stop that had been skipped.','You corrected the one that you saw. There may be others, and they do not give any error.'],['phy','What the screen does not know','Somebody has gone there. The siren works, and the level is what the glass says.','Nobody has looked. The screen repeats what the controller says, and that is precisely the one that you do not trust.'],['oth','The other controllers','Reviewed. In one more, a value had changed.','Nobody has looked. In the real attack, almost all the ones that they aimed at had a value changed.'],['exp','The evidence','Saved. You know what they wrote, and can compare it.','You corrected on top. Nobody will know what the attacker had put.']],
all:'Nothing left open. The water is where it should be, and this time you know it because somebody has looked.',note:{rst:'You restarted it as well. It came back with the same false numbers, because they are saved. And for some minutes nobody was governing the pumps.',pw:'There was no password. The service that writes numbers does not ask who you are.'}}}],
truth:[['Old controllers, locked, in other towns.','The first wave made noise. The second came in the following days, in silence, against another model.','Sigma 04 finds controllers that talk to the internet.','sigma/04'],
['A controller that runs well.','A handful of Python scripts read the settings, and then write. There is no flaw and no password: it is the same service that the engineers use.','Suricata recognizes an order to write.','suricata/turntag'],
['A quiet night.','They came back to check. In about 97 of every 100 controllers that they aimed at, a value had changed.','Hunt H1 compares the values with the approved copy.','hunts/peak_h1'],
['A Python program? You did not see it.','From inside the network it would be easy to see, because the engineers do not use Python for this. But in July they came from the internet.','K1 finds scripts that talk to controllers.','kql/k1']],
rule:'suricata/turntag',ruleP:'It separates reading from writing. Many systems read a controller. Very few should write in it.',
keep:['If everybody is looking at the noise, look at the silence.','A measurement changes by itself. A setting only changes if somebody changes it.','The fact that a plant is running does not mean that it is protected.'],
real:'the two waves of July 2026, the 1,800 locked controllers, the more than 300 of the second wave, the Python scripts called TURNTAG, port 44818, the changed delays, limits and safety stops, and the 97 percent. Dragos published it on 9 December 2026.',
made:'your water company, the modem, the exact numbers of the tank and the hours. In this story the change is found in time. In the real one, many did not notice.'});
})();
