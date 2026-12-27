(()=>{const{P,R,C,L,G,T,glow,pal,room,win,sky,sea,hills,devil,desk,mon,mug,lamp,per}=A,p=pal.ice;
const ship=(x,y,s,c='#c33a2a',o=1)=>`<g transform="translate(${x} ${y}) scale(${s})" opacity="${o}">${P('M-150-20H150L120 40H-126z',c)}${R(-140,-34,280,16,'#170d1f',3)}${[0,1,2,3,4].map(i=>R(-70+i*36,-62-(i%2)*24,32,28+(i%2)*24,['#ffb067','#2f6f73','#f7ecdc','#6b5fb0','#ff8a4c'][i],2)).join('')}${R(-134,-104,50,72,'#f7ecdc',4)}${R(-128,-96,38,14,'#170d1f',2)}${R(-118,-128,18,26,'#c33a2a')}</g>`;
const top=(x,y,r,c)=>`<g transform="translate(${x} ${y}) rotate(${r})">${P('M-22-9H12L26 0 12 9H-22z',c)}</g>`;
const land=P('M560-10Q520 90 600 150T640 320Q600 400 660 480H820V-10z','#6a7f6a')+P('M572-10Q534 90 612 150T652 320Q612 400 672 480','none','stroke="#a9bfa0" stroke-width="5"')+R(664,196,110,16,'#cdd6e2',3)+R(700,170,16,70,'#cdd6e2',3)+T(722,262,'Airport',18,'#170d1f');
const base=(q)=>`${R(0,0,800,470,'#2a5a78')}${[60,150,240,330,420].map((y,i)=>L(`M${-20+i*30} ${y}q30-14 60 0t60 0M${260+i*20} ${y+30}q30-14 60 0t60 0`,'#3a7090',3)).join('')}${land}${q}`;
const pos=v=>v<6?[90+v*18,380-v*22]:v<9?[720,206]:[90+v*18,380-v*22];
const fr=v=>{const[x,y]=pos(v),tr=[...Array(v+1).keys()].map(pos);return`<svg viewBox="0 0 800 470" role="img" aria-label="A map with a ship">${base(L('M'+tr.map(q=>q.join(' ')).join('L'),'#ffd9a8',3,'stroke-dasharray="3 9"')+tr.map(q=>C(...q,3,'#ffd9a8')).join('')+top(x,y,-50,'#ff5b36')+T(x,y-20,'ASTRID',17,'#fff','font-weight="700"'))}</svg>`};
play({title:'The ship that jumps',dek:'A cargo ship is at an airport. The map draws it without complaining.',
alt:'A cargo ship flies over the sea at dusk, leaving a dotted arc behind it. The moon has two horns.',
cover:sky(p,-300,0,1800,520)+A.stars(0,0,1200,260,40,6)+devil(1040,250,.95,'#f7ecdc','#2b3f5c')+R(-300,500,1800,300,'#16283f')+sea(540,'#1f3a55','#2a4d6e',200)+P('M600 540Q640 250 860 300','none','stroke="#ffb067" stroke-width="7" stroke-dasharray="2 20" stroke-linecap="round" class="lit"')+`<g transform="rotate(-7 900 380)">${ship(900,380,1.15)}</g>`+ship(600,556,.7,'#8a9ab0',.35)+P('M760 440q140 40 290 0l-30 26q-110 26-230 0z','#0d1a2b','opacity=".5"'),
who:{h:'cap',cap:'#2b3f5c',hair:'#cdd6e2',skin:'#d99a7a',top:'#2b3f5c'},
scenes:[
{when:'Monday 8 June, 05:20',h:'The Astrid',alt:'A control room over a harbour at dawn.',nice:'saw the jump that no ship can make',
art:room(p)+win(p,80,24,1040,240,{sun:[.7,.6,30],m:4,city:0})+ship(760,250,.42)+ship(330,256,.3,'#2f6f73')+desk(p,336,-300,1800,90)+per(560,246,.88,{h:'cap',cap:'#2b3f5c',hair:'#cdd6e2',skin:'#d99a7a',top:'#2b3f5c',o:1})+mug(700,336,1),
p:['You control the traffic of a port in the Baltic. Each ship asks the satellites where it is, and tells everybody by radio. You paint it on a map.','The Astrid is a cargo ship. It goes at 14 knots, about 26 kilometres an hour.'],
hint:'That radio system is called AIS. Each ship says its own name and its own position, and nobody checks it.',
task:{type:'scrub',q:'Move time forward, minute by minute. Stop when something impossible happens.',btn:'This cannot be',n:12,from:0,hit:[6,8],frame:fr,lab:v=>'05:'+(20+v),
early:'It goes slowly to the north-east, as it should. Wait a little.',late:'It has already come back to its place, as if nothing had happened. Look a moment earlier.',
won:'At 05:25 it was at sea. One minute later, it is on the runway of an airport. It is a very simple sum, distance divided by time, and it gives more than a thousand knots. The map did not do it.',
after:film(1,2)},next:'Is it the ship?'},
{when:'Monday 8 June, 05:29',h:'It is not alone',alt:'A radio and a map on a table.',nice:'found the point where all of them fall',
art:room(p)+desk(p,336,-300,1800,90)+mon(430,40,340,220,`<g transform="scale(.41)">${base('')}</g>`)+G(900,336,1,R(-70,-90,140,90,'#2b3f5c',8)+C(-30,-46,22,'#170d1f')+R(8,-70,44,10,'#ffb067',4)+R(8,-50,44,10,'#7fd6cb',4)+L('M50-90V-170','#2b3f5c',6))+per(250,246,.86,{h:'cap',cap:'#2b3f5c',hair:'#cdd6e2',skin:'#d99a7a',top:'#2b3f5c'}),
p:['It could be a fault of the Astrid. A bad antenna, a loose cable. You look at the rest of the map at that same minute.'],
task:{type:'map',q:'Tap what proves that it is not a fault of one ship.',w:800,hh:470,svg:base(top(120,120,20,'#7fd6cb')+top(300,360,-30,'#7fd6cb')+top(420,90,80,'#8a9ab0')+top(708,190,-50,'#ff5b36')+top(738,214,30,'#ff5b36')+top(704,222,110,'#ff5b36')+top(744,186,-10,'#ff5b36')+T(420,130,'anchored',15,'#cdd6e2')+R(200,196,120,3,'#3a7090')),rows:[
{b:'A ferry to the west',x:120,y:120,d:90,why:'The ferry of every morning. It is where it always is at this hour.'},
{b:'A fishing boat',x:300,y:360,d:90,why:'It goes slowly and changes course. It is fishing.'},
{b:'An anchored ship',x:420,y:90,d:90,why:'It has not moved since yesterday. It is waiting for its turn.'},
{b:'Four ships at the airport',x:722,y:203,d:130,hit:1}],
won:'Four ships, of four companies, on the same runway. It is not the Astrid. Somebody on land is imitating the satellites with a louder voice, and all the receivers in the area believe it.',
after:film(3,3,'The strongest voice')},next:'Tell the captain'},
{when:'Monday 8 June, 05:35',h:'"What do I steer with?"',alt:'The bridge of a ship at dawn with a wheel.',nice:'gave the captain something that he could trust',
art:room(p)+win(p,60,20,1080,220,{sun:[.4,.7,30],m:5,city:0})+desk(p,310,-300,1800,120)+G(600,250,1,C(0,0,70,'none','stroke="#8a5a3c" stroke-width="16"')+[0,45,90,135].map(a=>`<path d="M-96 0H96" stroke="#8a5a3c" stroke-width="10" stroke-linecap="round" transform="rotate(${a})"/>`).join('')+C(0,0,16,'#ffc27d'))+per(880,236,.86,{h:'short',hair:'#a99bb0',skin:'#8a5a3c',top:'#f7ecdc',cap:'#170d1f'}),
p:['The captain of the Astrid calls by radio. His screen says that he is on dry land. There is fog, and other ships nearby.'],
task:{type:'pick',q:'What do you tell him?',o:[
['To correct the position by hand on the system.','Then the screen would be calm and wrong. And you would have deleted the proof.'],
['To navigate by radar and by sight, and not to steer with that position.','Yes. The radar does not ask anybody: it sends a wave and waits for it to come back. The fog lifts at seven, and nobody has touched anybody.',1],
['To restart the receiver.','It would start again, and believe the same voice again. There is nothing broken.']]},next:'Another way of lying'},
{when:'Monday 8 June, 11:00',h:'The one who lies about himself',alt:'A harbour with several ships and flags.',nice:'read the flag inside the number',
art:sky(p,-300,0,1800,300)+hills(230,'#3a5575',4,40)+R(-300,250,1800,200,'#1f3a55')+sea(280,'#24425f','#2a4d6e',150)+ship(300,290,.62,'#2f6f73')+ship(640,310,.72)+ship(980,286,.58,'#6b5fb0'),
p:['With the signal back to normal, one ship is still strange. Its position is good. What does not match is who it says it is.'],
hint:'Each ship has a number of nine digits, the MMSI. The first three tell you the country of its flag. 230 is Finland, 265 is Sweden, 351 is Panama.',
task:{type:'tap',q:'Which one is using somebody else\'s papers?',rows:[
{t:'230',b:'Aino, flag of Finland',s:'230 994 120, ferry',r:'MMSI=230994120 flag=FI type=60',why:'230 is Finland. Everything matches.'},
{t:'265',b:'Freja, flag of Sweden',s:'265 501 330, cargo',r:'MMSI=265501330 flag=SE type=70',why:'265 is Sweden, and it comes every week.'},
{t:'000',b:'Tanker, flag of Panama',s:'000 000 000, tanker',r:'MMSI=000000000 flag=PA type=80 name=TANKER',hit:1}],
won:'That one. It is as if somebody introduced himself as "Mister Name Surname". It is usually done to hide a cargo that could not be sold under its own name. In June alone, a centre in Singapore counted forty incidents of ships that lied about themselves.',
after:film(4,5)}}],
truth:[['A ship on a runway.','Its receiver was fine. It believed a false signal, louder than that of the satellites.','This rule does the sum that the map does not do.','sigma/ais_position'],
['Four ships at one point.','The proof that it is the signal and not the ship.','This query looks for ships that fall in the same place.','kql/ais_spoof_cluster'],
['A ship called Tanker.','Position good, identity false.','This one knows the filling numbers.','sigma/ais_placeholder'],
['A calm map.','Everything that it shows is what others say about themselves.','Hunt H3 looks for ships that go quiet or change their name.','hunts/peak_h3']],
rule:'kql/ais_kinematic',ruleP:'Distance divided by time. If the result is a plane, it was not a ship.',
keep:['A map does not show where things are. It shows where they say they are.','One that fails is a fault. Four that fail in the same way are an attack.','Have a second source that does not depend on the first.'],
real:'the false satellite signals in the Baltic, the Black Sea and other areas, the method of the jump and of the group of ships (the tool SeaSpoofFinder), the numbers that do not exist, and the 40 incidents that the Information Fusion Centre counted in June 2026.',
made:'the Astrid, her captain, the port, the map, the hours and the names of the other ships.'});
})();
