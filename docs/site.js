{
const $=i=>document.getElementById(i),esc=s=>String(s).replace(/[&<>"']/g,m=>`&#${m.charCodeAt(0)};`);
const GH='https://github.com/javierDAW/devil-in-the-logs/',still=matchMedia('(prefers-reduced-motion:reduce)').matches;
const CAT={ransomware:'Ransomware',espionage:'Espionage','supply-chain':'Supply chain','identity-cloud':'Identity and cloud','ot-ics':'Industrial systems','edge-network':'Network edge',mobile:'Mobile','crypto-defi':'Crypto','malware-re':'Malware',other:'Other'};
const I={
mail:'<rect x="-20" y="-14" width="40" height="28" rx="3" fill="#ff5b36"/><path d="M-20-12L0 4l20-16" fill="none" stroke="#170d1f" stroke-width="3"/>',
ics:'<rect x="-15" y="-15" width="30" height="31" rx="3" fill="#f7ecdc"/><path fill="#ff5b36" d="M-15-15h30v9h-30z"/><path d="M-6 2h12M-6 9h12" stroke="#170d1f" stroke-width="3"/>',
ask:'<circle r="16" fill="#7fd6cb"/><path d="M-5-5a5 5 0 1 1 7 5q-2 1-2 4M0 9v.1" fill="none" stroke="#170d1f" stroke-width="3.500" stroke-linecap="round"/>',
key:'<g fill="none" stroke="#ffd9a8" stroke-width="6" stroke-linecap="round"><circle cx="-10" r="7"/><path d="M-2 0h20v7M10 0v6"/></g>',
mfa:'<rect x="-17" y="-15" width="34" height="30" rx="7" fill="#7fd6cb"/><path d="M0-8V2M0 8v.1" stroke="#170d1f" stroke-width="4" stroke-linecap="round"/>',
ok:'<circle r="16" fill="#7fd6cb"/><path d="M-7 0l5 6 9-11" fill="none" stroke="#170d1f" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>',
no:'<circle r="15" fill="#ff5b36"/><path d="M-6-6L6 6M6-6L-6 6" stroke="#170d1f" stroke-width="4" stroke-linecap="round"/>',
cookie:'<path d="M-17 3a17 17 0 0 1 24-19 6 6 0 0 0 6 8 6 6 0 0 0 4 11A17 17 0 0 1-17 3z" fill="#d99a5b"/><circle cx="-6" cy="-5" r="3" fill="#5b2f1c"/><circle cx="4" cy="5" r="3" fill="#5b2f1c"/><circle cx="-7" cy="7" r="2.500" fill="#5b2f1c"/>',
box:'<path fill="#ffd9a8" d="M-18-10h13l5 5h18v19h-36z"/>'};
const N={
evil:'<use href="#dv" transform="translate(0 30) scale(.33)" fill="#4558a8"/><use href="#face" transform="translate(0 30) scale(.33)" fill="#ff5b36"/><use href="#face" transform="translate(0 26) scale(.36)" fill="#170d1f"/>',
pc:'<rect x="-32" y="-26" width="64" height="42" rx="4" fill="#4a3358"/><rect x="-27" y="-21" width="54" height="32" fill="#f7ecdc"/><path fill="#4a3358" d="M-40 18h80v7h-80z"/>',
cal:'<rect x="-25" y="-26" width="50" height="52" rx="4" fill="#f7ecdc"/><path fill="#ff5b36" d="M-25-22a4 4 0 0 1 4-4h42a4 4 0 0 1 4 4v10h-50z"/><path fill="#cdbbd0" d="M-17-4h8v8h-8zM-4-4h8v8h-8zM9-4h8v8H9zM-17 10h8v8h-8zM-4 10h8v8h-8z"/>',
bin:'<path fill="#4a3358" d="M-20-14h40l-4 40h-32z"/><path stroke="#cdbbd0" stroke-width="4" stroke-linecap="round" d="M-26-16h52M-8-22h16"/><path stroke="#24132f" stroke-width="3" d="M-7-4l1 20M7-4L6 16"/>',
fake:'<rect x="-34" y="-28" width="68" height="54" rx="4" fill="#5a1f2c"/><path fill="#ff5b36" d="M-34-24a4 4 0 0 1 4-4h60a4 4 0 0 1 4 4v7h-68z"/><path fill="#f7ecdc" d="M-22-8h44v9h-44zM-22 7h44v9h-44z"/>',
srv:'<rect x="-27" y="-28" width="54" height="17" rx="3" fill="#ff5b36"/><rect x="-27" y="-8" width="54" height="17" rx="3" fill="#ff5b36"/><rect x="-27" y="12" width="54" height="17" rx="3" fill="#ff5b36"/><path stroke="#170d1f" stroke-width="4" stroke-linecap="round" d="M-18-19h.1M-18 1h.1M-18 21h.1M-6-19h22M-6 1h22M-6 21h22"/>',
ms:'<path d="M-24 22a16 16 0 0 1-1-32 25 25 0 0 1 48-4 18 18 0 0 1 2 36z" fill="#2f6f73"/>',
ph:'<rect x="-17" y="-30" width="34" height="60" rx="7" fill="#4a3358"/><rect x="-12" y="-23" width="24" height="42" rx="2" fill="#f7ecdc"/>'};
const TR={lure:'mail',exploit:'bolt',supply:'pkg',account:'key',scout:'ask',move:'imp',control:'sig',collect:'box',exfil:'box',ics:'sig'};
Object.assign(I,{bolt:'<circle r="16" fill="#ff5b36"/><path fill="#170d1f" d="M3-11L-8 2h6l-2 9L8-2H2z"/>',pkg:'<path fill="#d99a5b" d="M-16-12h32v26h-32z"/><path stroke="#5b2f1c" stroke-width="4" d="M0-12v26M-16-4h32"/>',imp:'<use href="#dv" transform="translate(0 17) scale(.2)" fill="#ff5b36"/><use href="#face" transform="translate(0 17) scale(.2)" fill="#fff"/>',sig:'<circle r="16" fill="#7fd6cb"/><path fill="none" stroke="#170d1f" stroke-width="3.500" stroke-linecap="round" d="M-8 3a9 9 0 0 1 16 0M0 7v.1"/>'});
Object.assign(N,{id:'<rect x="-28" y="-22" width="56" height="44" rx="6" fill="#f7ecdc"/><circle cx="-12" cy="-5" r="7" fill="#4a3358"/><path fill="#4a3358" d="M-24 14a12 11 0 0 1 24 0z"/><path stroke="#ff5b36" stroke-width="5" d="M6-8h15M6 4h15"/>',web:'<circle r="26" fill="#2f6f73"/><path fill="none" stroke="#7fd6cb" stroke-width="3" d="M-26 0h52M0-26q-20 26 0 52 20-26 0-52M-22-13h44M-22 13h44"/>',usr:'<circle cy="-12" r="13" fill="#d99a7a"/><path fill="#2f6f73" d="M-25 26a25 23 0 0 1 50 0z"/>',db:'<path fill="#4a3358" d="M-23-18v36a23 9 0 0 0 46 0v-36z"/><ellipse cy="-18" rx="23" ry="9" fill="#cdbbd0"/><path fill="none" stroke="#cdbbd0" stroke-width="3" d="M-23 0a23 9 0 0 0 46 0"/>',plc:'<path fill="#4a3358" d="M-28 26V-6l16 10V-6L4 4V-26h20v52z"/><path stroke="#ffd9a8" stroke-width="5" d="M-18 14h8M-2 14h8"/>',crate:'<path fill="#d99a5b" d="M-26-20h52v42h-52z"/><path stroke="#5b2f1c" stroke-width="5" d="M0-20v42M-26-7h52"/>',rack:'<rect x="-22" y="-28" width="44" height="17" rx="3" fill="#4a3358"/><rect x="-22" y="-8" width="44" height="17" rx="3" fill="#4a3358"/><rect x="-22" y="12" width="44" height="17" rx="3" fill="#4a3358"/><path stroke="#7fd6cb" stroke-width="4" stroke-linecap="round" d="M-14-19h.1M-14 1h.1M-14 21h.1"/>'});
let FM={},A=[],TECH={},TERM={},RX=null;
// prose with `code` and, once per block, glossary terms that open a note
const md=(s,g=true)=>{const seen=new Set();return s.split(/(`[^`]+`)/).map(p=>p[0]==='`'&&p.length>2?`<code>${esc(p.slice(1,-1))}</code>`:esc(p).replace(RX&&g?RX:/$^/g,w=>seen.has(w)?w:(seen.add(w),`<button class="tm" data-t="${w}">${w}</button>`))).join('')};
const day=d=>new Date(d.slice(0,10)+'T12:00').toLocaleDateString('en-GB',{day:'numeric',month:'long',year:'numeric'});

// what each group of techniques does, and where it happens on the map: from, to (none = on the spot)
const KIND={
infra:['att','','Preparation outside the network: domains, servers or tools.','1583 1584 1587 1588 1608 1585 1586 1650'],
scout:['att','svc','Reconnaissance: finding out what is there and what answers.','1595 1046 1018 1082 1087 1083 1589 1590 1591 1592 1593 1594 1596 1016 1033 1057 1069 1482 1518 1526 1580 1613 1614 1012 1007 1049 1135 1040 1426 1430 1619 1538'],
lure:['att','usr','A person is approached and led to act.','1566 1204 1598 1189 1656 1660 1534 1684 1091 1200'],
exploit:['att','svc','A flaw in an exposed or privileged service is used.','1190 1203 1068 1210 1211 1212 1611 1133 1404'],
supply:['sup','end','A trusted supplier or tool carries the attack in.','1195 1199 1072 1677'],
account:['att','idn','Credentials, sessions or tokens are taken or reused.','1078 1110 1539 1550 1528 1552 1003 1555 1556 1557 1111 1558 1606 1649 1056 1134 1187 1621 1417 1484'],
run:['end','','Code runs on the machine.','1059 1047 1106 1129 1569 1648 1651 1609 1610 1623'],
persist:['end','','The attacker makes sure to survive a restart or a clean-up.','1547 1543 1505 1098 1136 1053 1546 1542 1037 1554 1176 1137 1541 1624'],
hide:['end','','Traces are hidden or defenses are weakened.','1027 1036 1562 1070 1055 1574 1620 1497 1553 1564 1014 1480 1140 1218 1112 1548 1622 1578 1127 1655 1665 1685 1222 1207 1221 1629'],
move:['end','srv','The attacker moves to another system.','1021 1570 1563 1080'],
control:['end','att','The compromised machine talks to the attacker.','1071 1090 1105 1102 1572 1573 1219 1095 1571 1568 1132 1001 1104 1008 1205 1437 1521'],
collect:['srv','dat','Data is gathered.','1005 1114 1113 1213 1560 1119 1123 1125 1115 1530 1074 1039 1025 1185 1602 1409 1513 1636 1429 1517'],
exfil:['dat','att','Data leaves the network.','1041 1567 1048 1020 1537 1011 1052 1029 1030 1646'],
impact:['dat','','The damage: encryption, destruction, disruption or fraud.','1486 1490 1485 1489 1496 1498 1499 1657 1565 1491 1561 1529 1531 1495'],
ics:['end','ctl','The industrial process or its controllers are reached.',''],
other:['end','','This step is not placed by technique.','']};
const T2K={};for(const k in KIND)for(const n of KIND[k][3].split(' '))if(n)T2K['T'+n]=k;
const kind=s=>{for(const t of s[2]){if(t[1]==='0')return'ics';const k=T2K[t.slice(0,5)];if(k)return k}return'other'};
const NODE={att:[62,165,'Attacker','evil'],sup:[62,300,'Supplier','crate'],svc:[200,58,'Exposed service','web'],usr:[200,176,'User','usr'],idn:[326,58,'Identity','id'],end:[326,176,'Endpoint','pc'],srv:[442,176,'Server','rack'],dat:[442,300,'Data','db'],ctl:[326,300,'Controller','plc']};
const PATH={'att-sup':'M62 165V300','end-att':'M326 176Q190 100 62 165','dat-att':'M442 300C420 400 140 400 62 165','att-idn':'M62 165Q170 90 326 58'};
const edge=(a,b)=>PATH[a+'-'+b]||`M${NODE[a][0]} ${NODE[a][1]}L${NODE[b][0]} ${NODE[b][1]}`;
// systems a case touches, so that the map shows only those
const used=c=>{const u=new Set(['att','end']);c.stages.forEach(s=>{const k=KIND[kind(s)];u.add(k[0]);if(k[1])u.add(k[1])});return u};
const map=(c,j)=>{
 const u=used(c),hit=new Set(['att']);let e='';
 c.stages.slice(0,j+1).forEach((s,i)=>{const[a,b]=KIND[kind(s)],n=i===j;hit.add(a);if(b)hit.add(b);
  if(a==='sup')e+=`<path class="eg ${n?'now':''}" d="${edge('att','sup')}"/>`;
  if(b)e+=`<path class="eg ${n?'now':''}" d="${edge(a,b)}"/>`;else if(n)e+=`<circle class="rg" cx="${NODE[a][0]}" cy="${NODE[a][1]}" r="36"/>`});
 const K=kind(c.stages[j]),now=KIND[K],p=now[1]&&(now[0]==='sup'?'M62 165V300L326 176':edge(now[0],now[1])),ic=TR[K];
 const go=p&&ic?`<g>${I[ic]}${still?`<animateMotion dur="1s" path="${p}" keyPoints=".5;.5" keyTimes="0;1" calcMode="linear" fill="freeze"/>`:`<animateMotion dur="2.6s" repeatCount="indefinite" path="${p}" keyPoints="0;1;1" keyTimes="0;.8;1" calcMode="linear"/>`}</g>`:'';
 return `<svg viewBox="0 0 500 400" role="img" aria-label="${esc(now[2])}"><rect x="132" y="6" width="364" height="352" rx="16" fill="#1c1027"/><text class="z" x="136" y="384">Inside the organization</text><text class="z" x="24" y="384">Outside</text>${e}${[...u].map(k=>{const n=NODE[k];return `<g class="nd ${hit.has(k)?'hit':''}" transform="translate(${n[0]} ${n[1]})">${hit.has(k)&&k!=='att'?'<use href="#dv" transform="translate(27 -14) scale(.14)" fill="#ff5b36"/><use href="#face" transform="translate(27 -14) scale(.14)" fill="#fff"/>':''}<g transform="scale(.92)">${N[n[3]]}</g><text y="47">${n[2]}</text></g>`}).join('')}${go}</svg>`};
const strip=(c,j=-1)=>c.stages.map((s,i)=>`<i class="${s[3].length||!s[2].length?'':'no'} ${i===j?'on':''}"></i>`).join('');
// how much of the attack the rules of the case cover, in words. Only the steps with an ATT&CK technique count
const bar=c=>{const t=c.stages.filter(s=>s[2].length),g=t.filter(s=>!s[3].length).map(s=>esc(s[0])),n=t.length-g.length;return!t.length?'':`<div class="rc"><b>${g.length?n?`Rules for ${n} of ${t.length} steps`:'No rules yet':`Rules for all ${t.length} steps`}</b>${g.length&&n?`<span>No rule for: ${g.length>3?g.slice(0,2).join('; ')+` and ${g.length-2} more`:g.join('; ')}</span>`:''}</div>`};

let show=15,io=null,tm=0;
const list=()=>{const q=$('q').value.trim().toLowerCase().split(/\s+/).filter(Boolean),k=$('cat').value,h=A.filter(c=>(!k||c.cat===k)&&q.every(w=>c.q.includes(w)));
 $('list').innerHTML=h.slice(0,show).map(c=>`<a class="row" href="attacks/${c.id}.html"><small><b>${day(c.id)}</b> <span>${CAT[c.cat]}</span></small><div><h3>${esc(FM[c.id]?.t||c.name)}</h3><p><b>${esc(c.name)}.</b> ${md(c.hook,false)}</p></div>${c.affects?`<div class="rc"><span>Affects</span><b>${esc(c.affects)}</b></div>`:''}</a>`).join('');
 $('none').hidden=!!h.length;$('more').hidden=h.length<=show;$('allh').textContent=q.length||k?`${h.length} ${h.length===1?'attack':'attacks'}`:'Daily attacks'};
// the building: a fixed pattern of windows, one of them occupied by the wrong person
const wins=()=>{let h='';for(let y=0;y<8;y++)for(let x=0;x<6;x++){const X=694+x*70,Y=124+y*74,k=(x*7+y*5)%11;if(x===3&&y===3)h+=`<rect x="${X-6}" y="${Y-6}" width="62" height="64" fill="#ff5b36"/><rect class="lit" x="${X-6}" y="${Y-6}" width="62" height="64" fill="#ff8a4c"/><use href="#dv" transform="translate(${X+25} ${Y+58}) scale(.26)" fill="#170d1f"/><use href="#face" transform="translate(${X+25} ${Y+58}) scale(.26)" fill="#ff5b36"/>`;else h+=`<rect x="${X}" y="${Y}" width="50" height="52" fill="#241433"/>`+(k===2||k===9?`<rect x="${X}" y="${Y}" width="50" height="52" fill="#ffd9a8" opacity="${k===2?.85:.5}"/><path fill="#241433" d="M${X+8} ${Y+52}v-14h20v14zM${X+34} ${Y}h3v52h-3z"/>`:k===5?`<rect class="bl" style="animation-delay:-${x*3+y}s" x="${X}" y="${Y}" width="50" height="52" fill="#7fd6cb"/>`:'')}if($('wins'))$('wins').innerHTML=h};wins();
const cover=()=>{let m=0,k=0;const b={};for(const c of A)for(const s of c.stages)if(s[2].length){m++;if(s[3].length)k++;else for(const t of new Set(s[2].map(x=>x.slice(0,5))))b[t]=(b[t]||0)+1}
 $('cn').textContent=Math.round(k/m*100)+'%';$('cp').textContent=`of the ${m.toLocaleString('en-GB')} attack steps on this site have at least one Sigma or KQL rule tagged for them. The other ${(m-k).toLocaleString('en-GB')} are the work ahead.`;
 const o=Object.entries(b).sort((x,y)=>y[1]-x[1]).slice(0,7);$('cl').innerHTML=o.map(([t,n])=>`<li><span>${esc((TECH[t]||[t])[0])} (${t})</span><i style="width:${n/o[0][1]*100}%"></i><span>${n}</span></li>`).join('')};

// what the reader does with the story: signals with their rules, blind spots, first steps
const use=(c,F,b,t,n,tq)=>`${F.tr?`<section class="sec dark"><div class="in"><h2 class="big">${esc(F.th[0])}</h2><p class="ld">${md(F.th[1])}</p><div class="trk">${F.tr.map(x=>`<article><svg viewBox="-30 -30 60 60" aria-hidden="true">${ddFilmKit.N[x[0]]||ddFilmKit.I[x[0]]}</svg><h3>${esc(x[1])}</h3><p>${md(x[2])}</p><p class="lf"><b>What it leaves</b>${md(x[3])}</p></article>`).join('')}</div></div></section>`:''}<section class="sec"><div class="in"><h2 class="big">How you catch it</h2>${F.tr?'':bar(c)}<div class="sig">${F.sig.map((g,i)=>`<article class="sg"><svg viewBox="-30 -30 60 60" aria-hidden="true">${ddFilmKit.I[g[0]]||ddFilmKit.N[g[0]]}</svg><div><h3>${esc(g[1])}</h3><p class="wh">${esc(g[2])}</p><p>${md(g[4])}</p></div><div class="rl">${(g[3].length?'':'<span style="color:var(--soft)">No rule in this case yet.</span>')+g[3].map((f,k,l)=>`<button title="${esc(RN(c,f))}" data-f="${esc(f)}" data-g="${i}" aria-expanded="false">Read the ${LG[f.split('/')[0]]||''} rule${(q=>q.length>1?' '+(q.indexOf(f)+1):'')(l.filter(y=>y.split('/')[0]===f.split('/')[0]))}</button>`).join('')}</div><div class="cd" id="cd${i}" hidden></div></article>`).join('')}</div><p style="margin-top:20px;color:var(--soft)">The notes at the top of each rule say what it cannot see and how far it was tested. Read them before you use it.</p></div></section>
 <section class="sec dark"><div class="in"><h2 class="big">What nobody is watching</h2><div class="bld">${F.bl.map(x=>`<div><h3>${esc(x[0])}</h3><p>${md(x[1])}</p></div>`).join('')}</div></div></section>
 <section class="sec"><div class="in"><h2 class="big">If it happens to you tomorrow</h2><div class="todo">${F.do.map((x,i)=>`<label><input type="checkbox" id="do${i}"><span>${md(x)}</span></label>`).join('')}</div><ul class="nev">${F.no.map(x=>`<li><b>Do not</b> ${md(x[0].toLowerCase()+x.slice(1))}</li>`).join('')}</ul></div></section>
 ${F.tr?`<section class="sec gitl"><div class="in"><p><a href="${esc(b)}README.md">The whole file is on GitHub</a>: the timeline, the indicators, every rule and hunt, and the sources.</p>${c.lin?'<p style="margin-top:14px"><b>To look for it on your Linux servers:</b> <a href="https://github.com/javierDAW/linPersist">linPersist</a>, a free tool by the same author, collects the places where this kind of attack stays (cron, systemd, SSH keys, PAM and more) and shows what only one of your servers has.</p>':''}</div></section>`:`<section class="sec deep"><div class="in"><h2 class="big">Go deeper</h2>
 <details><summary>The technical summary</summary><p class="bx">${md(c.tldr)}</p></details>
 <details><summary>Steps and ATT&amp;CK techniques</summary><table class="stp">${c.stages.map(s=>`<tr><td>${esc(s[0])}</td><td>${md(s[1])}</td><td>${s[2].map((x,k,l)=>tq(x,k,l).replace(/^<li>|<\/li>$/g,'')).join('<br>')}</td></tr>`).join('')}</table></details>
 <details><summary>Lessons for the team</summary><ul class="bx">${c.lessons.map(l=>`<li style="margin-bottom:12px">${md(l)}</li>`).join('')}</ul></details>
 <details><summary>All the rules, the hunts and the sources</summary><div class="kit" style="background:none"><div class="n">${n.map(x=>`<a href="${esc(t+x[0])}"><b>${x[2]}</b>${x[1]}</a>`).join('')}</div><p><a href="${esc(b)}README.md">Full analysis on GitHub</a>, with the response playbook and the indicators.</p><ul style="margin-top:14px">${c.sources.map(s=>`<li><a href="${esc(s[1])}">${esc(s[0])}</a></li>`).join('')}</ul></div></details></div></section>`}`;
const LG={sigma:'Sigma',kql:'KQL',yara:'YARA',suricata:'Suricata',hunts:'Hunt'};
const RN=(c,f)=>{const r=c.rules.find(x=>x[2]===f),s=r?r[1]:f.split('/')[1];return s.length>74?s.slice(0,72).replace(/\s+\S*$/,'')+'\u2026':s};
const wire=(c,F,b)=>{let R=null;$('case').querySelectorAll('.rl').forEach(d=>d.onclick=async e=>{const x=e.target.closest('button');if(!x)return;const box=$('cd'+x.dataset.g),open=x.getAttribute('aria-expanded')==='true';d.querySelectorAll('button').forEach(y=>y.setAttribute('aria-expanded','false'));if(open){box.hidden=true;return}
 x.setAttribute('aria-expanded','true');box.hidden=false;box.innerHTML='<pre>Loading</pre>';try{R=R||await(await fetch('../rules/'+c.id+'.json?v='+DDV)).json()}catch{}const f=x.dataset.f,txt=R&&R[f];
 box.innerHTML=`<pre tabindex="0"></pre><button class="cp">Copy</button><a href="${esc(b+f)}">Open on GitHub</a>`;box.firstChild.textContent=txt||'The rule did not load. Open it on GitHub.';box.querySelector('.cp').onclick=async v=>{try{await navigator.clipboard.writeText(txt);v.target.textContent='Copied'}catch{v.target.textContent='Select the text to copy it'}}})};
const story=c=>{
 const b=GH+'blob/main/'+c.path+'/',t=GH+'tree/main/'+c.path+'/',el=$('case'),gap=c.stages.filter(s=>s[2].length&&!s[3].length).length;
 const n=[['sigma','Sigma rules',c.rules.filter(r=>r[0]==='Sigma').length],['kql','KQL queries',c.rules.filter(r=>r[0]==='KQL').length],['yara','YARA files',c.yara],['suricata','Suricata files',c.suricata],['hunts','Hunts',c.hunts]].filter(x=>x[2]);
 const tq=(x,k,l)=>{const g=TECH[x.slice(0,5)],one=l.findIndex(y=>y.slice(0,5)===x.slice(0,5))===k,u='https://attack.mitre.org/techniques/'+x.replace('.','/')+'/';return `<li><a href="${u}">${x}</a>${g?` ${esc(g[0])}${one?`<span class="ln">${esc(g[1])}</span>`:''}`:''}</li>`};
 const F=FM[c.id];
 el.innerHTML=`<section class="hd"><div class="in"><small><b class="kd">Daily attack</b> ${day(c.id)}${c.cat==='other'?'':', '+CAT[c.cat]}</small><h1>${esc(c.name)}</h1><p class="dek">${md(c.hook)}</p>${c.affects?`<p class="ln"><b>Affects:</b> ${esc(c.affects)}</p>`:''}${c.play?`<p style="margin-top:22px"><a class="go" href="../play/${c.id}.html">Play it as a game</a></p>`:''}${c.lab?`<p style="margin-top:22px"><a class="go" href="../lab/${c.lab.u}.html">${esc(c.lab.b)}</a></p>`:''}</div></section>${FM[c.id]?'<section class="sec" id="film"><div class="in filmin"><div id="fm"></div></div></section>':''}
 ${F&&F.sig?use(c,F,b,t,n,tq):` <section class="sec"><div class="in brief"><p class="t">${md(c.tldr)}</p><dl><div><dt>Actor</dt><dd>${esc(c.actor)}</dd></div><div><dt>Steps</dt><dd>${c.stages.length}</dd></div><div><dt>Steps without a rule</dt><dd>${gap}</dd></div><div><dt>Rules and queries</dt><dd>${c.rules.length+c.yara+c.suricata}</dd></div></dl></div></section>
 <section id="tale"><div class="in"><div id="pane" class="map"><div id="draw"></div><p class="cap ln" id="cap"></p><div class="strip" id="stp"></div><div id="art"></div></div><div>${c.stages.map((s,j)=>`<article class="st" data-j="${j}"><div><h2>${esc(s[0])}</h2><p>${md(s[1])}</p>${s[2].length?`<ul class="tq">${s[2].map(tq).join('')}</ul>`:''}${s[3].length?`<details><summary>${s[3].length} ${s[3].length>1?'rules watch':'rule watches'} this step</summary><ul>${s[3].map(r=>`<li><a href="${esc(b+c.rules[r][2])}">${esc(c.rules[r][1])}</a> (${c.rules[r][0]})</li>`).join('')}</ul></details>`:s[2].length?'<p class="gap">No Sigma or KQL rule is tagged for this step.</p>':''}</div></article>`).join('')}</div></div></section>
 <section class="sec less"><div class="in"><h2 class="big">What to take away</h2><ol>${c.lessons.map(l=>`<li>${md(l)}</li>`).join('')}</ol></div></section>
 <section class="sec kit"><div class="in"><h2 class="big">Rules and evidence</h2><div class="n">${n.map(x=>`<a href="${esc(t+x[0])}"><b>${x[2]}</b>${x[1]}</a>`).join('')}</div><p><a href="${esc(b)}README.md">Full analysis on GitHub</a>, with the response playbook and the indicators.</p><h3>Sources</h3><ul>${c.sources.map(s=>`<li><a href="${esc(s[1])}">${esc(s[0])}</a></li>`).join('')}</ul></div></section>`}`;
 if(FM[c.id]&&window.ddFilm)ddFilm($('fm'),FM[c.id]);
 if(F&&F.sig){wire(c,F,b);return}
 const arts=c.stages.map(s=>[...new Set([...s[1].matchAll(/`([^`]+)`/g)].map(m=>m[1]))]);
 let cur=-1;const set=j=>{if(j===cur)return;cur=j;$('draw').innerHTML=map(c,j);$('stp').innerHTML=strip(c,j);$('cap').textContent=KIND[kind(c.stages[j])][2];
  const h=[];arts.forEach((a,x)=>x<=j&&a.forEach(v=>h.push(`<span class="${x===j?'new':''}">${esc(v)}</span>`)));$('art').innerHTML=arts.some(a=>a.length)?'<b>Artifacts so far</b>'+(h.join('')||'<span>None named yet</span>'):''};
 set(0);io=new IntersectionObserver(es=>es.forEach(e=>e.isIntersecting&&set(+e.target.dataset.j)),{rootMargin:'-62% 0px -37% 0px'});el.querySelectorAll('.st').forEach(x=>io.observe(x));
};
const ids=/^20\d\d-\d\d-\d\d(-\d)?$/,route=()=>{let h=location.hash.slice(1);if(ids.test(h)){location.replace('attacks/'+h+'.html');return}if(h==='cases')h='attacks';const v=h==='attacks'||h==='games'?h:'home';$('tip').hidden=true;
 for(const x of['home','attacks','games'])$(x).hidden=x!==v;$('na').classList.toggle('cur',v==='attacks');$('ng').classList.toggle('cur',v==='games');
 document.title={attacks:'Daily attacks, Devil in the Logs',games:'Weekly games, Devil in the Logs'}[v]||'Devil in the Logs';scrollTo(0,0)};
const learn=t=>{TECH=t.tech;TERM=t.terms;RX=new RegExp('\\b(?:'+Object.keys(TERM).sort((a,b)=>b.length-a.length).join('|')+')\\b(?![-\\w])','g')};


const nt=$('notes');try{if(localStorage.getItem('dd-notes')==='0')nt.checked=false}catch{}
const sn=()=>{document.body.classList.toggle('off',!nt.checked);$('tip').hidden=true;try{localStorage.setItem('dd-notes',nt.checked?'1':'0')}catch{}};sn();nt.onchange=sn;
document.addEventListener('click',e=>{const b=e.target.closest('.tm');if(b&&nt.checked){$('tip').textContent=b.dataset.t+'. '+TERM[b.dataset.t];$('tip').hidden=false}else $('tip').hidden=true});
addEventListener('scroll',()=>$('tip').hidden=true,{passive:true});
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('tip').hidden=true});

if(window.CASE){// the page of one attack brings its own data
 const{c,f,t,pn}=CASE;FM={[c.id]:f};learn(t);$('na').classList.add('cur');story(c);if(pn)$('case').insertAdjacentHTML('beforeend',pn)}
else{
const films=fetch('films.json?v='+DDV).then(r=>r.ok?r.json():{}).catch(()=>({}));
fetch('stories.json?v='+DDV).then(r=>{if(!r.ok)throw 0;return r.json()}).then(async d=>{
 FM=await films;
 A=d.cases;learn(d);
 for(const c of A)c.q=[c.name,c.affects,c.learn,c.hook,c.title,c.actor,c.tldr,CAT[c.cat],...c.stages.flatMap(s=>[s[0],s[1],...s[2]])].join(' ').toLowerCase();
 $('cat').innerHTML='<option value="">All topics</option>'+Object.keys(CAT).filter(k=>A.some(c=>c.cat===k)).map(k=>`<option value="${k}">${CAT[k]}</option>`).join('');
 const PL=A.filter(c=>c.play),st=c=>{try{const s=JSON.parse(localStorage.getItem('dd-'+c.id));return!s?'':s.step>4?'Played':s.step?'Started':''}catch{return''}},ti=c=>esc(c.game||c.name),p0=PL[0];
 const now=new Date(),iso=d=>new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,10),ago=c=>Math.round((new Date(iso(now))-new Date(c.id.slice(0,10)))/864e5),a0=A[0];
 // what is new for somebody who comes back: everything after the newest attack of the last visit of another day
 let last='';try{const v=JSON.parse(localStorage.getItem('dd-visit')||'{}');last=v.day===iso(now)?v.prev||'':v.top||'';localStorage.setItem('dd-visit',JSON.stringify({day:iso(now),top:a0.id,prev:last}))}catch{}
 const fresh=c=>last&&c.id>last,head=c=>esc(FM[c.id]?.t||c.name),wd=c=>new Date(c.id.slice(0,10)+'T12:00').toLocaleDateString('en-GB',{weekday:'long',day:'numeric',month:'long'});
 const pic=c=>{const a=FM[c.id]?.a;if(!a)return'';const e=a.find(x=>x[1]==='evil')||a[0],o=a.filter(x=>x!==e).slice(0,3);return`<svg viewBox="0 0 440 150" aria-hidden="true"><path d="M60 75H380" stroke="#7fd6cb" stroke-width="4" stroke-dasharray="1 13" stroke-linecap="round"/>${[e,...o].map((x,i,l)=>`<g transform="translate(${60+i*320/(l.length-1||1)} 75) scale(1.12)"><circle r="40" fill="#1d3a40"/>${ddFilmKit.N[x[1]]||''}</g>`).join('')}</svg>`};
 $('today').href=`attacks/${a0.id}.html`;$('today').innerHTML=`<span class="tg"><b>Every day</b> Read, 3 minutes</span><i>${pic(a0)}</i><div><small>${ago(a0)<1?"Today's attack":'Latest attack'}, ${wd(a0)}</small><h2>${head(a0)}</h2><p>${md(a0.hook,false)}</p>${a0.learn?`<div class="ln"><b>You will learn</b> ${esc(a0.learn)}.</div>`:''}<span class="go rdg">Read the attack</span></div>`;
 const wk=A.slice(1,8),n=A.filter(fresh).length;$('fresh').textContent=n?`${n} new ${n>1?'attacks':'attack'} since your last visit.`:'Each one has an animation, the rules to detect it and what to do if it happens to you.';
 const line=c=>`<a class="ln7" href="attacks/${c.id}.html"><small>${new Date(c.id.slice(0,10)+'T12:00').toLocaleDateString('en-GB',{weekday:'short',day:'numeric',month:'short'})}</small><div><h3>${head(c)}${fresh(c)?' <b class="nw">New</b>':''}</h3><p>${esc(c.name)}${CAT[c.cat]==='Other'?'':', '+CAT[c.cat].toLowerCase()}</p></div>${c.play?'<em>Also a game</em>':''}</a>`;
 $('week').innerHTML=wk.map(line).join('');$('cnt').textContent=`${A.length} real attacks since April. Search them, or start with the last one.`;
 const card=c=>{const x=st(c);return`<a href="play/${c.id}.html"><i><img src="play/covers/${c.id}.svg" alt="" loading="lazy" width="600" height="600">${x?`<b>${x}</b>`:''}</i><h3>${ti(c)}</h3><small>${day(c.id)}</small></a>`};
 if(p0){$('feat').href=`play/${p0.id}.html`;$('feat').innerHTML=`<span class="tg"><b>Every week</b> Play, 5 minutes</span><i><img src="play/covers/${p0.id}.svg" alt=""></i><div><small>${ago(p0)<7?"This week's game":'Latest game'}, ${wd(p0)}</small><h2>${ti(p0)}</h2><p>${md(p0.dek||p0.hook,false)}</p><span class="go">Play the game</span></div>`;
  const LB=A.filter(c=>c.lab);if(LB.length)$('spec').innerHTML=`<h2 class="big" style="margin-top:34px">Special games</h2><p class="lede">Most of them are complete computers. Open the files, the mail and the programs, find out what happened, and stop it. They need a big screen.</p><div class="wall" style="margin-bottom:56px">${LB.map(c=>`<a href="lab/${c.lab.u}.html"><i><img src="lab/covers/${c.id}.svg" alt="" width="600" height="600"></i><h3>${c.lab.t}</h3><small>${esc(c.lab.b)}</small></a>`).join('')}</div><h2 class="big">One each week</h2>`;$('wall').innerHTML=PL.slice(1,9).map(card).join('');$('wallall').innerHTML=PL.map(card).join('');const k=PL.filter(c=>st(c)==='Played').length;
  $('done').textContent=`${PL.length} real attacks that you can play, a new one each week. `+(k?`You have finished ${k}.`:'Your progress is kept in this browser.')}else $('plays').hidden=$('feat').hidden=true;
 cover();list();route();addEventListener('hashchange',route);
 $('q').oninput=$('cat').onchange=()=>{show=15;list()};$('more').onclick=()=>{show+=30;list()};
}).catch(()=>{$('fresh').textContent='The attacks did not load. Reload the page to try again.'});
}}
