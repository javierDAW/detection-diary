// The computer and the rule bench. The case is in LAB (tools/labs/<date>.js) and the real rules in RULES
(()=>{
const $=i=>document.getElementById(i),esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])),L=LAB;
const I={
 mail:'<rect x="4" y="9" width="32" height="23" rx="3" fill="#f7ecdc"/><path d="M5 11l15 12 15-12" fill="none" stroke="#ff5b36" stroke-width="3"/>',
 files:'<path d="M4 10a3 3 0 013-3h9l4 4h13a3 3 0 013 3v17a3 3 0 01-3 3H7a3 3 0 01-3-3z" fill="#ffd9a8"/><path d="M4 17h32v14a3 3 0 01-3 3H7a3 3 0 01-3-3z" fill="#ffb867"/>',
 tasks:'<circle cx="20" cy="20" r="16" fill="#7fd6cb"/><path d="M20 10v11l7 4" fill="none" stroke="#170d1f" stroke-width="3" stroke-linecap="round"/>',
 log:'<rect x="6" y="4" width="28" height="32" rx="3" fill="#7fd6cb"/><path d="M12 12h16M12 19h16M12 26h10" stroke="#170d1f" stroke-width="3" stroke-linecap="round"/>',
 doc:'<path d="M8 3h17l8 8v26H8z" fill="#f7ecdc"/><path d="M13 17h15M13 23h15M13 29h9" stroke="#4a3358" stroke-width="2.5"/>',
 img:'<rect x="4" y="7" width="32" height="26" rx="3" fill="#f7ecdc"/><circle cx="13" cy="15" r="3" fill="#ff5b36"/><path d="M6 31l10-10 6 6 5-5 7 9z" fill="#2f6f73"/>',
 zip:'<path d="M8 3h17l8 8v26H8z" fill="#ffd9a8"/><path d="M18 4v4m4 0v4m-4 0v4m4 0v4m-4 0v6h4v-6" stroke="#170d1f" stroke-width="2.5" fill="none"/>',
 link:'<path d="M8 3h17l8 8v26H8z" fill="#ff5b36"/><path d="M14 30c0-9 4-12 11-12m-5-6l6 6-6 6" stroke="#170d1f" stroke-width="3" fill="none"/>'};
I.dir=I.files;const ic=k=>`<svg viewBox="0 0 40 40" aria-hidden="true">${I[k]}</svg>`;
const APP={mail:['Mail',620,430,24,20],files:['Files',640,430,70,46],tasks:['Tasks',620,400,110,30],log:['Log',700,470,40,24]};
const found={},st={mail:null,dir:'Downloads',file:null,all:false,txt:false,task:null,log:null,q:'',wrong:0};let last,z=1,hints={},note={};
const small=()=>matchMedia('(max-width:760px)').matches;
// ---- pin a piece of evidence
const pin=(o,where)=>{const k=o.key;if(k&&found[k]===undefined&&o.need&&!(k==='click'?st.all:st.txt))return note[where]={o,t:o.need};
 if(k&&!found[k]){last=k;found[k]=1;note[where]={o,ok:1,t:L.ask.find(a=>a.id===k).q+' '+L.done[k]};book();return}
 if(!k&&!o.a)st.wrong++;note[where]={o,t:k?'You already have this one in the notebook.':o.y||'Nothing strange here.'};book()};
const say=(o,w)=>note[w]&&note[w].o===o?`<p class="say${note[w].ok?' ok':''}" role="status">${esc(note[w].t)}</p>`:'',pb=o=>o.key&&found[o.key]?'':'<button class="pin" data-pin>This is evidence</button>';
// ---- the programs
const V={
 mail:()=>{const m=L.mail[st.mail];return`<div class="sp"><div class="ls">${L.mail.map((x,i)=>`<button data-m="${i}" class="${i===st.mail?'on':''}">${ic('mail')}<span>${esc(x.s)}<small>${esc(x.f)}, ${x.t}</small></span></button>`).join('')}</div><div class="pv">${m?`<h3>${esc(m.s)}</h3><p class="m">From ${esc(m.f)}${m.ad?` (${esc(m.ad)})`:''}</p>${m.b.map(x=>`<p>${esc(x)}</p>`).join('')}${m.at?`<p class="m">Attached: ${esc(m.at)}</p>`:''}${say(m,'mail')}${pb(m)}`:'<p class="m">Open a message.</p>'}</div></div>`},
 files:()=>{const l=L.files[st.dir].filter(f=>st.all||!f.hide),f=st.file&&l.includes(st.file)?st.file:null,rl=f&&st.all&&f.real;return`<div class="fw"><div class="bar">${st.dir==='NV-683'?'<button class="pa" data-d="Downloads">Back to Downloads</button>':['Desktop','Documents','Downloads'].map(d=>`<button class="pa" data-d="${d}"${d===st.dir?' style="text-decoration:none;font-weight:700"':''}>${d}</button>`).join('')}<label><input type="checkbox" data-all ${st.all?'checked':''}>Show everything</label></div><div class="sp"><div class="ls">${l.map((x,i)=>`<button data-f="${L.files[st.dir].indexOf(x)}" class="${x===f?'on':''}${x.hide?' no':''}">${ic(st.all&&x.i2||x.i)}<span>${esc(st.all&&x.real||x.n)}${x.hide?'<small>hidden file</small>':''}</span></button>`).join('')}</div><div class="pv">${f?`<h3>${esc(rl||f.n)}</h3><p>${esc(rl?f.v2:f.v).replace(/\n/g,'<br>')}</p>${rl?`<pre>${esc(f.code)}</pre>`:''}${f.text?st.txt?`<pre>${esc(f.text)}</pre>`:'<button class="alt" data-txt style="justify-self:start">Open it as text</button>':''}${say(f,'files')}${pb(f)}`:`<p class="m">${l.some(x=>x.i==='dir')?'Open a file or a folder.':'Open a file.'}</p>`}</div></div></div>`},
 tasks:()=>{const t=L.tasks[st.task];return`<div class="sp"><div class="ls">${L.tasks.map((x,i)=>`<button data-t="${i}" class="${i===st.task?'on':''}">${ic('tasks')}<span>${esc(x.n)}<small>${x.w}</small></span></button>`).join('')}</div><div class="pv">${t?`<h3>${esc(t.n)}</h3><p>${t.w}, it runs this:</p><pre>${esc(t.r)}</pre>${say(t,'tasks')}${pb(t)}`:'<p class="m">These are the things that the computer does by itself. Choose one to see what it runs.</p>'}</div></div>`},
 log:()=>{const q=st.q.toLowerCase(),l=L.log.filter(e=>e.h===L.me&&(!q||(line(e).join(' ')+' '+e.t).toLowerCase().includes(q))),e=l.includes(st.log)?st.log:null;return`<div class="fw"><div class="bar"><input type="search" data-q placeholder="Search" aria-label="Search the log" value="${esc(st.q)}"><span>${l.length} lines of today</span></div><div class="fw lgw"><div class="ls lg" data-keep>${l.map(x=>`<button data-l="${L.log.indexOf(x)}" class="${x===e?'on':''}"><span>${x.t}</span><span>${esc(line(x)[0])}<small>${esc(line(x)[1])}</small></span></button>`).join('')||'<p style="padding:14px 16px">No line has that text.</p>'}</div>${e?`<div class="pv">${say(e,'log')||'<p>Is this line part of the attack?</p>'}${pb(e)}</div>`:''}</div></div>`}};
const nm=p=>p.split('\\').pop(),line=e=>e.k==='proc'?[e.c,'started by '+nm(e.f)]:e.k==='dns'?['looks for '+e.q,'asked by '+e.p]:[(e.w==='new'?'new file ':'deleted ')+nm(e.q),'by '+e.p];
const W={};
const draw=a=>{const w=W[a];if(!w)return;const b=w.querySelector('.bd'),k=[...b.querySelectorAll('.ls,.pv')].map(x=>x.scrollTop),ac=document.activeElement,id=ac&&b.contains(ac)&&[...ac.attributes].find(x=>x.name.startsWith('data-')),pos=ac&&ac.type==='search'?ac.selectionStart:null;b.innerHTML=V[a]();b.querySelectorAll('.ls,.pv').forEach((x,i)=>{if(x.classList.contains('ls'))x.scrollTop=k[i]||0});if(id){const n=b.querySelector(`[${id.name}="${id.value}"]`);if(n){n.focus({preventScroll:true});if(pos!==null)n.setSelectionRange(pos,pos)}}
 const g=b.querySelector('.say');if(g)g.scrollIntoView({block:'nearest'})};
const front=a=>{for(const k in W)W[k].classList.toggle('top1',k===a);W[a].style.zIndex=++z;dock()};
const dock=()=>document.querySelectorAll('#dock [data-app]').forEach(b=>b.classList.toggle('on',!!W[b.dataset.app]));
const open=a=>{if(!W[a]){const[n,w,h,x,y]=APP[a],D=$('desk'),ww=Math.min(w,D.clientWidth-16),hh=Math.min(h,D.clientHeight-84),el=document.createElement('section');el.className='w';el.setAttribute('aria-label',n);el.style.cssText=`width:${ww}px;height:${hh}px;left:${Math.max(6,Math.min(x,D.clientWidth-ww-8))}px;top:${Math.max(6,Math.min(y,D.clientHeight-hh-72))}px`;
  el.innerHTML=`<div><b>${n}</b><button class="x" aria-label="Close ${n}">\u00d7</button></div><div class="bd"></div>`;D.append(el);W[a]=el;
  el.addEventListener('pointerdown',()=>{if(!el.classList.contains('top1'))front(a)});el.querySelector('.x').onclick=()=>{el.remove();delete W[a];dock()};
  const t=el.firstChild;t.onpointerdown=e=>{if(e.target.closest('.x')||small())return;t.setPointerCapture(e.pointerId);const ox=e.clientX-el.offsetLeft,oy=e.clientY-el.offsetTop;t.onpointermove=m=>{el.style.left=Math.max(80-el.offsetWidth,Math.min(D.clientWidth-80,m.clientX-ox))+'px';el.style.top=Math.max(0,Math.min(D.clientHeight-110,m.clientY-oy))+'px'};t.onpointerup=t.onpointercancel=()=>t.onpointermove=null};
  el.querySelector('.bd').onclick=e=>{const b=e.target.closest('button');if(!b)return;const d=b.dataset;
   if(d.m)st.mail=+d.m;else if(d.d){st.dir=d.d;st.file=null}else if(d.f){const f=L.files[st.dir][d.f];if(f.to){st.dir=f.to;st.file=null}else{st.file=f;st.txt=false}}else if('txt'in d)st.txt=true;else if(d.t)st.task=+d.t;else if(d.l)st.log=L.log[d.l];else if('pin'in d)pin({mail:L.mail[st.mail],files:st.file,tasks:L.tasks[st.task],log:st.log}[a],a);draw(a)};
  el.querySelector('.bd').onchange=e=>{if('all'in e.target.dataset){st.all=e.target.checked;note.files=null;draw(a)}};el.querySelector('.bd').oninput=e=>{if('q'in e.target.dataset){st.q=e.target.value;draw(a)}};draw(a)}front(a)};
// ---- the notebook
const book=()=>{const n=L.ask.filter(a=>found[a.id]).length,end=n===L.ask.length,cur=L.ask.find(a=>!found[a.id]);$('book').className=(end?'end':'')+($('book').classList.contains('all')&&!end?'all':'');
 $('book').innerHTML=`<h2>${end?'Case closed':'Your notebook'}</h2><p>${end?'You have rebuilt the whole attack.':'Answer in any order. When you see the proof, press \u201cThis is evidence\u201d.'}</p><ol>${L.ask.map(a=>found[a.id]?`<li class="ok${a.id===last?' new':''}"><b>${a.q}</b><span>${esc(L.done[a.id])}</span></li>`:`<li class="${a===cur?'now':''}"><b>${a.q}</b>${hints[a.id]?`<i>${esc(a.hint)}</i>`:`<button data-h="${a.id}">Give me a hint</button>`}</li>`).join('')}</ol><button class="sm">${$('book').className==='all'?'Show only this question':`All the questions, ${n} of ${L.ask.length} answered`}</button><p class="fa">${st.wrong?`Innocent things that you marked: ${st.wrong}`:end?'You did not accuse anything innocent.':''}</p>${end?'<a class="go" href="#bench">Now try the rules</a>':''}`;
 last=0;if(end){$('book').querySelector('.sm').hidden=true;$('book').scrollTop=9999}};
$('book').onclick=e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.h){hints[b.dataset.h]=1;book()}else if(b.classList.contains('sm')){$('book').classList.toggle('all');book()}};
$('dock').innerHTML=Object.keys(APP).map(a=>`<button data-app="${a}">${ic(a)}${APP[a][0]}</button>`).join('')+'<time>Tue 14:45</time>';$('dock').onclick=e=>{const b=e.target.closest('[data-app]');if(b){$('hello').hidden=true;open(b.dataset.app)}};
$('hello').querySelector('button').onclick=()=>{$('hello').hidden=true;open('mail')};book();
// ---- the rule bench
let cur=0,on=new Set,txt=[],base=RULES.map(r=>r.text.replace(/\s+$/,'')+'\n');txt=[...base];let won=false;
const fresh=()=>{let l=L.log;for(const m of L.moves)if(on.has(m.id))l=m.f(l);return l.filter(e=>e.k!=='file').map(L.event)};
$('tabs').innerHTML=L.rules.map((r,i)=>`<button data-i="${i}"><b>${r.n}</b>${r.d}</button>`).join('');
$('mv').innerHTML=L.moves.map(m=>`<label><input type="checkbox" value="${m.id}"><span>${m.n}<small>${m.d}</small></span></label>`).join('');
const run=()=>{const R=L.rules[cur];$('tabs').querySelectorAll('button').forEach((b,i)=>b.setAttribute('aria-pressed',i===cur));$('mv').querySelectorAll('input').forEach(x=>x.checked=on.has(x.value));$('same').hidden=txt[cur]===base[cur];$('src').href=RULES[cur].url;
 const ev=fresh();let h;try{h=new Set(Sigma.run(txt[cur],R.cat,ev));$('er').hidden=true}catch(x){$('er').hidden=false;$('er').textContent='The rule does not run. '+(x.message||x);$('out').style.opacity=.4;return}$('out').style.opacity=1;
 const fp=ev.filter(e=>h.has(e)&&!e.src.a),V=R.for.map(p=>{const a=ev.filter(e=>h.has(e)&&e.src.a&&e.src.h===p);return[p,a]}),ok=V.every(v=>v[1].length)&&!fp.length;
 $('vd').innerHTML=V.map(([p,a])=>`<li class="${a.length?'ok':'bad'}"><b>${L.people[p]}</b><b>${a.length?'Alarm at '+a[0].src.t.slice(0,5):'No alarm'}</b><span>${a.length?a.length+(a.length>1?' lines of the attack':' line of the attack'):'The attack happened, and nobody knows.'}</span></li>`).join('')+`<li class="${fp.length?'bad':''}"><b>False alarms</b><b>${fp.length||'None'}</b><span>${fp.length?'You have woken somebody up for nothing.':'The normal work goes on in peace.'}</span></li>`;
 const cat=ev.filter(e=>e.cat===R.cat),show=cat.filter(e=>h.has(e)||e.src.a&&R.for.includes(e.src.h)).sort((a,b)=>h.has(b)-h.has(a)||(a.src.t<b.src.t?-1:1)),quiet=cat.filter(e=>!h.has(e)&&!e.src.a).length;
 $('hits').innerHTML=show.map(e=>{const g=h.has(e),[a,b]=line(e.src);return`<li class="${g?e.src.a?'hit':'fp':'miss'}"><span>${e.src.t}</span><span><em>${g?e.src.a?'Caught':'False alarm':'Not seen'}</em>${esc(a)}<small>${esc(b)}</small></span></li>`}).join('')||'<li><span></span><span>No line.</span></li>';
 $('qt').textContent=`${quiet} normal ${quiet===1?'line has':'lines have'} not made any noise.`;
 const dare=L.dare.moves.every(m=>on.has(m))&&cur===L.dare.rule&&ok;if(dare&&!won){won=true;$('win').hidden=false}if(!dare&&cur===L.dare.rule&&won){won=false;$('win').hidden=true}};
const load=()=>{$('ed').value=txt[cur];run()};
$('tabs').onclick=e=>{const b=e.target.closest('button');if(b){cur=+b.dataset.i;load()}};$('mv').onchange=e=>{e.target.checked?on.add(e.target.value):on.delete(e.target.value);run()};
let tm;$('ed').oninput=()=>{txt[cur]=$('ed').value;clearTimeout(tm);tm=setTimeout(run,250)};
$('ed').onkeydown=e=>{if(e.key==='Tab'&&!e.shiftKey&&e.target.value.slice(0,e.target.selectionStart).split('\n').pop().trim()===''){e.preventDefault();e.target.setRangeText('  ',e.target.selectionStart,e.target.selectionEnd,'end');e.target.dispatchEvent(new Event('input'))}};
$('same').onclick=()=>{txt[cur]=base[cur];load()};
const go=()=>$('mv').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth',block:'center'});
$('dare').onclick=()=>{cur=L.dare.rule;on=new Set(L.dare.moves);txt[cur]=base[cur];load();go()};
$('ans').onclick=()=>{cur=L.dare.rule;on=new Set(L.dare.moves);txt[cur]=L.dare.answer;load();go()};
load();
})();
