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
const ic=k=>`<svg viewBox="0 0 40 40" aria-hidden="true">${I[k]}</svg>`;
const NAME={mail:'Mail',files:'Files',tasks:'Tasks',log:'Log'},calm=matchMedia('(prefers-reduced-motion:reduce)').matches;
const nm=p=>p.split('\\').pop(),line=e=>e.k==='proc'?[e.c,'started by '+nm(e.f)]:e.k==='dns'?['looks for '+e.q,'asked by '+e.p]:[(e.w==='new'?'new file ':'deleted ')+nm(e.q),'by '+e.p];
const rows={mail:L.mail,files:L.files,tasks:L.tasks,log:L.log.filter(e=>e.h===L.me&&e.t>L.from)};
// ---- one question at a time
let step=0,pick=null,msg=null;
const row={mail:x=>[ic('mail'),x.s,x.f+', '+x.t],files:x=>[ic(x.i),x.n,''],tasks:x=>[ic('tasks'),x.n,x.w],log:x=>['<i>'+x.t.slice(0,5)+'</i>',line(x)[0],'']};
const inside={
 mail:m=>`<h3>${esc(m.s)}</h3><p class="m">From ${esc(m.f)}${m.ad?` (${esc(m.ad)})`:''}</p>${m.b.map(x=>`<p>${esc(x)}</p>`).join('')}${m.at?`<p class="m">Attached: ${esc(m.at)}</p>`:''}`,
 files:f=>`<h3>${esc(f.n)}</h3><p>${esc(f.v).replace(/\n/g,'<br>')}</p>${f.code?`<pre>${esc(f.code)}</pre>`:''}`,
 tasks:t=>`<h3>${esc(t.n)}</h3><p>${t.w}, it runs this:</p><pre>${esc(t.r)}</pre>`,
 log:e=>`<h3>${esc(e.y)}</h3><p class="m">At ${e.t} the log says:</p><pre>${esc(line(e)[0])}</pre>`};
const show=()=>{const Q=L.ask[step],a=Q.app,l=rows[a],x=l[pick],won=msg&&msg.ok;
 $('ask').innerHTML=`<p class="n">Question ${step+1} of ${L.ask.length}</p><h2>${Q.q}</h2><p>${Q.how}</p>`;
 const o=$('win1').querySelector('.ls'),k=o?o.scrollTop:0;
 $('win1').innerHTML=`<div class="tt">${NAME[a]}</div><div class="sp"><div class="ls${a==='log'?' lg':''}">${l.map((y,i)=>{const[c,n,d]=row[a](y);return`<button data-i="${i}" aria-pressed="${i===pick}">${c}<span>${esc(n)}${d?`<small>${esc(d)}</small>`:''}</span></button>`}).join('')}</div><div class="pv" aria-live="polite">${x?inside[a](x)+(msg?`<p class="say${won?' ok':''}">${esc(msg.t)}</p>`:'')+(won?`<button class="go" data-next>${step+1<L.ask.length?'Next question':'See what happened'}</button>`:`<button class="go" data-pin>${Q.b}</button>`):`<p class="m">Open ${{mail:'a message',files:'a file',tasks:'a task',log:'a line'}[a]} from the list.</p>`}</div></div>`;
 $('win1').querySelector('.ls').scrollTop=k};
const top=el=>el.scrollIntoView({behavior:calm?'auto':'smooth',block:'start'});
$('win1').onclick=e=>{const b=e.target.closest('button');if(!b)return;const Q=L.ask[step],x=rows[Q.app][pick],d=b.dataset;
 if(d.i){if(msg&&msg.ok)return;pick=+d.i;msg=null;show();$('win1').querySelector(`[data-i="${pick}"]`).focus({preventScroll:true})}
 else if('pin'in d){msg=x.key===Q.id?{ok:1,t:Q.ok}:{t:Q.no||x.y};show()}
 else{pick=msg=null;if(++step<L.ask.length)show();else{$('pc').hidden=$('skip').hidden=true;$('sum').hidden=$('two').hidden=false;$('sum').innerHTML=`<h2>You have solved it</h2><ol>${L.ask.map(q=>`<li><b>${q.q}</b>${q.ok.replace(/^Yes\. /,'')}</li>`).join('')}</ol><button class="go" id="toal">Would the alarm have rung?</button>`;$('toal').onclick=()=>top($('alarm'));top($('sum'));return}top($('ask'))}
 const v=$('win1').querySelector('.pv'),s=v.querySelector('.go');if(msg)v.scrollTop=9999;if((d.i||msg)&&s&&innerWidth<=760)s.scrollIntoView({behavior:calm?'auto':'smooth',block:'nearest'})};
$('skip').onclick=()=>{$('skip').hidden=true;$('two').hidden=false;top($('alarm'))};
if(location.hash==='#alarm')setTimeout(()=>$('skip').querySelector('button').click(),50);
show();
// ---- you are the attacker, and then the defender. Everything here runs the real rule
const hit=(rule,mv,sw)=>{let l=L.log;for(const m of L.moves)if(mv.has(m.id))l=m.f(l);if(sw)l=l.map(e=>e.a&&e.c?{...e,c:e.c.split(sw[0]).join(sw[1])}:e);const h=Sigma.run(rule,'process_creation',l.map(L.event));return{a:h.filter(e=>e.src.a&&e.src.h===L.me),f:h.filter(e=>!e.src.a)}};
const mine=new Set,trk=L.moves.filter(m=>m.id!=='name');let past=false;
$('plain').textContent=L.plain;
$('mine').innerHTML=trk.map(m=>`<label><input type="checkbox" value="${m.id}"><span>${m.n}<small>${m.d}</small></span></label>`).join('');
const bell=()=>{const r=hit(RULES[0].was,mine).a;$('bell').className=r.length?'rings':'quiet';$('bell').innerHTML=r.length?`<b>The alarm rings</b><span>${mine.size?'They still see you. ':''}It saw this: <code>${esc(line(r[0].src)[0])}</code></span>`:'<b>Silence. You are in</b><span>Nobody has noticed. This was a real hole in our rule. We found it while making this page.</span>';if(!r.length&&!past){past=true;$('fix').hidden=false}};
$('mine').onchange=e=>{e.target.checked?mine.add(e.target.value):mine.delete(e.target.value);bell()};bell();
$('opts').innerHTML=L.fix.map((f,i)=>`<li><button data-i="${i}" aria-expanded="false"><b>${f.n}</b>${f.d}</button><p hidden></p></li>`).join('');
$('opts').onclick=e=>{const b=e.target.closest('button');if(!b)return;const f=L.fix[b.dataset.i],both=new Set(L.dare.moves),rule=f.rule||RULES[0].text,r=hit(rule,both),n=f.next?hit(rule,both,f.next):r,fine=r.a.length&&n.a.length&&!r.f.length,p=b.nextElementSibling;
 b.setAttribute('aria-expanded','true');p.hidden=false;p.className=fine?'ok':'';p.textContent=fine?f.good:f.bad||'It does not ring.'};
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
$('dare').onclick=()=>{cur=L.dare.rule;on=new Set(L.dare.moves);txt[cur]=RULES[0].was;load();go()};
$('ans').onclick=()=>{cur=L.dare.rule;on=new Set(L.dare.moves);txt[cur]=base[cur];load();go()};
load();
})();
