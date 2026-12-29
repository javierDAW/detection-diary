// A small Sigma engine: runs the "detection" part of a rule over a list of events. Needs js-yaml.
// It knows: maps, lists of maps, keywords, gt, gte, lt, lte, cidr (IPv4), contains, startswith, endswith, re, all, cased, wildcards, null,
// and, or, not, brackets, "1 of x*", "all of them". Anything else is an error that the reader sees.
(root=>{
 const Y=typeof require==='function'?require('./js-yaml.min.js'):root.jsyaml;
 const rx=(v,mods)=>{ // a Sigma value: \\ is \, \* and \? are literal, * and ? are wildcards
  let o='';for(let i=0;i<v.length;i++){const c=v[i],n=v[i+1];if(c==='\\'&&(n==='\\'||n==='*'||n==='?')){o+='\\'+n;i++}else if(c==='*')o+='[\\s\\S]*';else if(c==='?')o+='[\\s\\S]';else o+=c.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')}
  if(mods.includes('contains'))o='[\\s\\S]*'+o+'[\\s\\S]*';if(mods.includes('startswith'))o+='[\\s\\S]*';if(mods.includes('endswith'))o='[\\s\\S]*'+o;
  return new RegExp('^'+o+'$',mods.includes('cased')?'':'i')};
 const NUM={gt:(a,b)=>a>b,gte:(a,b)=>a>=b,lt:(a,b)=>a<b,lte:(a,b)=>a<=b},ip=s=>String(s).split('.').reduce((a,x)=>a*256+ +x,0);
 const cidr=v=>{const[n,b]=v.split('/'),k=2**(32-b);return x=>Math.floor(ip(x)/k)===Math.floor(ip(n)/k)};
 const KNOWN=['gt','gte','lt','lte','cidr','contains','startswith','endswith','re','all','cased','i'];
 const field=(k,v)=>{const[f,...m]=k.split('|'),bad=m.find(x=>!KNOWN.includes(x));if(bad)throw Error(`This page does not know the modifier "${bad}".`);
  if(!f)throw Error('A field has no name.');
  const l=(Array.isArray(v)?v:[v]).map(x=>{const nu=m.find(k=>NUM[k]);if(nu)return e=>e[f]!=null&&NUM[nu](+e[f],+x);if(m.includes('cidr')){const t=cidr(String(x));return e=>e[f]!=null&&/^[\d.]+$/.test(e[f])&&t(e[f])}if(x===null)return e=>e[f]==null||e[f]==='';if(typeof x==='object')throw Error(`The value of ${f} is not a text or a list of texts.`);const r=m.includes('re')?new RegExp(String(x),m.includes('i')?'i':''):rx(String(x),m);return e=>e[f]!=null&&r.test(String(e[f]))});
  return m.includes('all')?e=>l.every(t=>t(e)):e=>l.some(t=>t(e))};
 const sel=s=>{if(s===null||s===undefined)throw Error('A selection is empty.');
  if(Array.isArray(s)){const l=s.map(x=>x&&typeof x==='object'?sel(x):(r=>e=>Object.values(e).some(v=>r.test(String(v))))(rx(String(x),['contains'])));return e=>l.some(t=>t(e))}
  if(typeof s!=='object')return sel([s]);
  const l=Object.entries(s).map(([k,v])=>field(k,v));return e=>l.every(t=>t(e))};
 const cond=(text,S)=>{const T=String(text).match(/\(|\)|[^\s()]+/g)||[];let i=0;const names=Object.keys(S);
  const of=(q,p)=>{const r=p==='them'?names.filter(n=>n[0]!=='_'):names.filter(n=>new RegExp('^'+p.replace(/[.+?^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*')+'$').test(n));if(!r.length)throw Error(`No selection is called "${p}".`);return q==='all'?e=>r.every(n=>S[n](e)):e=>r.filter(n=>S[n](e)).length>=+q};
  const atom=()=>{const t=T[i++];if(t===undefined)throw Error('The condition ends too soon.');if(t==='('){const x=or();if(T[i++]!==')')throw Error('A bracket is not closed in the condition.');return x}
   if(/^not$/i.test(t)){const x=atom();return e=>!x(e)}
   if((/^\d+$/.test(t)||t==='all'||t==='any')&&T[i]==='of'){i++;return of(t==='any'?'1':t,T[i++]||'')}
   if(!S[t])throw Error(`The condition uses "${t}", and there is no selection with that name.`);return S[t]};
  const and=()=>{let a=atom();while(/^and$/i.test(T[i]||'')){i++;const l=a,r=atom();a=e=>l(e)&&r(e)}return a};
  const or=()=>{let a=and();while(/^or$/i.test(T[i]||'')){i++;const l=a,r=and();a=e=>l(e)||r(e)}return a};
  const r=or();if(i<T.length)throw Error(`The condition has something that does not fit: "${T[i]}".`);return r};
 const compile=text=>{let d;try{d=Y.load(text)}catch(e){throw Error('Line '+((e.mark?.line??0)+1)+': the spaces or the quotes are not right.')}
  if(d&&d.detection)d=d.detection;if(!d||typeof d!=='object')throw Error('The rule is empty.');const{condition,timeframe,...s}=d;if(!condition)throw Error('The line "condition" is missing.');
  const S={};for(const k in s)S[k]=sel(s[k]);return cond(Array.isArray(condition)?condition.map(c=>'('+c+')').join(' or '):condition,S)};
 root.Sigma={compile,run:(text,cat,ev)=>{const f=compile(text);return ev.filter(e=>e.cat===cat&&f(e.d))}};
 if(typeof module==='object')module.exports=root.Sigma;
})(typeof window==='object'?window:globalThis);
