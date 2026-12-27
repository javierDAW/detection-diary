// node tools/games/covers.js : draw the cover of every game as an image for the home page (docs/play/covers).
// generate_games.py runs it. A case that has no game file here can keep its own drawing in tools/games/covers/<date>.svg.
const fs=require('fs'),path=require('path'),vm=require('vm');
const src=__dirname,out=path.join(src,'../../docs/play/covers');
const defs='<defs><path id="dv" d="M0 0c-66 0-86-50-81-106-20-20-33-59-19-101 8 34 27 52 49 59 15-12 33-18 51-18s36 6 51 18c22-7 41-25 49-59 14 42 1 81-19 101 5 56-15 106-81 106z"/><g id="face"><path d="M-40-102l31 13-27 11zM40-102l-31 13 27 11z"/><path d="M-37-50q37 21 74 0-12 27-37 27t-37-27z"/></g></defs>';
fs.mkdirSync(out,{recursive:true});
const nop=()=>'',looks=path.join(src,'looks'),gout=path.join(out,'../glyphs');fs.mkdirSync(gout,{recursive:true});
const run=files=>{const box={console,play:G=>box.G=G,ev:nop,term:nop,chat:nop,sign:nop,lens:nop,film:nop};box.window=box;vm.createContext(box);for(const x of files)vm.runInContext(fs.readFileSync(path.join(src,x),'utf8'),box,{filename:x});return box};
const wrap=(vb,d,b)=>`<svg xmlns="http://www.w3.org/2000/svg" viewBox="${vb}" font-family="Arial,sans-serif">${d}${b}</svg>`;
let n=0;
for(const f of fs.readdirSync(src).filter(f=>/^20.*\.js$/.test(f))){
 const id=f.slice(0,10);
 if(fs.existsSync(path.join(looks,f))){const b=run(['art.js','glyphs.js','looks.js','looks/'+f]),L=b.LK.looks[id];
  fs.writeFileSync(path.join(out,id+'.svg'),wrap('0 0 600 600',L.defs?`<defs>${L.defs}</defs>`:'',L.cover.replace(/NaN/g,()=>{throw Error(id+': NaN')})));
  fs.writeFileSync(path.join(gout,id+'.js'),'window.GLYPHS='+JSON.stringify(b.LK.used)+';\n');
  if(L.art.join('').includes('undefined')||L.cover.includes('undefined')||L.art.join('').includes('NaN'))throw Error(id+': a drawing has a mistake: '+(L.art.join('')+L.cover).match(/.{90}(undefined|NaN).{30}/s)?.[0])}
 else fs.writeFileSync(path.join(out,id+'.svg'),wrap('0 0 1200 720',defs,run(['art.js',f]).G.cover));
 n++}
for(const f of fs.existsSync(path.join(src,'covers'))?fs.readdirSync(path.join(src,'covers')):[])fs.copyFileSync(path.join(src,'covers',f),path.join(out,f));
console.log(`Covers: ${fs.readdirSync(out).length}.`);
