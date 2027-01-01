// node tools/games/covers.js : draw the cover of every game as an image for the home page (docs/play/covers).
// generate_games.py runs it. A case that has no game file here can keep its own drawing in tools/games/covers/<date>.svg.
const fs=require('fs'),path=require('path'),vm=require('vm');
const src=__dirname,out=path.join(src,'../../docs/play/covers');
const defs='<defs><path id="dv" d="M0-200c55 0 78 45 78 95 23 15 31 50 31 105h-218c0-55 8-90 31-105 0-50 23-95 78-95z"/><g id="face"><path fill="#170d1f" d="M0-165c36 0 49 30 49 62s-18 53-49 53-49-21-49-53 13-62 49-62z"/><path d="M-32-103a11 11 0 1022 0 11 11 0 10-22 0zM10-103a11 11 0 1022 0 11 11 0 10-22 0z"/></g></defs>';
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
