// node tools/games/covers.js : draw the cover of every game as an image for the home page (docs/play/covers).
// generate_games.py runs it. A case that has no game file here can keep its own drawing in tools/games/covers/<date>.svg.
const fs=require('fs'),path=require('path'),vm=require('vm');
const src=__dirname,out=path.join(src,'../../docs/play/covers');
const defs='<defs><path id="dv" d="M0 0c-66 0-86-50-81-106-20-20-33-59-19-101 8 34 27 52 49 59 15-12 33-18 51-18s36 6 51 18c22-7 41-25 49-59 14 42 1 81-19 101 5 56-15 106-81 106z"/><g id="face"><path d="M-40-102l31 13-27 11zM40-102l-31 13 27 11z"/><path d="M-37-50q37 21 74 0-12 27-37 27t-37-27z"/></g></defs>';
fs.mkdirSync(out,{recursive:true});
const nop=()=>'',games=fs.readdirSync(src).filter(f=>/^20.*\.js$/.test(f));
for(const f of games){
 const box={console,play:G=>box.G=G,ev:nop,term:nop,chat:nop,sign:nop,lens:nop,film:nop};box.window=box;
 vm.createContext(box);for(const x of['art.js',f])vm.runInContext(fs.readFileSync(path.join(src,x),'utf8'),box);
 fs.writeFileSync(path.join(out,f.slice(0,10)+'.svg'),`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 720" font-family="Arial,sans-serif">${defs}${box.G.cover}</svg>`);
}
for(const f of fs.existsSync(path.join(src,'covers'))?fs.readdirSync(path.join(src,'covers')):[])fs.copyFileSync(path.join(src,'covers',f),path.join(out,f));
console.log(`Covers: ${fs.readdirSync(out).length}.`);
