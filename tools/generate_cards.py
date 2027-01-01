#!/usr/bin/env python3
"""
tools/generate_cards.py: the picture that appears when somebody shares a link (1200 x 627).

    docs/preview.png             the home page (only with the name "home")
    docs/cards/<date>.png        an attack
    docs/cards/play-<date>.png   a weekly game
    docs/cards/lab-<date>.png    a special game

It draws only the ones that do not exist yet. Use --all to draw them again, or give some names.
It needs Playwright. Without it, the shared link shows the general picture and nothing breaks.
Run it after generate_films.py and generate_web.py, and then run generate_web.py again: a page uses its picture only if it exists.
DIARY_FONTS can name a folder with the letters, for a computer that cannot reach Google Fonts.
"""
from __future__ import annotations
import html, json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
OUT = DOCS / "cards"
GOOGLE = '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Atkinson+Hyperlegible:wght@400;700&family=Big+Shoulders+Display:wght@900&display=swap">'
CSS = """*{box-sizing:border-box;margin:0}body{width:1200px;height:627px;overflow:hidden;background:#170d1f;color:#f7ecdc;font:400 29px/1.35 "Atkinson Hyperlegible",sans-serif;position:relative}
.n{position:absolute;left:60px;top:44px;font:900 42px/1 "Big Shoulders Display",sans-serif}.k{position:absolute;right:60px;top:48px;font-size:25px;color:#7fd6cb;font-weight:700}
h1{font:900 104px/.96 "Big Shoulders Display",sans-serif;text-wrap:balance;overflow-wrap:anywhere}p{margin-top:20px;color:#cdbbd0}
.a .t{position:absolute;left:60px;right:60px;top:112px;height:278px;display:flex;flex-direction:column;justify-content:center}.a .d{position:absolute;inset:auto 0 0;height:218px;background:#13262b}.a svg.m{width:1200px;height:218px}
.h .d svg{position:absolute;inset:0;width:1200px;height:627px}.h .t{position:absolute;left:60px;bottom:50px;width:560px;height:520px;display:flex;flex-direction:column;justify-content:center}.h p{color:#f7ecdc}
.g .t{position:absolute;left:60px;top:112px;width:500px;height:390px;display:flex;flex-direction:column;justify-content:center}.g .d{position:absolute;right:0;top:0;width:594px;height:627px;overflow:hidden}.g .d img{height:627px;width:627px}.g .b{position:absolute;left:60px;bottom:46px;background:#ff5b36;color:#170d1f;font-weight:700;padding:15px 28px;border-radius:9px}"""
FIT = """([max,w])=>{const h=document.querySelector('h1'),t=document.querySelector('.t');let s=max;h.style.fontSize=s+'px';while(s>38&&(t.scrollHeight>t.clientHeight||h.scrollWidth>t.clientWidth)){s-=2;h.style.fontSize=s+'px'}return s}"""


def letters() -> str:
    d = os.environ.get("DIARY_FONTS")
    if not d:
        return GOOGLE
    import base64
    out = ""
    for f in sorted(Path(d).glob("*.woff2")):  # <family, with _ for spaces>-<weight>.woff2
        fam, w = f.stem.rsplit("-", 1)
        out += f'@font-face{{font-family:"{fam.replace("_", " ")}";font-weight:{w};src:url(data:font/woff2;base64,{base64.b64encode(f.read_bytes()).decode()})}}'
    return f"<style>{out}</style>"


def main(argv) -> int:
    cases = json.loads((DOCS / "stories.json").read_text(encoding="utf-8"))["cases"]
    films = json.loads((DOCS / "films.json").read_text(encoding="utf-8"))
    names = [a for a in argv if not a.startswith("-")]
    jobs = []
    for c in cases:
        jobs.append((c["id"], "a", films.get(c["id"], {}).get("t") or c["name"], c["name"], c))
        if c["play"] and (DOCS / "play" / "covers" / f"{c['id']}.svg").is_file():
            jobs.append((f"play-{c['id']}", "g", c.get("game") or c["name"], "Play the game", DOCS / "play" / "covers" / f"{c['id']}.svg"))
        if c["lab"]:
            jobs.append((f"lab-{c['id']}", "g", html.unescape(c["lab"]["t"]), c["lab"]["b"], DOCS / "lab" / "covers" / f"{c['id']}.svg"))
    if "home" in names or "--all" in argv:
        jobs.append(("home", "h", "Devil in the Logs", "Take the night shift. Real cyberattacks to read, play and investigate.", ROOT / "tools" / "web_template.html"))
    jobs = [j for j in jobs if (j[0] in names if names else "--all" in argv or not (OUT / f"{j[0]}.png").is_file())]
    if not jobs:
        print("Cards: nothing new."); return 0
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print(f"Cards: Playwright is not installed, {len(jobs)} picture(s) not drawn. The links show the general picture."); return 0
    try:
        from PIL import Image
    except ImportError:
        Image = None
    OUT.mkdir(exist_ok=True)
    font, kit, e = letters(), (DOCS / "film.js").read_text(encoding="utf-8"), html.escape
    with sync_playwright() as p:
        b = p.chromium.launch(); g = b.new_page(viewport={"width": 1200, "height": 627})
        for key, kind, title, sub, x in jobs:
            if kind == "h":
                g.goto((DOCS / "index.html").as_uri(), wait_until="commit"); g.wait_for_selector("#wins *", state="attached")  # the page draws the windows itself
                art = g.evaluate("document.querySelector('#lead svg').outerHTML")
                defs = re.search(r'<svg width="0".*?</svg>', x.read_text(encoding="utf-8"), re.S)[0]
                body = f'{defs}<div class="d">{art}</div><div class="t"><h1>{e(title)}</h1><p>{e(sub)}</p></div>'
            elif kind == "a":
                body = f'<div class="n">Devil in the Logs</div><div class="k">A real attack, explained</div><div class="t"><h1>{e(title)}</h1><p>{e(sub) if sub != title else ""}</p></div><div class="d"></div>'
            else:
                body = f'<div class="n">Devil in the Logs</div><div class="t"><h1>{e(title)}</h1></div><div class="b">{e(sub)}</div><div class="d"></div>'
            g.set_content(f'<!DOCTYPE html><meta charset="utf-8">{font}<style>{CSS}</style><body class="{kind}">{body}</body>')
            if kind == "h":
                pass
            elif kind == "a":
                g.add_script_tag(content=kit)
                g.evaluate("""a=>{if(!a)return;const e=a.find(x=>x[1]==='evil')||a[0],o=a.filter(x=>x!==e).slice(0,3),l=[e,...o];document.querySelector('.d').innerHTML=`<svg class="m" viewBox="0 0 1200 218"><path d="M170 109H1030" stroke="#7fd6cb" stroke-width="5" stroke-dasharray="1 17" stroke-linecap="round"/>${l.map((x,i)=>`<g transform="translate(${170+i*860/(l.length-1||1)} 109) scale(1.75)"><circle r="42" fill="#1d3a40"/>${ddFilmKit.N[x[1]]||''}</g>`).join('')}</svg>`}""", films.get(x["id"], {}).get("a"))
            else:
                import base64
                g.evaluate("u=>{document.querySelector('.d').innerHTML=`<img src=\"${u}\">`;return document.querySelector('.d img').decode()}", "data:image/svg+xml;base64," + base64.b64encode(x.read_bytes()).decode())
            g.evaluate("document.fonts.ready"); g.evaluate(FIT, [{"a": 112, "g": 92, "h": 150}[kind], 0])
            f = DOCS / "preview.png" if kind == "h" else OUT / f"{key}.png"
            g.screenshot(path=str(f), animations="disabled")
            if Image and kind != "h":  # flat drawings: 128 colours are enough and the file is four times smaller
                Image.open(f).convert("RGB").quantize(128, dither=Image.Dither.NONE).save(f, optimize=True)
        b.close()
    print(f"Cards: {len(jobs)} drawn.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
