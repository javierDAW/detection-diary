#!/usr/bin/env python3
"""Is the case of the day ready for the website? The rules are in tools/WEB_GUIDE.md.

    python3 tools/check_web.py 2026-12-24             texts, animation, generated files, and whether a game is due
    python3 tools/check_web.py 2026-12-24 --files     the files of docs/ that the browser test needs
    python3 tools/check_web.py 2026-12-24 --browser   opens the case, and its game, at two sizes (needs Playwright)
         --docs DIR   use a copy of docs/ from another place      --out DIR   where the pictures go

Run it after the generators. It ends with WEB GATE OK, or with the list of what is missing.
"""
from __future__ import annotations
import argparse, datetime as dt, functools, http.server, json, re, sys, tempfile, threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GAMES = ROOT / "tools" / "games"
SINCE = "2026-12-24"  # hook is demanded from here on; older cases use the title of the README


def week(day: str) -> tuple:
    return dt.date.fromisoformat(day[:10]).isocalendar()[:2]


def texts(cid, docs):
    bad = []
    cases = {c["id"]: c for c in json.loads((docs / "stories.json").read_text(encoding="utf-8"))["cases"]}
    films = json.loads((docs / "films.json").read_text(encoding="utf-8"))
    c, f = cases.get(cid), films.get(cid)
    if not c:
        return [f"{cid} is not in docs/stories.json: is there a README, and did you run generate_web.py?"], cases, films
    hooks = (ROOT / "tools" / "web_hooks.yml").read_text(encoding="utf-8")
    if f'"{cid[:10]}":' not in hooks:
        bad.append("web_hooks.yml: no name and hook")
    elif not 90 <= len(c["hook"]) <= 190:
        bad.append(f"hook: {len(c['hook'])} characters (aim for 110 to 160)")
    if len(c["name"]) > 30:
        bad.append(f"name: {len(c['name'])} characters, 30 at most")
    if not c.get("affects") or not c.get("learn"):
        bad.append("web_lines.txt: no line for this case")
    else:
        if len(c["affects"]) > 60: bad.append(f"affects: {len(c['affects'])} characters, 60 at most")
        if len(c["learn"]) > 70: bad.append(f"learn: {len(c['learn'])} characters, 70 at most")
        if not re.match(r"(why|how|what|which|where|when)\b", c["learn"]) or c["learn"].endswith("."):
            bad.append("learn: it goes after 'You will learn', so it begins with why, how, what... and has no full stop")
    if not f:
        return bad + ["films: no animation for this case"], cases, films
    for key, name, low, high in (("s", "steps", 5, 7), ("a", "actors at the start", 4, 10), ("tr", "tricks explained", 2, 3), ("sig", "signals", 2, 3), ("bl", "blind lines", 1, 2), ("do", "first lines", 3, 4), ("no", "never lines", 1, 2)):
        n = len(f.get(key) or [])
        if not low <= n <= high:
            bad.append(f"animation: {n} {name}, it should have {low} to {high}")
    if len(f["t"]) > 47:
        bad.append(f"animation: the title has {len(f['t'])} characters, 45 at most")
    still = [i for i, s in enumerate(f["s"][1:], 2) if not any(o[0] in ">&s+" for o in s["o"])]
    if len(still) > 1:
        bad.append(f"animation: nothing moves in steps {still}")
    if re.search(r"[\U0001F300-\U0001FAFF]", json.dumps([c["hook"], c["affects"], c["learn"], f], ensure_ascii=False)):
        bad.append("there is an emoji")
    return bad, cases, films


def game(cid):
    bad, js, look = [], GAMES / f"{cid}.js", GAMES / "looks" / f"{cid}.js"
    if not js.is_file():
        return bad
    t = js.read_text(encoding="utf-8")
    kinds = re.findall(r"\btype:\s*'(\w+)'", t)
    if len(kinds) < 4: bad.append(f"game: {len(kinds)} scenes with a decision, it should have 4")
    if len(set(kinds)) < 3: bad.append(f"game: only {len(set(kinds))} types of decision, it should have 3")
    for k in ("real", "made", "keep", "truth", "rule"):
        if not re.search(rf"\b{k}:", t): bad.append(f"game: the field {k} is missing")
    if not look.is_file():
        bad.append(f"game: no drawing style of its own (tools/games/looks/{cid}.js)")
    elif not look.read_text(encoding="utf-8").startswith("//"):
        bad.append("game: the first line of the look must say the style and why")
    if not (ROOT / "docs" / "play" / f"{cid}.html").is_file():
        bad.append("game: not built, run generate_games.py")
    return bad


def due(cid, cases):
    """Weeks without a game: the finished ones, and the current one if today is Sunday."""
    played = {week(i) for i, c in cases.items() if c["play"]}
    have = {}
    for i in cases:
        have.setdefault(week(i), []).append(i)
    first, now = min(played), week(cid)
    sunday = dt.date.fromisoformat(cid[:10]).isoweekday() == 7
    return [(w, sorted(v)) for w, v in sorted(have.items()) if w >= first and w not in played and (w < now or (w == now and sunday))]


def needed(cid, docs):
    out = ["index.html", "version.json", "stories.json", "films.json", "film.js", "site.css", "site.js", "sitemap.xml", "feed.xml", f"attacks/{cid}.html", f"cards/{cid}.png", f"rules/{cid}.json"]
    if (docs / "play" / f"{cid}.html").is_file():
        out += [f"play/{x}" for x in (f"{cid}.html", "engine.js", "engine.css", "art.js", "looks.js", f"looks/{cid}.js", f"glyphs/{cid}.js", f"covers/{cid}.svg")]
    return [x for x in out if (docs / x).is_file()]


SPY = "let _p;Object.defineProperty(window,'play',{get(){return G=>{window.G0=G;_p(G)}},set(f){_p=f}});matchMedia=(m=>q=>({matches:/reduced/.test(q),addEventListener(){}}))()"
READ = """i=>{const t=G0.scenes[i].task;return{type:t.type,ok:t.ok,hit:t.hit,
 good:t.type==='pick'?t.o.findIndex(o=>o[2]):t.rows?t.rows.findIndex(r=>r.hit):0,n:(t.o||t.rows||[]).length}}"""


def play(g):
    """Play the whole game: first a wrong answer where there is one, and then the right one."""
    g.click("#start")
    for i in range(g.evaluate("G0.scenes.length")):
        q, s = g.evaluate(READ, i), f"#s{i + 1} "
        if q["type"] == "pick":
            g.click(f'{s}[data-v="{q["good"]}"]')
        elif q["type"] in ("tap", "map"):
            g.click(f'{s}[data-v="{(q["good"] + 1) % q["n"]}"]'); g.click(f'{s}[data-v="{q["good"]}"]')
        elif q["type"] == "order":
            for v in q["ok"]: g.click(f'{s}[data-v="{v}"]')
        elif q["type"] == "scrub":
            g.evaluate('([s,v])=>{const r=document.querySelector(s+"input");r.value=v;r.dispatchEvent(new Event("input",{bubbles:true}))}', [s, q["hit"][0]])
            g.click(s + "[data-stop]")
        elif q["type"] == "fix":
            for box in g.locator(s + "[data-k]").all()[:-1]: box.check()
            g.click(s + "[data-run]")
        g.wait_for_timeout(700); g.click(s + "[data-n]")
    g.wait_for_timeout(700)


def browser(cid, docs, out):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return ["Playwright is not installed here: run this part in another place (see --files)"]
    bad = []
    out.mkdir(parents=True, exist_ok=True)

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a): pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(docs)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}/"
    with sync_playwright() as p:
        b = p.chromium.launch()
        for w, h in ((1913, 1340), (1440, 760), (1100, 560), (390, 780)):  # a computer at 80, 100 and 130 % of zoom, and a phone
            for name in ["case"] + (["game"] if (docs / "play" / f"{cid}.html").is_file() else []):
                g = b.new_page(viewport={"width": w, "height": h})
                g.on("pageerror", lambda e, n=name: bad.append(f"{n} at {w}: {str(e)[:140]}"))
                g.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base) else r.abort())
                try:
                    if name == "case":
                        g.goto(base + f"attacks/{cid}.html")
                        g.wait_for_selector("#fm svg", timeout=20000); g.wait_for_selector(".sg", timeout=20000); g.wait_for_timeout(500)
                        tall = g.evaluate("document.querySelector('#fm').getBoundingClientRect().height")
                        if tall > h - 40: bad.append(f"case at {w}: the animation is {tall:.0f} high and the window {h}, so it cannot be seen at once")
                    else:
                        g.add_init_script(SPY); g.goto(base + f"play/{cid}.html"); g.wait_for_timeout(400)
                        if g.evaluate("""()=>{const h=document.querySelector('#cover h1'),v=document.querySelector('#cover>svg');if(!h||!v)return false;
                          const r=document.createRange();r.selectNodeContents(h);const a=r.getBoundingClientRect(),b=v.getBoundingClientRect();
                          return innerWidth>860&&(a.right>b.left+1||b.bottom>innerHeight)&&!!document.querySelector('.lk')}"""):
                            bad.append(f"game at {w}: the title is on top of the drawing, or the cover does not fit in the window")
                        g.screenshot(path=str(out / f"{cid}_cover_{w}.png"))
                        play(g)
                        g.evaluate("document.querySelectorAll('nav').forEach(e=>e.style.position='static')")
                    wide = g.evaluate("document.documentElement.scrollWidth")
                    if wide > w: bad.append(f"{name} at {w}: the page is {wide} wide")
                    g.screenshot(path=str(out / f"{cid}_{name}_{w}.png"), full_page=True)
                except Exception as e:
                    bad.append(f"{name} at {w}: {str(e).splitlines()[0][:160]}")
                g.close()
        b.close()
    srv.shutdown()
    print(f"  pictures in {out}: look at them")
    return bad


def main():
    a = argparse.ArgumentParser(); a.add_argument("date"); a.add_argument("--files", action="store_true"); a.add_argument("--browser", action="store_true")
    a.add_argument("--docs", type=Path, default=ROOT / "docs"); a.add_argument("--out", type=Path, default=Path(tempfile.gettempdir()) / "web_check"); o = a.parse_args()
    if o.files:
        print("\n".join("docs/" + x for x in needed(o.date, o.docs))); return 0
    if o.browser:
        bad = browser(o.date, o.docs.resolve(), o.out)
    else:
        bad, cases, films = texts(o.date, o.docs)
        bad += game(o.date)
        hooks = (ROOT / "tools" / "web_hooks.yml").read_text(encoding="utf-8")
        behind = [i for i, c in cases.items() if i != o.date and SINCE <= i < o.date and (i not in films or not c.get("learn") or f'"{i[:10]}":' not in hooks)]
        if behind: print("  BEHIND (complete them too):", ", ".join(sorted(behind)))
        for w, ids in due(o.date, cases):
            bad.append(f"game of week {w[1]} of {w[0]} is due. Choose one of: " + ", ".join(f"{i} {cases[i]['name']}" for i in ids))
    for x in bad: print("  [MISSING]", x)
    print("WEB GATE OK" if not bad else f"WEB GATE: {len(bad)} thing(s) to do")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
