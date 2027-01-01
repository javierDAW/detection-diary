#!/usr/bin/env python3
"""
tools/generate_web.py — build the story website under docs/.

    docs/index.html     the site (copied from tools/web_template.html)
    docs/play/          playable cases, copied from days/.../investigate.html
    docs/stories.json   every case as a story: hook, stages, rules, lessons
    docs/attacks/       one page for each case, with its text inside, for readers and search engines
    docs/site.css, site.js   what those pages share with the home page
    docs/sitemap.xml, feed.xml   the list of pages for search engines, and the news by RSS

Everything comes from the case README: TL;DR, the | Stage | MITRE | Detail |
table, "Pedagogical anchors" and "Sources". tools/web_hooks.yml adds an
optional name and hook per case, tools/web_glossary.yml the learner notes.

A stage is linked to a Sigma or KQL rule when both carry the same technique,
or its parent or sub-technique. That is a tag match, not proof that the rule
fires. YARA and Suricata files carry no technique tags, so they are counted.

Run after generate_site.py. Use --check to validate without writing.
"""

from __future__ import annotations
import collections, datetime as dt, hashlib, html, json, re, shutil, sys
import yaml
from pathlib import Path

from generate_site import DAYS_DIR, DOCS, ROOT, derive_category, read_frontmatter
import seo

TEMPLATE = ROOT / "tools" / "web_template.html"
GLOSSARY = ROOT / "tools" / "web_glossary.yml"
HOOKS = ROOT / "tools" / "web_hooks.yml"
TOOLS = ROOT / "tools" / "web_tools.yml"
LINES = ROOT / "tools" / "web_lines.txt"
TECH = re.compile(r"(?<!AML\.)\bT[01]\d{3}(?:\.\d{3})?\b")
SECTION = re.compile(r"^##+ [^\n]*kill.?chain[^\n]*\n(.*?)(?=\n## |\Z)", re.S | re.M | re.I)


def lab(cid: str):
    """The special game of a case, if it has one: its title, the text of its button and one line about it."""
    pc = ROOT / "tools" / "labs" / "pc" / f"{cid}.js"
    if pc.is_file():
        t, b, d = pc.read_text(encoding="utf-8").split("\n")[0][3:].split("|")
        return {"t": t, "b": b, "d": d, "u": f"pc/{cid}"}
    f = ROOT / "tools" / "labs" / f"{cid}.html"
    if not f.is_file():
        return None
    t = f.read_text(encoding="utf-8")
    return {"t": re.search(r"<title>(.*?)</title>", t)[1], "b": re.search(r'name="button" content="(.*?)"', t)[1], "d": re.search(r'name="description" content="(.*?)"', t)[1], "u": cid}


def played(js: Path, page: Path) -> dict:
    """Title and first line of a game, for its card on the home page."""
    if not js.is_file():
        m = re.search(r'<meta name="description" content="([^"]*)"', page.read_text(encoding="utf-8")) if page.is_file() else None
        return {"dek": m[1]} if m else {}
    head = js.read_text(encoding="utf-8")
    get = lambda k: re.search(rf"\b{k}:\s*'((?:[^'\\]|\\.)*)'", head)[1].replace("\\'", "'")
    return {"game": get("title"), "dek": get("dek")}


def plain(s: str) -> str:
    s = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", s)
    return s.replace("**", "").replace("\\|", "|").strip()


def section(text: str, head: str) -> str:
    m = re.search(r"^## " + head + r"[^\n]*\n(.*?)(?=\n## |\Z)", text, re.S | re.M)
    return m.group(1).strip() if m else ""


def lessons(text: str):
    items = re.split(r"^(?:[-*]|\d+\.)\s+", section(text, "Pedagogical anchors"), flags=re.M)[1:]
    return [plain(re.sub(r"\s+", " ", i)) for i in items]


def sources(text: str):
    return re.findall(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", section(text, "Sources"))


def stages(text: str):
    m = SECTION.search(text)
    if not m:
        return []
    out = []
    for line in [l for l in m.group(1).splitlines() if l.startswith("|")][2:]:
        cells = re.split(r"(?<!\\)\|", line.strip())[1:-1]
        if len(cells) < 3:
            continue
        name = re.sub(r"^\d+[a-z]?[.)]\s*", "", plain(cells[0]).replace("`", ""))
        techs = list(dict.fromkeys(TECH.findall(cells[1])))
        out.append((name, plain("|".join(cells[2:])), techs))
    return out


def rules(folder: Path):
    out = []
    for f in sorted(folder.glob("sigma/*.yml")):
        text = f.read_text(encoding="utf-8")
        t = re.search(r"^title:\s*(.+)$", text, re.M)
        tags = {x.upper() for x in re.findall(r"attack\.(t\d{4}(?:\.\d{3})?)", text, re.I)}
        out.append(("Sigma", (t.group(1) if t else f.stem).strip("'\" "), f, tags))
    for f in sorted(folder.glob("kql/*.kql")):
        head = "\n".join(l for l in f.read_text(encoding="utf-8").splitlines() if l.startswith("//"))
        t = re.search(r"^//\s*Title:\s*(.+)$", head, re.M)
        m = re.search(r"^//\s*MITRE[^:]*:\s*(.+)$", head, re.M)
        out.append(("KQL", (t.group(1) if t else f.stem).strip(), f, set(TECH.findall(m.group(1))) if m else set()))
    return out


def related(a: str, b: str) -> bool:
    """Same technique, or one is the parent of the other. Siblings do not match."""
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


E = lambda s: html.escape(str(s), quote=True)
LD = "application/ld+json"
LIN = '<p><b>To look for it on your Linux servers:</b> <a href="https://github.com/javierDAW/linPersist">linPersist</a>, a free tool by the same author, collects the places where this kind of attack stays (cron, systemd, SSH keys, PAM and more) and shows what only one of your servers has.</p>'


def rich(s: str) -> str:
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", E(s))


def day(cid: str) -> str:
    d = dt.date.fromisoformat(cid[:10])
    return f"{d.day} {d.strftime('%B %Y')}"


def words(c: dict, F: dict) -> str:
    """The text of a case as plain HTML. The script of the page draws the same text again with the animation."""
    out = [f'<section class="hd"><div class="in"><small><b class="kd">Daily attack</b> {day(c["id"])}</small><h1>{E(c["name"])}</h1><p class="dek">{rich(c["hook"])}</p>'
           + (f'<p class="ln"><b>Affects:</b> {E(c["affects"])}</p>' if c["affects"] else "") + "</div></section>"]
    box = lambda head, inner: f'<section class="sec"><div class="in"><h2 class="big">{E(head)}</h2>{inner}</div></section>'
    if F.get("s"):
        out.append(f'<section class="sec"><div class="in"><h2>{E(F["t"])}</h2><ol>' + "".join(f"<li>{rich(x['c'])}</li>" for x in F["s"]) + "</ol></div></section>")
    if F.get("tr"):
        out.append(box(F["th"][0], f"<p>{rich(F['th'][1])}</p>" + "".join(f"<h3>{E(x[1])}</h3><p>{rich(x[2])}</p><p>{rich(x[3])}</p>" for x in F["tr"])))
    else:
        out.append(box("The technical summary", f"<p>{rich(c['tldr'])}</p>"))
    if F.get("sig"):
        out.append(box("How you catch it", "".join(f"<h3>{E(g[1])}</h3><p>{E(g[2])}</p><p>{rich(g[4])}</p>" for g in F["sig"])))
        out.append(box("What nobody is watching", "".join(f"<h3>{E(x[0])}</h3><p>{rich(x[1])}</p>" for x in F["bl"])))
        out.append(box("If it happens to you tomorrow", "<ul>" + "".join(f"<li>{rich(x)}</li>" for x in F["do"]) + "</ul>"))
    if c.get("lin"):
        out.append(f'<section class="sec"><div class="in">{LIN}</div></section>')
    return "".join(out)


def pages(page: str, cases: list, films: dict, gl: dict):
    """docs/attacks/<date>.html. They share site.css and site.js, so a new day changes two small pages and not all of them."""
    css = "\n".join(re.findall(r"<style>\n?(.*?)</style>", page, re.S))
    js = re.findall(r"<script>\n(.*?)</script>", page, re.S)[-1]
    (DOCS / "site.css").write_text(css, encoding="utf-8")
    (DOCS / "site.js").write_text(js, encoding="utf-8")
    v = hashlib.sha1((css + js + (DOCS / "film.js").read_text(encoding="utf-8")).encode("utf-8")).hexdigest()[:8]
    fonts = re.search(r'<link rel="stylesheet" href="https://fonts[^>]*>', page)[0]
    sprite = re.search(r'<svg width="0" height="0".*?</svg>', page, re.S)[0]
    top = re.search(r"<header>.*?</header>", page, re.S)[0].replace('<a class="name" href="#"', '<a class="name" href="../"').replace('<a href="#', '<a href="../#')
    foot = re.search(r"<footer>.*?</footer>", page, re.S)[0]
    (DOCS / "attacks").mkdir(exist_ok=True)
    blob = lambda x: json.dumps(x, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    terms = sorted(gl["terms"], key=len, reverse=True)
    for i, c in enumerate(cases):
        cid, F = c["id"], films.get(c["id"], {})
        path, name = f"attacks/{cid}.html", F.get("t", "")
        near = lambda x, t: f'<a href="{x["id"]}.html"><small>{t}</small><b>{E(films.get(x["id"], {}).get("t") or x["name"])}</b></a>' if x else "<span></span>"
        pn = f'<section class="sec"><div class="in pn">{near(cases[i + 1] if i + 1 < len(cases) else None, "The attack before")}{near(cases[i - 1] if i else None, "The next attack")}</div></section>'
        text = json.dumps([c, F], ensure_ascii=False)
        mine = {"tech": {t: gl["techniques"][t] for t in sorted({x[:5] for s in c["stages"] for x in s[2]}) if t in gl["techniques"]},
                "terms": {t: gl["terms"][t] for t in terms if t in text} or {"ATT&CK": ""}}
        title = f"{c['name']}: {name}" if name else c["name"]  # for people who get the link
        found = seo.short(c["title"], 110)  # for people who search: the names and the products
        ld = {"@context": "https://schema.org", "@type": "TechArticle", "headline": found, "description": seo.short(c["hook"]), "datePublished": cid[:10],
              "image": seo.picture(cid), "url": seo.SITE + path, "author": {"@type": "Person", "name": "Javier Armiñana", "url": "https://www.linkedin.com/in/javierarminana-sec/"}, "isPartOf": {"@type": "Blog", "name": seo.NAME, "url": seo.SITE}}
        (DOCS / path).write_text(f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{E(found)} | {seo.NAME}</title>
<meta name="description" content="{E(seo.short(c['hook']))}">
<meta name="viewport" content="width=device-width,initial-scale=1">
{seo.tags(path, title, c['hook'], cid, 'article')}
<link rel="alternate" type="application/rss+xml" title="{seo.NAME}" href="../feed.xml">
{fonts}
{seo.icon()}
<link rel="stylesheet" href="../site.css?v={v}">
<script type="{LD}">{blob(ld)}</script>
</head>
<body>
{sprite}
{top}
<main id="case">{words(c, F)}{pn}</main>
<div id="tip" role="status" hidden></div>
{foot}
<script>window.DDV="{v}";window.CASE={blob({"c": c, "f": F or None, "t": mine, "pn": pn})}</script>
<script src="../film.js?v={v}"></script>
<script src="../site.js?v={v}"></script>
</body>
</html>
""", encoding="utf-8")


def sitemap(cases: list):
    rows = [("", cases[0]["id"][:10])] + [(f"attacks/{c['id']}.html", c["id"][:10]) for c in cases] + [(f"play/{c['id']}.html", "") for c in cases if c["play"]] + [(f"lab/{c['lab']['u']}.html", "") for c in cases if c["lab"]]
    (DOCS / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(f"<url><loc>{seo.SITE}{u}</loc>{f'<lastmod>{d}</lastmod>' if d and u == '' else ''}</url>\n" for u, d in rows) + "</urlset>\n", encoding="utf-8")


def feed(cases: list, films: dict, n: int = 30):
    """The last attacks, by RSS 2.0."""
    when = lambda cid: dt.datetime.fromisoformat(cid[:10] + "T09:00:00+00:00").strftime("%a, %d %b %Y %H:%M:%S +0000")
    item = lambda c: (f"<item><title>{E(c['name'] + (': ' + films[c['id']]['t'] if c['id'] in films else ''))}</title><link>{seo.SITE}attacks/{c['id']}.html</link>"
                      f"<guid>{seo.SITE}attacks/{c['id']}.html</guid><pubDate>{when(c['id'])}</pubDate><description>{E(c['hook'])}</description></item>\n")
    (DOCS / "feed.xml").write_text(f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>{seo.NAME}</title><link>{seo.SITE}</link>'
        f'<description>Real cyberattacks, explained one at a time, with the rules to detect them.</description><language>en</language><atom:link href="{seo.SITE}feed.xml" rel="self" type="application/rss+xml"/>\n'
        + "".join(map(item, cases[:n])) + "</channel></rss>\n", encoding="utf-8")


def main(argv) -> int:
    check = "--check" in argv
    cases, bad, blind, used = [], [], collections.Counter(), collections.Counter()
    hooks = yaml.safe_load(HOOKS.read_text(encoding="utf-8")) or {}
    tools = yaml.safe_load(TOOLS.read_text(encoding="utf-8")) or {}
    lines = {}
    for ln in LINES.read_text(encoding="utf-8").splitlines():
        if ln.strip() and not ln.startswith("#"):
            key, affects, learn = (x.strip() for x in ln.split("|"))
            lines[key] = (affects, learn)
    for readme in sorted(DAYS_DIR.rglob("README.md"), reverse=True):
        text = readme.read_text(encoding="utf-8")
        fm = read_frontmatter(text)
        if fm is None or "date" not in fm:
            continue
        folder = readme.parent
        st = stages(text)
        if len(st) < 3:
            bad.append(folder.name)
            continue
        rs = rules(folder)
        techs = (fm.get("techniques_enterprise") or []) + (fm.get("techniques_ics") or [])
        cat = derive_category(fm, techs)
        rows = []
        for name, detail, tt in st:
            hit = [i for i, r in enumerate(rs) if any(related(a, b) for a in tt for b in r[3])]
            if tt and not hit:
                blind.update({t.split(".")[0] for t in tt})
            rows.append([name, detail, tt, hit])
        date, title = str(fm["date"]), str(fm.get("title", ""))
        used[date] += 1
        cid = date + ("" if used[date] == 1 else "-" + str(used[date]))
        game, gjs = folder / "investigate.html", ROOT / "tools" / "games" / f"{cid}.js"
        if game.is_file() and not check:
            (DOCS / "play").mkdir(parents=True, exist_ok=True)
            dek = played(gjs, game).get("dek", "")
            (DOCS / "play" / f"{cid}.html").write_text(seo.dress(game.read_text(encoding="utf-8"), f"play/{cid}.html", f"play-{cid}", dek), encoding="utf-8")
        head, _, rest = title.partition(": ")
        if not rest or len(head) > 48:
            head, rest = title, ""
        h = hooks.get(date, {})
        cases.append({
            "affects": lines.get(cid, ("", ""))[0], "learn": lines.get(cid, ("", ""))[1],
            "id": cid, "title": title, "name": h.get("name", head), "hook": h.get("hook", rest[:1].upper() + rest[1:]),
            "tldr": plain(re.sub(r"\s+", " ", section(text, "TL;DR"))), "play": game.is_file() or gjs.is_file(), "lab": lab(cid), **({"lin": 1} if cid in (tools.get("linpersist") or []) else {}), **played(gjs, game), "actor": (fm.get("clusters") or [""])[0], "cat": cat,
            "path": folder.relative_to(ROOT).as_posix(), "stages": rows,
            "rules": [[e, t, f.relative_to(folder).as_posix()] for e, t, f, _ in rs],
            "yara": len(list(folder.glob("yara/*.yar"))), "suricata": len(list(folder.glob("suricata/*.rules"))),
            "hunts": len(list(folder.glob("hunts/*.md"))), "lessons": lessons(text), "sources": sources(text),
        })
    mapped = [s for c in cases for s in c["stages"] if s[2]]
    covered = sum(1 for s in mapped if s[3])
    print(f"Website: {len(cases)} case(s), {len(mapped)} mapped stage(s), {covered} with a tagged Sigma or KQL rule.")
    print("  most frequent techniques in stages without one: " + ", ".join(f"{t} ({n})" for t, n in blind.most_common(8)))
    for b in bad:
        print(f"  [FAIL] fewer than 3 stages parsed: {b}")
    if not check:
        gl = yaml.safe_load(GLOSSARY.read_text(encoding="utf-8"))
        body = json.dumps({"cases": cases, "tech": gl["techniques"], "terms": gl["terms"]}, ensure_ascii=False,
                          separators=(",", ":")).replace('{"id"', '\n{"id"')
        (DOCS / "stories.json").write_text(body + "\n", encoding="utf-8")
        page = TEMPLATE.read_text(encoding="utf-8")
        films = json.loads((DOCS / "films.json").read_text(encoding="utf-8")) if (DOCS / "films.json").is_file() else {}
        pages(page, cases, films, gl)
        sitemap(cases)
        feed(cases, films)
        rows = "".join(f'<p><a href="attacks/{c["id"]}.html">{E(c["name"])}</a> {c["id"][:10]}</p>' for c in cases)
        page = page.replace("__LIST__", rows)
        parts = [page, body] + [(DOCS / f).read_text(encoding="utf-8") for f in ("films.json", "film.js") if (DOCS / f).is_file()]
        version = hashlib.sha1("".join(parts).encode("utf-8")).hexdigest()[:10]
        (DOCS / "index.html").write_text(page.replace("__V__", version), encoding="utf-8")
        (DOCS / "version.json").write_text(json.dumps({"v": version}) + "\n", encoding="utf-8")
        print("  wrote docs/index.html, docs/stories.json, docs/attacks/, docs/sitemap.xml, docs/feed.xml")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
