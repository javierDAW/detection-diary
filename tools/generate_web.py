#!/usr/bin/env python3
"""
tools/generate_web.py — build the story website under docs/.

    docs/index.html     the site (copied from tools/web_template.html)
    docs/play/          playable cases, copied from days/.../investigate.html
    docs/stories.json   every case as a story: hook, stages, rules, lessons

Everything comes from the case README: TL;DR, the | Stage | MITRE | Detail |
table, "Pedagogical anchors" and "Sources". tools/web_hooks.yml adds an
optional name and hook per case, tools/web_glossary.yml the learner notes.

A stage is linked to a Sigma or KQL rule when both carry the same technique,
or its parent or sub-technique. That is a tag match, not proof that the rule
fires. YARA and Suricata files carry no technique tags, so they are counted.

Run after generate_site.py. Use --check to validate without writing.
"""

from __future__ import annotations
import collections, csv, json, re, shutil, sys
import yaml
from pathlib import Path

from generate_site import DAYS_DIR, DOCS, ROOT, derive_category, read_frontmatter

TEMPLATE = ROOT / "tools" / "web_template.html"
GLOSSARY = ROOT / "tools" / "web_glossary.yml"
HOOKS = ROOT / "tools" / "web_hooks.yml"
LINES = ROOT / "tools" / "web_lines.txt"
DEEP = ROOT / "tools" / "deep"
TECH = re.compile(r"(?<!AML\.)\bT[01]\d{3}(?:\.\d{3})?\b")
SECTION = re.compile(r"^##+ [^\n]*kill.?chain[^\n]*\n(.*?)(?=\n## |\Z)", re.S | re.M | re.I)


def played(js: Path, page: Path) -> dict:
    """Title and first line of a game, for its card on the home page."""
    if not js.is_file():
        m = re.search(r'<meta name="description" content="([^"]*)"', page.read_text(encoding="utf-8")) if page.is_file() else None
        return {"dek": m[1]} if m else {}
    head = js.read_text(encoding="utf-8")
    get = lambda k: re.search(rf"\b{k}:\s*'((?:[^'\\]|\\.)*)'", head)[1].replace("\\'", "'")
    return {"game": get("title"), "dek": get("dek")}


def deep(cid: str, folder: Path) -> dict | None:
    """The technical part of a page: tools/deep/<case>.yml, with its queries and indicators taken from the case folder."""
    src = DEEP / f"{cid}.yml"
    if not src.is_file():
        return None
    d = yaml.safe_load(src.read_text(encoding="utf-8"))
    for tab in d.get("search", {}).get("tabs", []):
        name, _, n = tab["code"].rpartition(":")
        blocks = re.findall(r"```(\w*)\n(.*?)```", (folder / name).read_text(encoding="utf-8"), re.S)
        lang, code = blocks[int(n) - 1]
        tab.update(lang=lang, code=re.sub(r"(?m)^(?://|#) Author:.*\n", "", code).rstrip(), file=name)
    with (folder / "iocs.csv").open(encoding="utf-8-sig", newline="") as fh:
        rows = [[(x.get(k) or "").replace("; historical and transient", "").strip() for k in ("type", "value", "context", "confidence", "source")] for x in csv.DictReader(fh)]
    d["ioc_text"], d["iocs"] = d.get("iocs", ""), [x for x in rows if x[0] != "note"]
    return d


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


def main(argv) -> int:
    check = "--check" in argv
    cases, bad, blind, used = [], [], collections.Counter(), collections.Counter()
    hooks = yaml.safe_load(HOOKS.read_text(encoding="utf-8")) or {}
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
            shutil.copyfile(game, DOCS / "play" / f"{cid}.html")
        head, _, rest = title.partition(": ")
        if not rest or len(head) > 48:
            head, rest = title, ""
        h = hooks.get(date, {})
        more = deep(cid, folder)
        if more and not check:
            (DOCS / "deep").mkdir(parents=True, exist_ok=True)
            (DOCS / "deep" / f"{cid}.json").write_text(json.dumps(more, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
        cases.append({
            **({"deep": 1} if more else {}),
            "affects": lines.get(cid, ("", ""))[0], "learn": lines.get(cid, ("", ""))[1],
            "id": cid, "title": title, "name": h.get("name", head), "hook": h.get("hook", rest[:1].upper() + rest[1:]),
            "tldr": plain(re.sub(r"\s+", " ", section(text, "TL;DR"))), "play": game.is_file() or gjs.is_file(), **played(gjs, game), "actor": (fm.get("clusters") or [""])[0], "cat": cat,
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
        shutil.copyfile(TEMPLATE, DOCS / "index.html")
        print("  wrote docs/index.html, docs/stories.json")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
