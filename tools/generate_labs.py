#!/usr/bin/env python3
"""Build the labs: a computer to investigate and the real rules of the case, that run in the page.

    tools/labs/<date>.js    the computer, the log, what the attacker can change and the questions
    tools/labs/lab.js       how it works, lab.css how it looks, sigma.js the engine that runs the rules
    docs/lab/<date>.html    the page

The rules are copied from the case, without changes. Usage: python3 tools/generate_labs.py
"""
from __future__ import annotations
import hashlib, importlib.util, json, re, shutil, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC, OUT = ROOT / "tools" / "labs", ROOT / "docs" / "lab"
REPO = "https://github.com/javierDAW/detection-diary"
FONTS = "https://fonts.googleapis.com/css2?family=Atkinson+Hyperlegible:wght@400;700&family=Big+Shoulders+Display:wght@900&family=JetBrains+Mono&display=swap"
WALL = '<svg viewBox="0 0 1000 640" preserveAspectRatio="xMidYMax slice" aria-hidden="true"><rect width="1000" height="640" fill="#1d3a40"/><circle cx="760" cy="150" r="74" fill="#ffd9a8"/><path d="M0 430l170-130 120 90 190-190 180 170 130-90 210 170v200H0z" fill="#2f6f73"/><path d="M0 520l220-110 210 90 230-130 340 160v120H0z" fill="#173036"/></svg>'


# the icon of the browser tab, the same one as on the rest of the website
ICON = re.search(r'<link rel="icon"[^\n]*?svg%3E">', (ROOT / "tools" / "web_template.html").read_text(encoding="utf-8"))[0]


def detection(text: str) -> str:
    """The detection block of a Sigma rule, as it is written, without its first indent."""
    m = re.search(r"(?m)^detection:\n((?:[ \t]+.*\n|\s*\n)+)", text + "\n")
    lines = m[1].rstrip().split("\n")
    pad = min(len(x) - len(x.lstrip()) for x in lines if x.strip())
    return "\n".join(x[pad:] for x in lines) + "\n"


def main() -> int:
    spec = importlib.util.spec_from_file_location("gf", ROOT / "tools" / "generate_films.py")
    films = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(films)
    OUT.mkdir(parents=True, exist_ok=True)
    for f in ("lab.js", "lab.css", "sigma.js", "guard.js", "js-yaml.min.js"):
        shutil.copyfile(SRC / f, OUT / f)
    shutil.copytree(SRC / "covers", OUT / "covers", dirs_exist_ok=True)
    for src in sorted(SRC.glob("20*.js")):
        cid, text = src.stem, src.read_text(encoding="utf-8")
        folder = films.case_folder(cid)
        rules = []
        for ref in re.findall(r"\bf:'(sigma/[^']+)'", text):
            hit = sorted(folder.glob(ref + "*"))
            if len(hit) != 1:
                print(f"  ERROR {cid}: {ref} matches {len(hit)} files")
                return 1
            rel = hit[0].relative_to(ROOT).as_posix()
            rules.append({"text": detection(hit[0].read_text(encoding="utf-8")), "url": f"{REPO}/blob/main/{rel}"})
        # the first rule as it was before the lab found its hole
        rules[0]["was"] = (SRC / f"{cid}.before.yml").read_text(encoding="utf-8")
        page = (SRC / f"{cid}.html").read_text(encoding="utf-8")
        for a, b in (("{{FONTS}}", FONTS), ("{{WALL}}", WALL), ("{{RULES}}", json.dumps(rules).replace("</", "<\\/")), ("{{ID}}", cid),
                     ("{{GIT}}", f"{REPO}/blob/main/{folder.relative_to(ROOT).as_posix()}/README.md")):
            page = page.replace(a, b)
        # a new version of a file has a new address, so that no browser shows the old one
        page = re.sub(r'(href|src)="((?:lab|sigma|guard|20[\d-]+)\.(?:css|js))"', lambda m: f'{m[1]}="{m[2]}?v={hashlib.sha1((SRC / m[2]).read_bytes()).hexdigest()[:8]}"', page)
        (OUT / f"{cid}.html").write_text(page.replace("<title>", ICON + "<title>", 1), encoding="utf-8")
        shutil.copyfile(src, OUT / src.name)
        print(f"Lab {cid}: {len(rules)} rules.")
    # the complete computers: pc/os.js is the system and pc/<date>.js is the case
    (OUT / "pc").mkdir(exist_ok=True)
    for f in sorted((SRC / "pc").glob("*.*")):
        if f.name == "page.html":
            continue
        shutil.copyfile(f, OUT / "pc" / f.name)
        if not re.match(r"20[\d-]+\.js", f.name):
            continue
        cid = f.stem
        title, _, dek = f.read_text(encoding="utf-8").split("\n")[0][3:].split("|")
        own = (SRC / f"{cid}.js").is_file()
        page = (SRC / "pc" / "page.html").read_text(encoding="utf-8")
        for a, b in (("{{FONTS}}", FONTS), ("{{TITLE}}", title), ("{{DEK}}", dek), ("{{ID}}", cid), ("{{BASE}}", f"../{cid}.js" if own else "base.js")):
            page = page.replace(a, b)
        page = re.sub(r'(href|src)="([^":]+\.(?:css|js))"', lambda m: f'{m[1]}="{m[2]}?v={hashlib.sha1((SRC / "pc" / m[2]).resolve().read_bytes()).hexdigest()[:8]}"', page)
        (OUT / "pc" / f"{cid}.html").write_text(page.replace("<title>", ICON + "<title>", 1), encoding="utf-8")
        print(f"Computer {cid}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
