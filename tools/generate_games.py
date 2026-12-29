#!/usr/bin/env python3
"""Build the playable cases.

    tools/games/<date>.js   one game: story, evidence, decisions and drawings
    tools/games/engine.js   how a game works, engine.css how it looks, art.js the drawing kit
    tools/games/covers.js   draws the covers for the home page (needs node)
    docs/play/<date>.html   the page, with the film and the chosen rule of the case inside

Usage: python3 tools/generate_games.py [--check]
"""
from __future__ import annotations
import hashlib, importlib.util, json, re, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC, OUT = ROOT / "tools" / "games", ROOT / "docs" / "play"
REPO = "https://github.com/javierDAW/detection-diary"
FONTS = "https://fonts.googleapis.com/css2?family=Atkinson+Hyperlegible:wght@400;700&family=Big+Shoulders+Display:wght@800;900&family=JetBrains+Mono&display=swap"


def main(argv: list[str]) -> int:
    spec = importlib.util.spec_from_file_location("gf", ROOT / "tools" / "generate_films.py")
    films = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(films)
    data = json.loads((ROOT / "docs" / "films.json").read_text(encoding="utf-8"))
    stories = json.loads((ROOT / "docs" / "stories.json").read_text(encoding="utf-8"))["cases"]
    sources = {c["id"]: c["sources"][0] for c in stories if c.get("sources")}
    errors, pages, before = [], [], None
    for src in sorted(SRC.glob("20*.js")):
        cid, text = src.stem, src.read_text(encoding="utf-8")
        folder = films.case_folder(cid)
        files = sorted(p.relative_to(folder).as_posix() for k in ("sigma", "kql", "suricata", "yara", "hunts") for p in (folder / k).glob("*") if p.is_file())
        for ref in set(re.findall(r"'((?:sigma|kql|suricata|yara|hunts)/[^'\s]+)'", text)):
            if sum(f.startswith(ref) for f in files) != 1:
                errors.append(f"{cid}: {ref} matches {sum(f.startswith(ref) for f in files)} files")
        m = re.search(r"\brule:\s*'([^']+)'", text)
        hit = [f for f in files if m and f.startswith(m[1])]
        rule = (folder / hit[0]).read_text(encoding="utf-8").strip() if hit else ""
        # the header of a KQL file is for the repository; here only the query is shown
        if hit and hit[0].endswith(".kql"):
            rule = re.sub(r"\A(?:\s*//[^\n]*\n|\s*\n)+", "", rule)
        if hit and hit[0].endswith(".rules"):
            rule = re.sub(r"(?m)^#.*\n?", "", rule).strip()
        steps = len(data[cid]["s"])
        for a, b in re.findall(r"\bfilm\((\d+),\s*(\d+)", text):
            if not 1 <= int(a) <= int(b) <= steps:
                errors.append(f"{cid}: film({a},{b}) but the film has {steps} steps")
        title = re.search(r"\btitle:\s*'((?:[^'\\]|\\.)*)'", text)[1].replace("\\'", "'")
        case = {"id": cid, "repo": REPO, "path": folder.relative_to(ROOT).as_posix(), "files": files, "rule": rule, "rf": hit[0] if hit else "", "src": sources.get(cid), "before": before}
        before = [cid, title]
        look = f'<script src="looks.js"></script><script src="glyphs/{cid}.js"></script><script src="looks/{cid}.js"></script>' if (SRC / "looks" / f"{cid}.js").is_file() else ""
        # the challenge at the end of some games: the rule as it was in the game, and the rule of today
        dodge = ""
        if (SRC / "dodge" / f"{cid}.js").is_file():
            spec2 = importlib.util.spec_from_file_location("gl", ROOT / "tools" / "generate_labs.py")
            labs = importlib.util.module_from_spec(spec2)
            spec2.loader.exec_module(labs)
            dj = (SRC / "dodge" / f"{cid}.js").read_text(encoding="utf-8")
            now = [f for f in files if f.startswith(re.search(r"\bf:'(sigma/[^']+)'", dj)[1])]
            if len(now) != 1:
                errors.append(f"{cid}: the rule of the challenge matches {len(now)} files")
                continue
            pair = {"was": (SRC / "dodge" / f"{cid}.yml").read_text(encoding="utf-8"), "now": labs.detection((folder / now[0]).read_text(encoding="utf-8")), "f": now[0]}
            dodge = f"<script>window.DODGE={json.dumps(pair, ensure_ascii=False).replace('</', '<' + chr(92) + '/')}</script><script src=\"../lab/js-yaml.min.js\"></script><script src=\"../lab/sigma.js\"></script><script src=\"dodge.js\"></script><script>{dj}</script>"
        blob = lambda x: json.dumps(x, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
        pages.append((cid, f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="A playable case of the Detection Diary: look at the evidence, decide, and see what the attacker was doing.">
<link rel="stylesheet" href="{FONTS}"><link rel="stylesheet" href="engine.css"></head><body>
<script>window.CASE={blob(case)};window.FILM={blob(data[cid])}</script>
<script src="art.js"></script>{look}{dodge}<script src="../film.js"></script><script src="engine.js"></script>
<script>
{text.replace('</script', '<\\/script')}
</script></body></html>
"""))
    for e in errors:
        print("  ERROR", e)
    print(f"Games: {len(pages)}, {len(errors)} error(s).")
    if errors:
        return 1
    if "--check" not in argv:
        OUT.mkdir(parents=True, exist_ok=True)
        for cid, html in pages:
            # a new version of a file has a new address, so that no browser shows the old one
            html = re.sub(r'(href|src)="((?:engine|dodge)\.(?:css|js))"', lambda m: f'{m[1]}="{m[2]}?v={hashlib.sha1((SRC / m[2]).read_bytes()).hexdigest()[:8]}"', html)
            (OUT / f"{cid}.html").write_text(html, encoding="utf-8")
        for f in ("engine.js", "engine.css", "art.js", "looks.js", "dodge.js"):
            shutil.copyfile(SRC / f, OUT / f)
        shutil.copytree(SRC / "looks", OUT / "looks", dirs_exist_ok=True)
        if shutil.which("node"):
            subprocess.run(["node", str(SRC / "covers.js")], check=True)
        else:
            print("  node is not installed: the covers of the home page were not drawn again")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
