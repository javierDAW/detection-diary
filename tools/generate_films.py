#!/usr/bin/env python3
"""
tools/generate_films.py — turn the scripts in tools/films/*.film into docs/films.json.

One script per case, in plain text:

    @ 2026-12-18 | Title of the film
    su disk "/bin/su on disk" 3,1        actor: id, kind, "label" (wraps by itself), column 1-5, row 1-3
    > What the viewer reads in this step.
    a>b key "text"                       an icon travels from a to b ("text" is optional)
    a>b& key                             same, together with the previous one
    a+evil   a-evil                      switch a state on or off:
                                         evil lock off hide alarm ok x zz mask eye
    a="New label"                        change a label
    +a kind "label" 2,1                  an actor appears in this step
    $ text        ! text                 terminal line, and highlighted line ($$ clears)
    = text                               what the defender sees
    n 2890 logins                        a number counts up
    ? Question | option | *right | option || why       asked when the step ends
    ~ The clue that gives the attack away.

After the film, what the reader does with it (optional, all or none):

    signal key | Headline | Where you see it | sigma/02, kql/k2 | Why it gives them away.
    blind Headline | What no rule of the case can see.
    first One thing to do, in order.
    never One mistake to avoid.

And, between the film and the signals, how it really works (optional; with it the page is shorter and has no accordions):

    tricks Headline | One or two sentences before them.
    trick key | Headline | Why it works, in 60 words at most. | The trace that it leaves.

The first field of a signal is an icon or a kind of actor. `@+ 2026-12-18` adds these lines to a film
written in an earlier file. Rules are named by folder and the start
of the file name; their text is copied to docs/rules/<case>.json.

Kinds and icons are listed at the top of tools/film.js; any of them works in both places. Every fact comes from
the README of the case. Use --check to validate without writing.
"""
from __future__ import annotations
import json, re, shutil, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATES = {"evil", "lock", "off", "hide", "alarm", "ok", "x", "zz", "mask", "eye"}
ACTOR = re.compile(r'^(\+?)(\w+) (\w+) "([^"]*)" (\d),(\d)$')
MOVE = re.compile(r'^(\w+)>(\w+)(&?) (\w+)(?: "([^"]*)")?$')


def kit():
    js = (ROOT / "tools" / "film.js").read_text(encoding="utf-8")
    return tuple(set(re.search(rf"{w}: (.+)", js).group(1).split()) for w in ("kinds", "icons"))


def case_folder(key):
    date, n = key[:10], key[11:]
    found = sorted((ROOT / "days").glob(f"{date[:4]}/{date[5:7]}/{date}_*"), key=lambda p: p.name, reverse=True)
    index = int(n) - 1 if n else 0
    return found[index] if index < len(found) else None


def parse(path, kinds, icons, films, errors):
    film = step = None
    ids = set()
    for no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        def bad(msg):
            errors.append(f"{path.name}:{no}: {msg}: {line[:80]}")

        if line.startswith("@+"):  # signals of a film that lives in another file
            film, step = films.get(line[2:].strip()), None
            if film is None: bad("no film with this id yet")
        elif line.startswith("@"):
            key, _, title = line[1:].partition("|")
            if key.strip() in films:
                bad("second script for this case")
            film, step, ids = {"id": key.strip(), "t": title.strip(), "a": [], "s": [], "e": ""}, None, set()
            films[key.strip()] = film
        elif film is None:
            bad("text before the first @")
        elif line.startswith("> "):
            step = {"c": line[2:], "o": []}
            film["s"].append(step)
        elif line.startswith("~ "):
            film["e"] = line[2:]
        elif line.startswith("tricks "):
            head, _, text = line[7:].partition("|")
            film["th"] = [head.strip(), text.strip()]
        elif line.startswith("trick "):
            part = [x.strip() for x in line[6:].split("|")]
            if len(part) != 4: bad("a trick needs four fields"); continue
            if part[0] not in icons and part[0] not in kinds: bad(f"unknown icon {part[0]}")
            if len(part[2].split()) > 60: bad(f"a trick has 60 words at most, and this one has {len(part[2].split())}")
            film.setdefault("tr", []).append(part)
        elif line.startswith("signal "):
            part = [x.strip() for x in line[7:].split("|")]
            if len(part) != 5: bad("a signal needs five fields"); continue
            if part[0] not in icons and part[0] not in kinds: bad(f"unknown icon {part[0]}")
            folder, files = case_folder(film["id"]), []
            for ref in filter(None, (x.strip() for x in part[3].split(","))):
                hit = sorted(folder.glob(ref + "*")) if folder else []
                if len(hit) != 1: bad(f"rule {ref} matches {len(hit)} files")
                else: files.append(hit[0].relative_to(folder).as_posix())
            film.setdefault("sig", []).append([part[0], part[1], part[2], files, part[4]])
        elif line.startswith("blind "):
            head, _, text = line[6:].partition("|")
            film.setdefault("bl", []).append([head.strip(), text.strip()])
        elif line.startswith("first "):
            film.setdefault("do", []).append(line[6:])
        elif line.startswith("never "):
            film.setdefault("no", []).append(line[6:])
        elif m := ACTOR.match(line):
            plus, i, kind, label, x, y = m.groups()
            if kind not in kinds: bad(f"unknown kind {kind}")
            if i in ids: bad(f"actor {i} twice")
            if not (1 <= int(x) <= 5 and 1 <= int(y) <= 3): bad("position out of range")
            if any(len(w) > 15 for w in label.split()): bad("label word too long")
            ids.add(i)
            if plus and step:
                step["o"].append(["+", i, kind, label, int(x), int(y)])
            elif plus or step:
                bad("+ is for actors that appear after the first step")
            else:
                film["a"].append([i, kind, label, int(x), int(y)])
        elif step is None:
            bad("action before the first step")
        elif m := MOVE.match(line):
            a, b, amp, icon, text = m.groups()
            if a not in ids or b not in ids: bad("unknown actor")
            if icon not in icons: bad(f"unknown icon {icon}")
            step["o"].append(["&" if amp else ">", a, b, icon, text or ""])
        elif m := re.match(r"^(\w+)([+-])(\w+)$", line):
            if m[1] not in ids: bad("unknown actor")
            if m[3] not in STATES: bad(f"unknown state {m[3]}")
            step["o"].append(["s", m[1], m[3], 1 if m[2] == "+" else 0])
        elif m := re.match(r'^(\w+)="([^"]*)"$', line):
            if m[1] not in ids: bad("unknown actor")
            step["o"].append(["l", m[1], m[2]])
        elif line == "$$":
            step["o"].append(["c"])
        elif line[:2] in ("$ ", "! "):
            step["o"].append(["$", line[2:], 1 if line[0] == "!" else 0])
        elif line.startswith("= "):
            step["o"].append(["=", line[2:]])
        elif m := re.match(r"^n (\d+) (.+)$", line):
            step["o"].append(["n", int(m[1]), m[2]])
        elif line.startswith("? "):
            left, _, why = line[2:].partition("||")
            q, *opts = [x.strip() for x in left.split("|")]
            right = [k for k, o in enumerate(opts) if o.startswith("*")]
            if len(right) != 1 or not why.strip():
                bad("a question needs one *right option and a reason")
            else:
                step["q"] = {"q": q, "o": [o.lstrip("*") for o in opts], "k": right[0], "w": why.strip()}
        else:
            bad("cannot read this line")


def main(argv):
    kinds = icons = set().union(*kit())
    films, errors = {}, []
    for path in sorted((ROOT / "tools" / "films").glob("*.film")):
        parse(path, kinds, icons, films, errors)
    for key, f in films.items():
        if len(f["s"]) < 4: errors.append(f"{key}: fewer than 4 steps")
        if not f["e"]: errors.append(f"{key}: no ~ clue")
        if not any("q" in s for s in f["s"]): errors.append(f"{key}: no question")
        if "q" in f["s"][-1]: errors.append(f"{key}: question on the last step")
        if bool(f.get("tr")) != bool(f.get("th")) or len(f.get("tr", [])) not in (0, 2, 3): errors.append(f"{key}: a line of tricks and 2 or 3 of trick go together")
        part = [k for k in ("sig", "bl", "do", "no") if f.get(k)]
        if part and len(part) < 4: errors.append(f"{key}: signal, blind, first and never go together")
        cells = [tuple(a[3:5]) for a in f["a"]] + [tuple(o[4:6]) for s in f["s"] for o in s["o"] if o[0] == "+"]
        if len(cells) != len(set(cells)): errors.append(f"{key}: two actors in one place")
    for e in errors:
        print("  [FAIL]", e)
    print(f"Films: {len(films)} script(s), {sum(len(f['s']) for f in films.values())} steps, {len(errors)} error(s).")
    if "--check" not in argv and not errors:
        rows = ",\n".join(json.dumps(k) + ":" + json.dumps(v, ensure_ascii=False, separators=(",", ":")) for k, v in sorted(films.items(), reverse=True))
        (ROOT / "docs" / "films.json").write_text("{\n" + rows + "\n}\n", encoding="utf-8")
        out = ROOT / "docs" / "rules"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        for key, f in films.items():
            names = sorted({n for x in f.get("sig", []) for n in x[3]})
            if names:
                folder = case_folder(key)
                text = {n: (folder / n).read_text(encoding="utf-8") for n in names}
                (out / f"{key}.json").write_text(json.dumps(text, ensure_ascii=False, indent=0), encoding="utf-8")
        (ROOT / "docs" / "film.js").write_text((ROOT / "tools" / "film.js").read_text(encoding="utf-8"), encoding="utf-8")
        print("  wrote docs/films.json, docs/film.js, docs/rules/")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
