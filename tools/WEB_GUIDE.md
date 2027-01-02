# WEB_GUIDE: how to put the case of the day on the website

The repository keeps the rules, the hypotheses and the facts. The website (`docs/`) is what people read. Each case needs both.
This guide is complete: whoever follows it needs no other instructions. `tools/check_web.py` checks what can be checked by a program.

## What the website is for

- **Readers:** people who know security, and people who are starting and want to learn. Neither group may feel that the page is not for them.
- **Aim:** that people want to read, come back tomorrow and learn something. A page that only repeats the README has failed.
- **Two parts, and both must be obvious:** an attack to read every day (teal), and a game to play every week (orange).
- **Nothing on screen may need an explanation.** No bars, codes or icons whose meaning the reader has to guess. Use words.

## What to write every day

| # | What | Where |
|---|---|---|
| 1 | Name and hook | `tools/web_hooks.yml` |
| 2 | Who it affects, and what you will learn | `tools/web_lines.txt` |
| 3 | The animation, with its signals | `tools/films/<date>.film` |
| 4 | New words for beginners, if there are any | `tools/web_glossary.yml` |
| 5 | Once a week: the game | `tools/games/<date>.js` and `tools/games/looks/<date>.js` |

Add new cases at the top of `web_hooks.yml` and `web_lines.txt`. A second case on the same date is `<date>-2` everywhere except in `web_hooks.yml`, which goes by date.

### 1. Name and hook

```yaml
"2026-12-23":
  name: Demon Cookies
  hook: Delete the phishing email and the calendar invite brings the link back two days later. The verification code never touches Microsoft, so Entra shows nothing.
```

- `name`: 30 characters at most. The name of the malware, the campaign or the product, with the CVE only if there is nothing better.
- `hook`: two or three short sentences, 110 to 160 characters. It tells the surprising part of the case, not a summary of the report. No names of vendors, no list of techniques.

### 2. Who it affects, and what you will learn

```
2026-12-23 | Microsoft 365 | why deleting the phishing email is not enough
```

- **Affects** answers "is this mine?": a product, a type of company or a group of people. 60 characters at most. Never "organizations" alone.
- **Learn** goes after "You will learn". It begins with a small letter and with why, how, what, which, where or when, and it has no full stop. 70 characters at most. It is an idea that is still useful when this attack is forgotten.

### 3. The animation

The format is at the top of `tools/generate_films.py`, and `tools/films/2026-12d.film` has good examples. One file per day: `tools/films/<date>.film`, with the signals in the same file.

It has to be worth following. It tells **how the attack works**, step by step, and it is not four icons that move.

- 5 to 7 steps and 5 to 10 actors. The title is a short headline (about 27 characters, 45 at most) that makes sense without the case: "The link that would not die".
- Each step has one idea: one or two sentences, and things that really move: the email travels, the key is copied, the server changes its state.
- Show evidence with `$`, `!` and `=`: what the defender would see at that moment.
- One question in the middle, never on the last step. The wrong options are what a reasonable person would think. The reason after `||` teaches something.
- `~` is the clue that gives the attack away.
- 3 `signal` lines, or 2. Each one names what it looks like, where you see it, the rule that finds it and why. If no rule finds it, leave that field empty. Do not point to a rule that sees something else.
- 1 or 2 `blind` lines, and they are honest: what no rule of the case can see.
- 3 or 4 `first` lines, in the order in which you would do them, and 1 or 2 `never`.

### 3b. How it really works

This is the heart of the page, between the animation and the signals. The balance: the reader understands **why** the attack works, and does not get the whole file. A story without the mechanism looks like magic, and a list of everything is not read.

```
tricks Why the second factor said yes | Nothing was broken here. Every system did what it was built to do.
trick sms | A code works for whoever types it | (why it works, 60 words at most) | (the trace that it leaves)
```

- 3 tricks, or 2 if little has been published. Models: `2026-12-29` and `2026-11-25`.
- Each one explains **one mechanism**: what the system expects, what the attacker does with it, and why nobody stops him. Name the technique if it has a name. Do not summarize the step again: the animation has already told it.
- The trace is concrete: an event number, an operation, a file, a type of connection. If there is none, say so.
- If something comes from another victim or another report, or it is general knowledge and not a fact of the case, the text says it.
- Indicators, timelines, tables of events and long queries stay in the README on GitHub, and never on the page.
- With the tricks, keep **3 signals, 2 blind lines, 3 or 4 first lines and 1 or 2 never lines**. The page is about 700 words.

### 4. Words

If the case uses a term that a beginner does not know and it is not in `web_glossary.yml`, add it with one plain sentence. The same for a new ATT&CK technique.

### 5. The game of the week

One game per calendar week, Monday to Sunday. `check_web.py` says when it is due: **on Sunday**, with the best case of that week, and also if an earlier week has none. The best case is the one with a decision in which a good analyst could be wrong. If no case of the week has one, take the one with the best evidence.

`tools/games/README.md` explains the files. On top of that:

- The reader is the analyst on the night shift. There is a place, an hour, a colleague with a name and evidence to look at.
- Four scenes, and at least three different types of decision. Do not use the same mix as the last game.
- **The drawing style is new every time, and it comes from the story.** A ship on a nautical chart, a calendar made of primary shapes, an X-ray for a program that is altered inside. The styles that exist are the first line of each file in `tools/games/looks/`: read them all, and do not repeat any.
- **The letters, the page colours and the buttons never change.** It must be seen that it is the same blog. Only the drawings and the animation change.
- The first line of the look is a comment with the style and the reason for it.
- `real` says what is true and `made` says what is invented. Always both.

## How it is written

- English, short sentences, simple words. If a word is only known to specialists, explain it or change it.
- Tell what happens, with a subject that does something: "He switches off the antivirus", and not "defense evasion was performed".
- No emojis, no slogans, no "in today's threat landscape", no exclamation marks. A little humour is welcome; never at the expense of the victim.
- Nobody is stupid for falling into the trap.

## What is never done

- **Never invent.** Every fact of the hook, the lines and the animation is in the README of the case, with its source. What is not known is said.
- **Never present a rule as proven if it is not.** Its syntax has been checked. If it has not run on real data, the text cannot suggest that it has.
- **No XQL or XSIAM rules.** There is no tenant to test them.
- Do not say "every day" or give a number of cases unless it is true. The page counts them itself.
- Do not draw characters, logos or works that belong to somebody else.
- The character of the website is a **ghost in a blue hood with red eyes** (`#dv` and `#face` in the template, `dv()` in `film.js`). Do not draw devils, horns or angry faces. In the home page it appears only in the logo, in the window and in the drawing of the case.
- The website is called **Devil in the Logs**. The repository is `devil-in-the-logs` (until January 2027 it was `detection-diary`; the local folder, the STIX bundle and its identifiers keep the old name, so that nobody who uses the feeds gets duplicates).
- Do not change the name of the blog, the lettering, the page colours or the structure of the home page. Those are the author's decisions.
- Do not edit anything in `docs/` by hand: it is generated.

## Build and check

Run in this order, one command at a time, after `generate_site.py`:

```bash
python3 tools/generate_films.py          # stops if a script has a mistake
python3 tools/generate_web.py
python3 tools/generate_games.py          # needs node for the covers
python3 tools/generate_cards.py          # the picture of a shared link (needs Playwright; if it is missing, the page uses the general one)
python3 tools/generate_web.py            # again, so that the pages use the new pictures
python3 tools/check_web.py <date>        # must end with: WEB GATE OK
```

If Playwright is available, look at it too. It opens the case, and plays the game if there is one, at four sizes of window (a computer at three levels of zoom, and a phone), and it saves pictures. The whole animation has to fit in the window at each of them:

```bash
python3 tools/check_web.py <date> --browser [--docs path/to/a/copy/of/docs] [--out folder]
python3 tools/check_web.py <date> --files     # the files that the copy needs
```

Look at the pictures before you finish: text on top of text, a drawing that is cut on the phone, a style that looks like last week's.

If something of the website cannot be finished, publish the case anyway: the page works without these pieces. Say clearly what is missing, and complete it the next day before the new case. `check_web.py` lists the days that are behind.

## How people find a case

- Each case has its own page, `docs/attacks/<date>.html`, with its text inside. Google and the previews of LinkedIn or Slack read that page. The old addresses (`#<date>`) still work. To share a case, use the address of its page.
- The `title` of the README is what Google shows, so begin it with the names that people search for: the malware, the product, the CVE. The title of the animation is for people.
- `sitemap.xml` and `feed.xml` are built alone.
- `tools/web_tools.yml` says in which cases the page recommends linPersist. Add a case only when the attack really stays in a place that linPersist collects.
- All of `docs/attacks/`, `docs/cards/`, `docs/site.css`, `docs/site.js`, `docs/sitemap.xml` and `docs/feed.xml` go in the commit.

## How it reaches the internet

GitHub Pages publishes the folder `docs/` of the branch `web`. The daily work is done in `main`. A case is on the website only when `main` has been pushed to both branches:

```bash
git push origin main
git push origin main:web
```

Never force either of them. If the second one is rejected, `web` has changes that `main` does not have: bring them with `git fetch origin && git merge origin/web`, build again and push.

## The complete computers (special games)

A few cases have a computer that the reader can investigate: `tools/labs/pc/<date>.js`. **Do not make one in the daily task.** At most one each month, and only when the owner asks for it.

- `os.js` is the system, `os.css` its look and `base.js` what every office computer has. A new case only writes its own file: copy the most similar one. The first line is `// title|text of the button|one sentence`.
- Choose a case that somebody can solve on one Windows computer. Each computer needs a question that no other one has: a second folder with a space, a font that is not a font, a service with one wrong letter.
- Four or five questions, and then stop it. Each question has three steps (`how`), a sentence for people without the arrow (`free`), and an `arrow` that always shows the next click. The arrow never says which line of a list is the good one.
- Every normal thing that a reader can choose by mistake explains why it is normal (`no`).
- Everything that is a fact comes from the README of the case. The end says what is real and what is invented.
- The case also needs a cover in `tools/labs/covers/<date>.svg`. Then run `python3 tools/generate_labs.py` and `python3 tools/generate_web.py`, and play it to the end following only the arrow.
