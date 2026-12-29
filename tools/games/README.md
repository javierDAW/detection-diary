# How to make a playable case

A game is one file, `<date>.js`, with a call to `play({...})`. Everything else is shared: `engine.js` (how it works), `engine.css` (how it looks) and `art.js` (the drawing kit).

1. Copy the game that looks most like yours. `2026-06-19.js` uses a slider, `2026-07-11.js` a map, `2026-05-14.js` a list to put in order and `2026-05-19.js` a list of actions.
2. Change the story. Four scenes are enough. Each one has a drawing, one or two paragraphs, a piece of evidence and one decision.
3. Run `python3 tools/generate_films.py && python3 tools/generate_web.py && python3 tools/generate_games.py`. The covers need [Node.js](https://nodejs.org).
4. Open `docs/play/<date>.html` through a local server (`python3 -m http.server -d docs`), and play it badly on purpose.

The newest game becomes the case of the week on the home page. The others go to the gallery.

## The fields

| Field | What it is |
|---|---|
| `title`, `dek`, `alt` | The title, the line below it, and the description of the cover for people who cannot see it |
| `who` | The person that the reader plays, for the last drawing |
| `scenes` | `when`, `h`, `p`, `body`, `hint` (for beginners), `nice` (ends the sentence "You ..."), `task` and `next` (the text of the button) |
| `truth` | What you saw, what it was, and the rule that sees it, such as `'sigma/02'` |
| `rule`, `ruleP` | The rule that is shown whole, and why that one |
| `keep` | Three sentences to take away |
| `real`, `made` | What is true and what has been invented. Always both |

## The drawings

The letters, the colours of the page and the buttons are always the same: it is one blog. What changes in each case is the way of drawing, and it has to come from the story. The ship is a nautical chart, the calendar is made of primary shapes, and the log is a medieval manuscript.

Each case has a file in `looks/<date>.js` that calls `look('<date>',{...})`:

| Field | What it is |
|---|---|
| `t` | The colours of the drawings: background, ink, accent. The animation of the case is repainted with them |
| `P` | How one object is printed: flat, in lines, in pixels, stitched, in mosaic. The people and the computers of the animation use it |
| `S` | How a whole scene is printed, with its background |
| `cover` | A square of 600 x 600. The home page uses the same one |
| `art` | One scene of 1200 x 420 for each scene of the story (not for `fix`, which draws its doors alone). On a phone only the middle 650 can be seen |
| `who` | The shape of the attacker: `hood`, `hat`, `mask`, `crow`, `ghost`, `eye`, `bug`, `hand` or `fox` |

`looks.js` has some fifty objects (`at('laptop',600,380,1.4)`) and the printers. `glyphs.js` has the outlines of the letters that appear inside the drawings. Before you choose a style, look at the home page: do not repeat one of the last ones.

## The decisions

| Type | What the reader does |
|---|---|
| `pick` | Chooses one of three answers. Each one has its own reply |
| `tap` | Finds the line that does not fit |
| `map` | Finds the place on a drawing |
| `order` | Puts the steps in order |
| `scrub` | Moves a slider and stops at the right moment |
| `fix` | Chooses what to do. Each action closes a door |

`film(2,4)` plays steps 2 to 4 of the animation of the case.

## Three rules of the house

- The facts come from the README of the case. What is invented is said in `made`.
- A wrong answer teaches something. If its reply is only "no", write it again.
- Nobody is stupid for falling into the trap.

The generator checks that each rule and each step of the film exists. It does not check whether the story is true.

## The challenge at the end (only some games)

`dodge/<date>.js` calls `dodgeCase({...})`: the reader changes the attack until the alarm is quiet. `dodge/<date>.yml` is the detection
block of the rule as it was before its hole was corrected; the rule of today is read from the case. Both run in the page with
`tools/labs/sigma.js`, so no result is written by hand. Use it only when the rule has a real hole and the lesson is new. It is not for
the daily case. `tools/labs/` has the computer to investigate (at most one each month) and is built with `tools/generate_labs.py`.
