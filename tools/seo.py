"""
What a search engine and a shared link need: title, description, address and picture of each page.
Used by generate_web.py, generate_games.py and generate_labs.py.
"""
from __future__ import annotations
import html, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SITE = "https://javierdaw.github.io/devil-in-the-logs/"
NAME = "Devil in the Logs"


def icon() -> str:
    """The icon of the browser tab, the same one on every page."""
    return re.search(r'<link rel="icon"[^\n]*?svg%3E">', (ROOT / "tools" / "web_template.html").read_text(encoding="utf-8"))[0]


def short(s: str, n: int = 300) -> str:
    s = re.sub(r"\s+", " ", s.replace("`", "")).strip()
    return s if len(s) <= n else s[:n].rsplit(" ", 1)[0].rstrip(",;:") + "…"


def picture(key: str) -> str:
    return f"{SITE}cards/{key}.png" if (DOCS / "cards" / f"{key}.png").is_file() else SITE + "preview.png"


def tags(path: str, title: str, desc: str, card: str, kind: str = "website", canonical: str = "") -> str:
    e = lambda s: html.escape(s, quote=True)
    url = SITE + path
    return "\n".join([
        f'<link rel="canonical" href="{SITE + canonical if canonical else url}">',
        f'<meta property="og:site_name" content="{NAME}">', f'<meta property="og:type" content="{kind}">',
        f'<meta property="og:title" content="{e(title)}">', f'<meta property="og:description" content="{e(short(desc))}">',
        f'<meta property="og:url" content="{url}">', f'<meta property="og:image" content="{picture(card)}">',
        '<meta property="og:image:width" content="1200">', '<meta property="og:image:height" content="627">',
        '<meta name="twitter:card" content="summary_large_image">'])


def dress(page: str, path: str, card: str, dek: str = "", canonical: str = "") -> str:
    """Add the icon and the tags to the page of a game. A better description replaces the general one."""
    title = html.unescape(re.search(r"<title>(.*?)</title>", page)[1])
    m = re.search(r'<meta name="description" content="([^"]*)"', page)
    desc = dek or (html.unescape(m[1]) if m else title)
    if m and dek:
        page = page.replace(m[0], f'<meta name="description" content="{html.escape(short(dek), quote=True)}"', 1)
    page = page.replace(f"<title>{re.search(r'<title>(.*?)</title>', page)[1]}</title>", f"<title>{html.escape(title, quote=False)} | {NAME}</title>", 1)
    return page.replace("<title>", icon() + "\n" + tags(path, title, desc, card, canonical=canonical) + "\n<title>", 1)
