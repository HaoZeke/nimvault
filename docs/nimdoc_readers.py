"""Use the manual's controls on Nim's generated reference pages."""

import os
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

DOCS = Path(__file__).resolve().parent
BUILD = DOCS / "build"
INDEX_THEME = """<label for="theme-select">Theme</label>
<select id="theme-select" onchange="setTheme(this.value)">
  <option value="auto">Match system</option>
  <option value="dark">Dark</option>
  <option value="light">Light</option>
</select>"""


def add_controls(page: Path, templates: Environment) -> None:
    def pathto(target: str, _resource: int) -> str:
        path = BUILD / target
        if not path.is_file():
            raise FileNotFoundError(path)
        return Path(os.path.relpath(path, page.parent)).as_posix()

    head = templates.get_template("partials/extra-head.html").render()
    controls = templates.get_template("partials/reader-controls.html").render(
        pathto=pathto
    )
    home = pathto("index.html", 1)
    footer = (
        '<footer class="nimvault-manual">'
        f'<a href="{home}">Nimvault manual</a>{controls}</footer>'
    )
    html = page.read_text(encoding="utf-8")
    # Nim's shared script sets the theme on every page, including the index.
    if page.name == "theindex.html" and 'id="theme-select"' not in html:
        title = '<h1 class="title">Index</h1>'
        if html.count(title) != 1:
            raise ValueError(f"Unexpected Nim index layout in {page}")
        html = html.replace(title, title + "\n" + INDEX_THEME)
    marker = '<div class="twelve-columns footer">'
    if html.count("</head>") != 1 or html.count(marker) != 1:
        raise ValueError(f"Unexpected Nim documentation layout in {page}")
    if head not in html and footer not in html:
        html = html.replace("</head>", head + "\n</head>")
        html = html.replace(marker, footer + "\n" + marker)
    for snippet in (head, footer, "/antics.js", "/sembr.js", 'class="sembr-toggle"'):
        if html.count(snippet) != 1:
            raise ValueError(f"Missing or duplicate reader controls in {page}")
    page.write_text(html, encoding="utf-8")


def main() -> None:
    templates = Environment(
        loader=FileSystemLoader(DOCS / "source" / "_templates"),
        autoescape=True,
        undefined=StrictUndefined,
    )
    api = BUILD / "apidoc"
    for entry in ("nimvault.html", "theindex.html"):
        if not (api / entry).is_file():
            raise FileNotFoundError(api / entry)
    pages = sorted(api.rglob("*.html"))
    for page in pages:
        add_controls(page, templates)
    print(f"Verified reader tools on {len(pages)} Nim API pages")


if __name__ == "__main__":
    main()
