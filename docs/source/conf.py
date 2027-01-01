# -- Project information -----------------------------------------------------
project = "nimvault"
copyright = "2025-2026, Rohit Goswami"
author = "Rohit Goswami"
html_logo = "../../branding/logo/nimvault.svg"
html_favicon = "../../branding/favicon-32.png"

# -- General configuration ---------------------------------------------------
extensions = [
    "sphinx_sitemap",
]

templates_path = ["_templates"]
exclude_patterns = [".well-known"]

# -- Options for HTML output -------------------------------------------------
html_theme = "shibuya"
html_static_path = ["_static"]

html_context = {
    "source_type": "github",
    "source_user": "HaoZeke",
    "source_repo": "nimvault",
    "source_version": "main",
    "source_docs_path": "/docs/orgmode/",
}

html_theme_options = {
    "github_url": "https://github.com/HaoZeke/nimvault",
    "accent_color": "teal",
    "dark_code": True,
    "globaltoc_expand_depth": 1,
    "nav_links": [
        {
            "title": "Nim API Docs",
            "url": "apidoc/nimvault",
            "external": True,
        },
    ],
}

html_sidebars = {
    "**": [
        "sidebars/localtoc.html",
        "sidebars/repo-stats.html",
        "sidebars/edit-this-page.html",
    ],
}

html_baseurl = "https://nimvault.rgoswami.me/"

# -- Discoverability and SEO -------------------------------------------------
sitemap_url_scheme = "{link}"
html_extra_path = ["robots.txt", "llms.txt", "llms-full.txt"]


def _link_org_chapter(app, pagename, templatename, context, doctree):
    """Point the edit link at the chapter, omitting generated reference pages."""
    from pathlib import Path

    chapter = Path(app.srcdir).parent / "orgmode" / f"{pagename}.org"
    if context.get("page_source_suffix"):
        context["page_source_suffix"] = ".org" if chapter.is_file() else None


def _publish_well_known(app, exception):
    """Copy .well-known discovery assets and .nojekyll into the HTML output."""
    if exception is not None or app.builder.name not in ("html", "dirhtml"):
        return
    import shutil
    from pathlib import Path as _Path

    src_dir = _Path(app.confdir) / ".well-known"
    out_dir = _Path(app.outdir)
    if src_dir.is_dir():
        shutil.copytree(src_dir, out_dir / ".well-known", dirs_exist_ok=True)
    (out_dir / ".nojekyll").touch()


def setup(app):
    app.connect("html-page-context", _link_org_chapter)
    app.connect("build-finished", _publish_well_known)
