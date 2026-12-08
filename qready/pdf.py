"""Convert the HTML report to PDF with a headless browser.

Uses Playwright to drive a Chromium-based browser. It tries, in order:
Playwright's own Chromium, then an installed Google Chrome, then Microsoft Edge
(present on every Windows 10/11 machine), so on most machines nothing extra
needs downloading beyond `pip install playwright`.
"""
from __future__ import annotations

import html
import os
import pathlib

INSTALL_HINT = ('PDF export needs Playwright: run  python -m pip install playwright  '
                '(and, if neither Chrome nor Edge is installed,  python -m playwright install chromium)')


class PdfUnavailable(RuntimeError):
    pass


SYSTEM_CHROMIUM = ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"]


def _launch(p):
    errors = []
    options = [{}, {"channel": "chrome"}, {"channel": "msedge"}]
    # Linux servers (e.g. Streamlit Community Cloud with `chromium` in packages.txt)
    options += [{"executable_path": x} for x in SYSTEM_CHROMIUM if os.path.exists(x)]
    for kwargs in options:
        try:
            return p.chromium.launch(**kwargs)
        except Exception as exc:  # noqa: BLE001 - try the next browser
            name = kwargs.get("channel") or kwargs.get("executable_path") or "playwright-chromium"
            errors.append(f"{name}: {str(exc).splitlines()[0]}")
    raise PdfUnavailable("No Chromium-based browser found. " + INSTALL_HINT + "\n" + "\n".join(errors))


def html_to_pdf(html_path: str, pdf_path: str, footer_text: str = "") -> str:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise PdfUnavailable(INSTALL_HINT) from exc

    url = pathlib.Path(html_path).resolve().as_uri()
    footer = (
        '<div style="font-size:8px;color:#666;width:100%;padding:0 12mm;'
        'font-family:Segoe UI,Helvetica,Arial,sans-serif;display:flex;justify-content:space-between">'
        f'<span>{html.escape(footer_text)}</span>'
        '<span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>'
    )
    with sync_playwright() as p:
        browser = _launch(p)
        try:
            page = browser.new_page(color_scheme="light")
            page.goto(url, wait_until="load")
            page.emulate_media(media="print", color_scheme="light")
            page.pdf(
                path=pdf_path,
                format="A4",
                landscape=True,
                print_background=True,
                display_header_footer=True,
                header_template="<div></div>",
                footer_template=footer,
                margin={"top": "12mm", "bottom": "14mm", "left": "10mm", "right": "10mm"},
            )
        finally:
            browser.close()
    return pdf_path
