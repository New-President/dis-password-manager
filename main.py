"""Flask pages for a password manager whose vault stays in the browser.

Vercel imports ``app`` from this module. Request handlers only render bundled
templates or read public assets; accounts, encryption, and backups are handled
by Web Crypto and browser storage, never by a server-side manager.
"""

import json
import os
from pathlib import Path
import sys

from flask import Flask, abort, redirect, render_template, request, send_from_directory


ROOT = Path(__file__).resolve().parent
PUBLIC = ROOT / "public"
PAGE_TEMPLATES = {
    "/": "index.html",
    "/login": "login.html",
    "/register": "register.html",
    "/dashboard": "dashboard.html",
    "/upload": "upload.html",
    "/profile": "profile.html",
    "/logout": "logout.html",
    "/404": "404.html",
}

# Keep Flask's local responses consistent with headers applied by Vercel's CDN.
with (ROOT / "vercel.json").open(encoding="utf-8") as config_file:
    SECURITY_HEADERS = json.load(config_file)["headers"][0]["headers"]

app = Flask(__name__, static_folder=None, template_folder=str(ROOT / "templates"))


@app.before_request
def clean_page_urls():
    """Preserve existing links while keeping the extensionless page URLs."""
    if request.method not in {"GET", "HEAD"}:
        return None
    target = request.path.rstrip("/") or "/"
    if target.endswith(".html"):
        target = target[:-5]
    if target == "/index":
        target = "/"
    if target in PAGE_TEMPLATES and target != request.path:
        query = request.query_string.decode("utf-8", errors="replace")
        return redirect(target + ("?" + query if query else ""), code=308)
    return None


@app.after_request
def response_headers(response):
    for header in SECURITY_HEADERS:
        response.headers[header["key"]] = header["value"]
    if response.mimetype == "text/html":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def home():
    return render_template(PAGE_TEMPLATES["/"])


@app.get("/<page>")
def page_view(page):
    path = "/" + page
    if path not in PAGE_TEMPLATES:
        abort(404)
    return render_template(PAGE_TEMPLATES[path]), 404 if path == "/404" else 200


@app.get("/js/<path:filename>")
def javascript(filename):
    # Vercel serves public/** from its CDN. These routes provide the same URLs
    # when running Flask locally or on another WSGI host.
    return send_from_directory(PUBLIC / "js", filename, mimetype="text/javascript")


@app.get("/css/<path:filename>")
def stylesheet(filename):
    return send_from_directory(PUBLIC / "css", filename, mimetype="text/css")


@app.get("/favicon.svg")
def favicon():
    return send_from_directory(PUBLIC, "favicon.svg", mimetype="image/svg+xml")


@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


if __name__ == "__main__":
    port = int(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("PORT", "3000"))
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
