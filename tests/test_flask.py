"""Flask hosting checks; password storage itself is covered by the JS tests."""

import builtins
import io
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from main import app


ROOT = Path(__file__).resolve().parents[1]
VERCEL_CONFIG = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
SECURITY_HEADERS = {
    header["key"]: header["value"]
    for rule in VERCEL_CONFIG.get("headers", [])
    for header in rule["headers"]
}
PAGE_STATUSES = {
    "/": 200,
    "/login": 200,
    "/register": 200,
    "/dashboard": 200,
    "/upload": 200,
    "/profile": 200,
    "/logout": 200,
    "/404": 404,
}


class FlaskHostingTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def assert_security_headers(self, response):
        self.assertTrue(SECURITY_HEADERS, "Deployment must configure security headers")
        for name, expected in SECURITY_HEADERS.items():
            with self.subTest(header=name):
                self.assertEqual(response.headers.get(name), expected)

    def assert_stateless(self, response):
        self.assertEqual(response.headers.getlist("Set-Cookie"), [])

    def test_pages_render_html_without_server_sessions(self):
        for route, expected_status in PAGE_STATUSES.items():
            with self.subTest(route=route):
                response = self.client.get(route)
                self.assertEqual(response.status_code, expected_status)
                self.assertEqual(response.mimetype, "text/html")
                html = response.get_data(as_text=True)
                self.assertIn("<html", html.lower())
                self.assertNotRegex(html, r'<input\b[^>]*\bname\s*=')
                self.assertNotRegex(html, r'\son\w+\s*=')
                self.assertNotRegex(html, r'<script\b(?![^>]*\bsrc=)')
                self.assert_security_headers(response)
                self.assert_stateless(response)

    def test_head_returns_headers_and_no_document_body(self):
        for route, expected_status in PAGE_STATUSES.items():
            with self.subTest(route=route):
                response = self.client.head(route)
                self.assertEqual(response.status_code, expected_status)
                self.assertEqual(response.get_data(), b"")
                self.assertEqual(response.mimetype, "text/html")
                self.assert_security_headers(response)
                self.assert_stateless(response)

    def test_referenced_assets_have_correct_mime_types(self):
        asset_urls = set()
        for route in PAGE_STATUSES:
            html = self.client.get(route).get_data(as_text=True)
            for value in re.findall(r'(?:href|src)="(/[^"]*)"', html):
                asset_path = urlsplit(value).path
                if Path(asset_path).suffix:
                    asset_urls.add(asset_path)
        self.assertIn("/js/pages/login.js", asset_urls)
        self.assertIn("/css/common.css", asset_urls)
        self.assertIn("/favicon.svg", asset_urls)
        # ES module dependencies are fetched by the browser rather than HTML.
        asset_urls.update({"/js/vault.js", "/js/ui.js"})
        mime_types = {
            ".js": {"text/javascript", "application/javascript"},
            ".css": {"text/css"},
            ".svg": {"image/svg+xml"},
        }
        for asset in sorted(asset_urls):
            with self.subTest(asset=asset):
                response = self.client.get(asset)
                self.assertEqual(response.status_code, 200)
                self.assertIn(response.mimetype, mime_types[Path(asset).suffix])
                self.assertTrue(response.get_data())
                self.assert_security_headers(response)
                self.assert_stateless(response)
                response.close()
                head_response = self.client.head(asset)
                self.assertEqual(head_response.status_code, 200)
                self.assertEqual(head_response.get_data(), b"")
                head_response.close()

    def test_known_page_aliases_redirect_and_preserve_query_strings(self):
        aliases = {
            "/index.html": "/",
            "/index.html?x=1": "/?x=1",
            "/login.html?x=1&y=two%20words": "/login?x=1&y=two%20words",
            "/dashboard/": "/dashboard",
            "/dashboard/?x=1": "/dashboard?x=1",
            "/profile.html": "/profile",
            "/upload/": "/upload",
        }
        for alias, destination in aliases.items():
            with self.subTest(alias=alias):
                response = self.client.get(alias, follow_redirects=False)
                self.assertEqual(response.status_code, 308)
                self.assertEqual(response.headers["Location"], destination)
                self.assert_security_headers(response)
                self.assert_stateless(response)

    def test_unknown_paths_and_archived_data_are_not_accessible(self):
        forbidden_paths = [
            "/missing",
            "/missing.html",
            "/missing/",
            "/legacy/main.py",
            "/legacy/key.key",
            "/legacy/users.csv",
            "/legacy/passwords/test_passwords.json",
            "/main.py",
            "/key.key",
            "/users.csv",
            "/requirements.txt",
            "/vercel.json",
            "/templates/login.html",
            "/public/index.html",
            "/js/../../legacy/key.key",
            "/css/../../legacy/users.csv",
            "/js/%2e%2e/%2e%2e/legacy/key.key",
            "/js/..%5c..%5clegacy%5ckey.key",
        ]
        for route in forbidden_paths:
            with self.subTest(route=route):
                response = self.client.get(route, follow_redirects=False)
                self.assertEqual(response.status_code, 404)
                self.assertIn("page not found", response.get_data(as_text=True).lower())
                self.assert_security_headers(response)
                self.assert_stateless(response)

    def test_credential_posts_are_rejected_instead_of_creating_server_state(self):
        for route in ["/", "/login", "/register", "/dashboard", "/upload", "/profile"]:
            with self.subTest(route=route):
                response = self.client.post(
                    route,
                    data={"username": "test-user", "password": "test-secret"},
                )
                self.assertEqual(response.status_code, 405)
                self.assert_security_headers(response)
                self.assert_stateless(response)
                self.assertNotIn("test-secret", response.get_data(as_text=True))

    def test_vercel_runs_flask_instead_of_serving_a_static_html_output(self):
        self.assertEqual(VERCEL_CONFIG.get("framework"), "flask")
        for key in ["outputDirectory", "buildCommand", "installCommand"]:
            with self.subTest(key=key):
                self.assertNotIn(key, VERCEL_CONFIG)
        self.assertEqual(list((ROOT / "public").rglob("*.html")), [])
        self.assertTrue((ROOT / "templates" / "index.html").is_file())
        self.assertTrue((ROOT / "templates" / "login.html").is_file())
        exclusions = {
            line.strip().rstrip("/")
            for line in (ROOT / ".vercelignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        self.assertIn("legacy", exclusions)
        self.assertNotIn("templates", exclusions)

    def test_requests_do_not_write_application_files(self):
        original_open = builtins.open
        original_io_open = io.open
        original_os_open = os.open

        def guard_open(original):
            def read_only(file, mode="r", *args, **kwargs):
                if any(character in mode for character in "wax+"):
                    raise AssertionError(f"Request attempted to write a file: {file}")
                return original(file, mode, *args, **kwargs)
            return read_only

        def read_only_os_open(path, flags, *args, **kwargs):
            write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            if flags & write_flags:
                raise AssertionError(f"Request attempted to write a file: {path}")
            return original_os_open(path, flags, *args, **kwargs)

        with (
            patch("builtins.open", side_effect=guard_open(original_open)),
            patch("io.open", side_effect=guard_open(original_io_open)),
            patch("os.open", side_effect=read_only_os_open),
            patch("os.mkdir", side_effect=AssertionError("Request attempted mkdir")),
            patch("os.makedirs", side_effect=AssertionError("Request attempted makedirs")),
        ):
            for route, expected_status in PAGE_STATUSES.items():
                with self.subTest(route=route):
                    response = self.client.get(route)
                    self.assertEqual(response.status_code, expected_status)
                    response.get_data()
                    response.close()
            for route in ["/js/vault.js", "/css/common.css", "/favicon.svg", "/missing"]:
                with self.subTest(route=route):
                    response = self.client.get(route)
                    self.assertEqual(response.status_code, 404 if route == "/missing" else 200)
                    response.get_data()
                    response.close()
            self.assertEqual(self.client.post("/login", data={"password": "secret"}).status_code, 405)
            self.assertEqual(self.client.post("/upload", data={"file": "not saved"}).status_code, 405)


if __name__ == "__main__":
    unittest.main()
