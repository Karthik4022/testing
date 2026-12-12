"""Intentionally vulnerable demo application — LOCAL TESTING ONLY.

Serves a small shop-style site with *deliberate* weaknesses so the SENTINEL
engines can be demonstrated end-to-end against a target we own:

* missing / weak security headers, verbose Server header, framework disclosures
* reflections that the active security engine uses as canaries (SQL error
  signature, XSS reflection, open redirect, path traversal)
* an unprotected JSON API that leaks extra fields, no rate limiting
* broken links, unlabeled images, duplicate IDs, low-contrast text, skipped
  heading levels (accessibility + frontend findings)
* a mock "sandbox checkout" page so the payment engine has something real to
  detect (test-mode markers only, no gateway SDK is contacted)

Nothing here connects to a network, touches real money, or stores credentials.
Run:  python demo/demo_server.py --port 9000
Then scan http://127.0.0.1:9000/ with ALLOW_PRIVATE_TARGETS=true.
"""

from __future__ import annotations

import argparse
import html
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ORDERS = {
    1001: {"id": 1001, "customer": "demo@example.com", "total": 2499, "card_last4": "4242", "status": "paid"},
    1002: {"id": 1002, "customer": "buyer@example.com", "total": 899, "card_last4": "1881", "status": "pending"},
}

NAV = """
<nav class="nav">
  <a href="/">Home</a>
  <a href="/products">Products</a>
  <a href="/search?q=shoes">Search</a>
  <a href="/login">Login</a>
  <a href="/register">Register</a>
  <a href="/checkout">Checkout</a>
  <a href="/api/orders/1001">Order API</a>
  <a href="/broken-link">Returns</a>
</nav>
"""

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script>
</head>
<body>
<header><h1>Sentinel Demo Shop</h1>{nav}</header>
<main>{body}</main>
<footer>
  <p>Demo storefront &mdash; intentionally vulnerable software for authorized testing.</p>
  <img src="/static/logo.png" width="48" height="48">
  <img src="/static/missing-banner.png" width="300" height="80">
</footer>
</body>
</html>"""


def page(title: str, body: str) -> bytes:
    return PAGE.format(title=title, nav=NAV, body=body).encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoShop/1.4.2"
    sys_version = ""
    protocol_version = "HTTP/1.1"  # keep-alive so scans are not dominated by TCP setup

    # ------------------------------------------------------------------ responses
    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # Deliberately weak headers: no CSP, no HSTS, no XFO, no Referrer-Policy.
        self.send_header("X-Powered-By", "DemoShop 1.4.2 (Express-style disclosure)")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Set-Cookie", "session=demo-session-token; Path=/")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location: str, status: int = 302):
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ------------------------------------------------------------------ routing
    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_OPTIONS(self):  # noqa: N802
        self._send(204, b"", extra={"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            return self._send(200, page("Sentinel Demo Shop — Home", HOME_BODY))
        if path == "/products":
            return self._send(200, page("Products", PRODUCTS_BODY))
        if path == "/search":
            return self._send(200, page("Search", self._search_body(query.get("q", [""])[0])))
        if path == "/login":
            return self._send(200, page("Login", LOGIN_BODY))
        if path == "/register":
            return self._send(200, page("Create account", REGISTER_BODY))
        if path == "/checkout":
            return self._send(200, page("Checkout", CHECKOUT_BODY))
        if path == "/redirect":
            target = query.get("next", ["/"])[0]
            return self._redirect(target)  # open redirect by design
        if path.startswith("/files/"):
            name = path.split("/files/", 1)[1] or "readme.txt"
            # intentional path traversal demo: the name is echoed back verbatim
            if ".." in name:
                return self._send(400, f"Invalid path parameter: {name}".encode())
            return self._send(200, f"File contents for {html.escape(name)}\n".encode(), "text/plain; charset=utf-8")
        if path == "/api/orders":
            return self._send(200, json.dumps(list(ORDERS.values())).encode(), "application/json")
        if path.startswith("/api/orders/"):
            order_id = path.rsplit("/", 1)[-1]
            order = ORDERS.get(int(order_id)) if order_id.isdigit() else None
            if order:
                # over-exposes card last4 and customer email without auth
                return self._send(200, json.dumps(order).encode(), "application/json")
            return self._send(404, b'{"error":"order not found"}', "application/json")
        if path == "/api/session":
            return self._send(200, json.dumps({"debug": True, "env": "demo", "stack": "Error: debug trace enabled"}).encode(), "application/json")
        if path == "/static/style.css":
            return self._send(200, STYLE.encode(), "text/css; charset=utf-8")
        if path == "/static/app.js":
            return self._send(200, APP_JS.encode(), "application/javascript; charset=utf-8")
        if path == "/static/logo.png":
            # 1x1 transparent PNG
            import base64

            data = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
            return self._send(200, data, "image/png")
        if path == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /admin\nDisallow: /api/internal\n", "text/plain; charset=utf-8")
        if path == "/sitemap.xml":
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>http://127.0.0.1:{port}/</loc></url>"
                "<url><loc>http://127.0.0.1:{port}/products</loc></url>"
                "<url><loc>http://127.0.0.1:{port}/checkout</loc></url>"
                "</urlset>"
            ).format(port=self.server.server_address[1])
            return self._send(200, body.encode(), "application/xml")
        if path == "/slow":
            time.sleep(1.2)
            return self._send(200, b"slow response body", "text/plain")
        return self._send(404, page("Not found", "<p>The page you requested does not exist.</p><a href='/'>Home</a>"))

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        data = parse_qs(raw)
        path = urlparse(self.path).path
        if path == "/login":
            username = data.get("username", [""])[0]
            if username.lower() == "admin" and data.get("password", [""])[0] == "admin":
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", "authenticated=1; Path=/")
            else:
                self._send(200, page("Login failed", f"<p class='error'>Invalid credentials for {html.escape(username)}</p>"))
            return
        if path == "/search":
            q = data.get("q", [""])[0]
            return self._send(200, page("Search", self._search_body(q)))
        self._send(405, b"method not allowed", "text/plain")

    def _search_body(self, query: str) -> str:
        reflected = html.escape(query)
        injected = query  # deliberately unescaped into an "error" block below
        body = f"""
<h2>Search results for “{reflected}”</h2>
<form method="get" action="/search">
  <input type="text" name="q" placeholder="Search products">
  <button type="submit">Search</button>
</form>
<p class="muted">No exact matches. Showing related products.</p>
<section id="results"><article><h3>Running shoes</h3><a href="#">view</a></article></section>
<div class="debug-block">Debug echo: {injected}</div>
"""
        lower = query.lower()
        if "'" in query or '"' in query:
            body += "<pre>SQL syntax error near '\\'' at line 1: SELECT * FROM products WHERE name LIKE '%" + reflected + "%'</pre>"
        if ".." in query:
            body += "<pre>Warning: file_get_contents(./views/" + reflected + "): failed to open stream</pre>"
        if "<" in query:
            body += "<pre>Warning: unexpected markup encountered in " + reflected + "</pre>"
        if "http" in lower or "//" in query:
            body += "<pre>Redirect target parsed from query</pre>"
        return body


HOME_BODY = """
<h2>Welcome back</h2>
<h4>Skipped heading level on purpose</h4>
<p>Browse our catalog of demo products. This storefront is deliberately insecure.</p>
<div id="dup">duplicate id 1</div><div id="dup">duplicate id 2</div>
<img src="/static/logo.png" width="60" height="60">
<p style="color:#6b7280;background:#5b6472" class="low-contrast">Low contrast text block for accessibility testing.</p>
<ul>
  <li><a href="/products">All products</a></li>
  <li><a href="/search?q=shoes">Search shoes</a></li>
  <li><a href="/checkout">Checkout</a></li>
  <li><a href="/missing-page">Broken link (404)</a></li>
  <li><a href="/api/orders">Orders API (JSON)</a></li>
</ul>
<form action="/search" method="get">
  <label>Newsletter email <input type="text" name="q"></label>
  <button type="submit">Subscribe</button>
</form>
<div class="debug-block">debug: env=DEMO, build=local</div>
"""

PRODUCTS_BODY = """
<h2>Products</h2>
<div class="grid">
  <article><h3>Running shoes</h3><p>Lightweight trainers.</p><a href="#">Add to cart</a></article>
  <article><h3>Trail shoes</h3><p>Grippy soles.</p><a href="#">Add to cart</a></article>
  <article><h3>Socks</h3><p>Cotton blend.</p><a href="#">Add to cart</a></article>
</div>
<img src="/static/logo.png">
<button></button>
<form action="/checkout" method="post">
  <input type="text" name="coupon" placeholder="Coupon code">
  <input type="number" name="amount" value="2499">
  <button type="submit">Apply</button>
</form>
"""

LOGIN_BODY = """
<h2>Sign in</h2>
<form action="/login" method="post">
  <label for="username">Username</label>
  <input id="username" name="username" type="text" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" required>
  <button type="submit">Sign in</button>
</form>
<p class="muted">Demo credentials: admin / admin</p>
"""

REGISTER_BODY = """
<h2>Create an account</h2>
<form action="/register" method="post">
  <label for="reg-user">Username</label>
  <input id="reg-user" name="username" type="text" required>
  <label for="reg-email">Email</label>
  <input id="reg-email" name="email" type="email" required>
  <label for="reg-pass">Password</label>
  <input id="reg-pass" name="password" type="password" required>
  <button type="submit">Register</button>
</form>
"""

CHECKOUT_BODY = """
<h2>Checkout</h2>
<p class="muted">Sandbox storefront — test mode only.</p>
<form action="/checkout" method="post" id="checkout-form">
  <label for="email">Email</label><input id="email" name="email" type="email" required>
  <label for="amount">Order total (INR)</label><input id="amount" name="amount" type="number" value="2499">
  <label for="card">Card number (demo)</label><input id="card" name="card" inputmode="numeric" placeholder="4242 4242 4242 4242">
  <button type="submit">Pay now</button>
</form>
<div id="stripe-sandbox"></div>
<script src="https://js.stripe.com/v3/"></script>
<p class="tiny">Payment provider: Stripe (test mode configuration placeholder)</p>
"""

STYLE = """
body { font-family: system-ui, sans-serif; margin: 0; color: #1f2937; }
header { background: #111827; color: #fff; padding: 14px 22px; }
.nav a { color: #c7d2fe; margin-right: 14px; text-decoration: none; }
main { padding: 22px; max-width: 900px; }
.grid { display: grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 14px; }
.debug-block { background: #fef3c7; border: 1px dashed #b45309; padding: 10px; font-family: monospace; }
.low-contrast { padding: 12px; }
.error { color: #b91c1c; }
.muted { color: #6b7280; }
.hero-wide { width: 1400px; }
@media (max-width: 700px) { .grid { grid-template-columns: 1fr; } }
"""

APP_JS = """
document.addEventListener('DOMContentLoaded', () => {
  const button = document.querySelector('button');
  if (button) button.addEventListener('click', () => console.log('demo click'));
});
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Intentionally vulnerable demo shop (local only)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Demo vulnerable shop on http://{args.host}:{args.port}/  (Ctrl+C to stop)")
    print("Scan it with: ALLOW_PRIVATE_TARGETS=true  →  http://127.0.0.1:%d/" % args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
