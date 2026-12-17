#!/usr/bin/env python3
"""Palimpsest Retail -- Build Seven: Identity Overhaul. Flask app, flags
substituted in from the environment at startup via
flags/generate_flags.py (copied in alongside this file by the
Dockerfile). Backed by a small SQLite database seeded at startup.

Cumulative design note: flags 1-2 are an UNDOCUMENTED refresher of ALL
SIXTEEN of Builds One through Six's bug classes (info disclosure,
IDOR, SQL injection, path traversal, stored XSS, CSRF, clickjacking,
file upload, CORS misconfiguration, business logic flaws, SSRF, XXE,
command injection, insecure deserialization, SSTI, Python-native
prototype pollution) -- same bug classes, new "identity overhaul"
context, never mentioned in this box's own README/STORY, compressed
down to just TWO flags by reusing Build Six's exact chain shapes and
folding Build Six's own three "new" categories (insecure
deserialization, SSTI, prototype pollution -- each a standalone flag
in Build Six) into those same two flags as either an alternate,
independently exploitable route landing on the exact same flag
value, or a required extra hop:

  Flag 1 = info disclosure (an archived identity-overhaul migration
           note) -> IDOR (unauthenticated /api/account/<id>) -> a
           blanket reflected-Origin, credentials-true CORS
           misconfiguration on that same response -> SSRF (the only
           way to actually reach flag 1's value: a "verify this
           webhook" feature with no scheme/host allowlist, pointed at
           an internal-only control-plane). That's the PRIMARY route
           (four bug classes, same shape Build Six used for its own
           flag 1). A completely independent SECOND route lands on
           the exact same flag 1 value: insecure deserialization, by
           handing an unrestricted pickle.loads() in a "restore my
           saved identity profile" feature a crafted object whose
           __reduce__ cats the same secret straight off disk. Five
           bug classes total, one flag.

  Flag 2 = SQL injection (platform export search, UNION leak of a
           stored file path) chained into path traversal (the same
           unrestricted download endpoint) pointed at a disguised,
           non-catalog file that only exists because of file upload
           (a seller image-upload endpoint that only ever checks the
           attacker-controlled claimed Content-Type) -- three bug
           classes, one route, landing on flag 2. FOUR independent
           alternate routes land on that exact same flag 2 value:
           (a) XXE -- the bulk catalog-sync importer still resolves a
           local-file external entity; (b) OS command injection --
           the supplier connectivity "ping" diagnostic still shells
           out to an unsanitized host string; (c) SSTI -- a "preview
           this seller email template" tool still renders attacker
           text through an unsandboxed render_template_string(); (d)
           a Python-native prototype-pollution analogue -- an
           "account preferences" recursive merge still has an
           unguarded "__proto__" escape hatch into a SHARED mutable
           defaults object another account's admin check falls back
           to. A FIFTH alternate route chains FOUR more classes
           together on its own: a business-logic flaw (platform
           "credits" trusted straight from the client, including
           negative quantities) that must first make a seller's
           credit balance non-negative before a CSRF-able, frameable
           (clickjacking-vulnerable) "verify seller" admin action
           will flip that seller to verified, which is itself the
           prerequisite for a stored-XSS payload in a product review
           to even have anything worth exfiltrating via the
           admin-review bot. Eleven bug classes total, one flag.

Flags 3-6 are THIS tier's own new, documented content -- a unified
"Identity Overhaul" SSO layer bolted on top of everything above:

  Flag 3 = JWT: a hand-rolled identity-token verifier that honors
           whatever `alg` a presented token's own header claims,
           including "none" -- a forged, unsigned admin-role token is
           accepted outright.

  Flag 4 = OAuth authentication flaw + HTTP Host header attack,
           deliberately built as ONE combined bug: the "Login with
           SupplierID" OAuth-style authorization endpoint's only
           `redirect_uri` validation is "does its host match this
           request's OWN Host header" -- meant to look like a
           same-origin allowlist, but the Host header is attacker-
           controlled, so any attacker-chosen redirect_uri can be
           made to pass simply by sending a matching Host header
           alongside it. A second, independent OAuth flaw compounds
           it: the authorization code handed back is never bound to
           the client/redirect_uri that requested it, so whoever
           holds a code can redeem it for a full identity token for
           whatever account that code names -- including the
           platform's own operator-linked supplier account.

  Flag 5 = HTTP request smuggling: a genuine CL.TE desync between an
           nginx front end (which does not recognize a deliberately
           misspelled "Transfer_Encoding" header -- underscore instead
           of hyphen -- as the real Transfer-Encoding header at all,
           so it frames the request by Content-Length) and a small
           custom backend socket server (which tolerantly folds
           underscores to hyphens in header names, so it *does*
           recognize that same header as chunked encoding). The
           desync smuggles a second, hidden "GET /admin-internal/
           promote" request past an nginx-enforced, path-based access
           control that would otherwise return 403 for that path
           directly; the backend trusts nginx's ACL completely and
           performs no auth check of its own, so the smuggled request
           flips a persistent server-side flag, read back moments
           later through an entirely ordinary, nginx-ALLOWED status
           endpoint.

  Flag 6 = Race condition: a "redeem loyalty coupon" endpoint with a
           classic TOCTOU gap -- it reads whether a shared coupon
           code has already been redeemed, does unrelated work, and
           only writes "redeemed" back afterwards, with no locking or
           atomic check-and-set in between. Firing many concurrent
           redemptions lets every one of them observe "not yet
           redeemed" before any of them commits, stacking loyalty
           points far past what a single legitimate redemption could
           ever grant and unlocking a points-gated endpoint.

Flags 7-10 are the SSH foothold and privesc, same shape as every
other box."""
import base64
import hashlib
import hmac
import json
import os
import pickle
import secrets
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
import urllib.request

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    render_template_string,
    request,
    send_from_directory,
)
from lxml import etree

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


ARCHIVE_ROOT = Path("/srv/archive").resolve()
UPLOAD_ROOT = Path("/app/static/uploads").resolve()
DATA_ROOT = Path("/app/data")
OVERHAUL_DIR = DATA_ROOT / ".overhaul"
DB_PATH = "/app/data/palimpsest.db"

# Fixed per-deployment (same convention every tier has used) -- leaked
# via the info-disclosure -> IDOR refresher chain (flag 1's setup).
ADMIN_TOKEN = "identity-overhaul-admin-review-9f12"
SVC_PASSWORD = os.environ.get("SVC_PASSWORD", "changeme")
# The internal platform control-plane's auth token -- also leaked via
# the flag 1 IDOR response. The SSRF that is flag 1's primary route's
# own last hop uses it.
INTERNAL_TOKEN = "platform-ctrl-plane-identity-bf04"
INTERNAL_HOST, INTERNAL_PORT = "127.0.0.1", 8600

# -- Identity Overhaul's own hand-rolled JWT secret (flag 3's HS256
# -- branch; irrelevant to the alg=none forgery, which needs no key
# -- at all) -----------------------------------------------------------
JWT_SECRET = "id-overhaul-sso-signing-key-7a2f"

app = Flask(__name__)

_bot_result = {"value": None}

REAL_IMAGE_MAGIC = (
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
)

# --- Python-native "prototype pollution": a shared, mutable defaults
# --- object that per-account preference lookups fall back to. One of
# --- flag 2's alternate routes (see account_preferences()/
# --- account_dashboard() below). -----------------------------------------
_DEFAULT_PREFS = {"theme": "light", "newsletter": False, "is_admin": False}
_user_prefs = {}


def _get_prefs(user_id):
    # BUG: on first touch for a given account, this stores a reference
    # to the SHARED _DEFAULT_PREFS object itself as "this account's"
    # preferences, instead of a fresh per-account copy. Any recursive
    # merge performed against what looks like "my own" settings is
    # therefore actually mutating the one object every other
    # never-yet-touched account also inherits from -- the Python-
    # native analogue of polluting a JS prototype.
    return _user_prefs.setdefault(user_id, _DEFAULT_PREFS)


def _merge(base, update):
    for k, v in (update or {}).items():
        if k == "__proto__" and isinstance(v, dict):
            # BUG: an explicit, unguarded escape hatch straight into
            # the shared global defaults object, regardless of which
            # account_id the request nominally claims to be updating.
            _merge(_DEFAULT_PREFS, v)
            continue
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v


# --- Identity Overhaul's hand-rolled JWT (flag 3) -------------------------
# Deliberately NOT using a hardened library's safe defaults -- this is
# a from-scratch "because the old session cookies felt dated"
# implementation that trusts whatever `alg` a presented token's own
# header claims, including "none".
def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def make_identity_jwt(role="customer", **claims) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"role": role, **claims}
    h = _b64url_encode(json.dumps(header).encode())
    p = _b64url_encode(json.dumps(payload).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    s = _b64url_encode(sig)
    return f"{h}.{p}.{s}"


def decode_identity_jwt(token):
    if not token:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
    except Exception:  # noqa: BLE001
        return None
    alg = str(header.get("alg", "")).lower()
    # BUG (flag 3): "none" is accepted outright, no signature check
    # performed at all, as long as the token's OWN header says alg is
    # "none" -- the classic JWT "none"-algorithm forgery. Any
    # attacker-built payload is trusted verbatim.
    if alg == "none":
        return payload
    if alg != "hs256":
        return None
    signing_input = f"{h_b64}.{p_b64}".encode()
    expected_sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    try:
        got_sig = _b64url_decode(s_b64) if s_b64 else b""
    except Exception:  # noqa: BLE001
        return None
    if not hmac.compare_digest(expected_sig, got_sig):
        return None
    return payload


# --- OAuth-style "Login with SupplierID" SSO (flag 4) ---------------------
# In-memory authorization-code store. Codes are single-use and expire
# the instant they're redeemed, but (BUG #2) nothing about redemption
# ever checks that the caller redeeming a code is the same client/
# browser session that the authorize step was issued to.
_oauth_codes = {}


@app.route("/oauth/authorize")
def oauth_authorize():
    supplier_id = request.args.get("supplier_id", type=int)
    redirect_uri = request.args.get("redirect_uri", "")
    state = request.args.get("state", "")
    if not supplier_id or not redirect_uri:
        return {"ok": False, "error": "supplier_id and redirect_uri required"}, 400
    # BUG #1 (flag 4, Host header + OAuth combined): the ONLY
    # "allowlist" check performed on redirect_uri is that its host
    # matches the CURRENT request's own Host header -- intended to
    # mean "only redirect back to this same deployment", but the Host
    # header is attacker-controlled on every request, so an attacker
    # can make ANY redirect_uri pass simply by sending a Host header
    # that matches it.
    allowed_host = request.headers.get("Host", "")
    try:
        redirect_host = urlparse(redirect_uri).netloc
    except Exception:  # noqa: BLE001
        redirect_host = ""
    if not redirect_host or redirect_host != allowed_host:
        return {"ok": False, "error": "redirect_uri host not allowlisted for this deployment"}, 400
    code = secrets.token_hex(16)
    _oauth_codes[code] = {"supplier_id": supplier_id}
    sep = "&" if "?" in redirect_uri else "?"
    return redirect(f"{redirect_uri}{sep}code={code}&state={state}")


@app.route("/oauth/token", methods=["POST"])
def oauth_token():
    payload = request.get_json(silent=True) or request.form
    code = (payload.get("code") or "").strip()
    entry = _oauth_codes.pop(code, None)
    if not entry:
        return {"ok": False, "error": "invalid or already-used code"}, 400
    # BUG #2 (flag 4): no client_secret, no redirect_uri re-check, no
    # binding to whatever session/client initiated the authorize step
    # at all -- whoever presents a valid code gets a full identity
    # token for the supplier_id that code names, including the
    # platform's own operator-linked supplier account (id 1).
    token = make_identity_jwt(role="supplier", supplier_id=entry["supplier_id"])
    return {"ok": True, "access_token": token, "supplier_id": entry["supplier_id"]}


@app.route("/oauth/supplier-portal")
def oauth_supplier_portal():
    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    claims = decode_identity_jwt(token)
    if not claims or claims.get("role") != "supplier" or claims.get("supplier_id") != 1:
        abort(403)
    return {"ok": True, "supplier_id": 1, "flag": flag(4)}


# --- Identity admin panel (flag 3) ----------------------------------------
@app.route("/identity/login", methods=["POST"])
def identity_login():
    # A "real" login path -- issues a correctly-signed, role=customer
    # token. Present only for narrative completeness; the actual bug
    # (flag 3) never needs this at all.
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "guest")
    token = make_identity_jwt(role="customer", username=username)
    return {"ok": True, "identity_token": token}


@app.route("/identity/admin/panel")
def identity_admin_panel():
    token = request.cookies.get("identity_token", "")
    claims = decode_identity_jwt(token)
    if not claims or claims.get("role") != "admin":
        abort(403)
    return {"ok": True, "flag": flag(3)}


# --- Internal-only "platform control-plane" ----------------------------
# Bound to loopback only, on a port never published by the Dockerfile
# (only 5000/8080/22 are EXPOSEd) -- reachable from inside this
# container's network namespace (i.e. from the Flask app itself, or
# over SSH once you have a foothold) but never directly from outside
# it. That's the SSRF target for flag 1's primary-route last hop.
class _InternalHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401 -- silence
        return

    def do_GET(self):
        if self.path.startswith("/internal/platform-status"):
            from urllib.parse import urlparse as _urlparse, parse_qs

            qs = parse_qs(_urlparse(self.path).query)
            auth = (qs.get("auth") or [""])[0]
            if auth == INTERNAL_TOKEN:
                status = 200
                body = {
                    "status": "ok",
                    "note": "internal platform control-plane -- not externally routable",
                    "flag": flag(1),
                }
            else:
                status = 403
                body = {"status": "forbidden"}
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()


def _run_internal_server():
    server = ThreadingHTTPServer((INTERNAL_HOST, INTERNAL_PORT), _InternalHandler)
    server.serve_forever()


threading.Thread(target=_run_internal_server, daemon=True).start()


def init_db():
    import sqlite3

    Path("/app/data").mkdir(parents=True, exist_ok=True)
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS sellers;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        DROP TABLE IF EXISTS platform_exports;
        DROP TABLE IF EXISTS loyalty;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, notes TEXT, email TEXT);
        CREATE TABLE sellers (id INTEGER PRIMARY KEY, name TEXT, verified INTEGER, platform_credits INTEGER, payout_account TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT, seller_id INTEGER);
        CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, body TEXT);
        CREATE TABLE platform_exports (id INTEGER PRIMARY KEY, label TEXT, path TEXT);
        CREATE TABLE loyalty (user_id INTEGER PRIMARY KEY, points INTEGER, coupon_used INTEGER);
        """
    )
    conn.execute(
        "INSERT INTO users VALUES (1, 'shopper88', 'Just a normal marketplace customer account.', 'shopper88@example.com')"
    )
    conn.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        (
            2,
            "platform-ops",
            (
                "Internal account, not a real customer. "
                f"admin_token={ADMIN_TOKEN}. "
                f"internal_platform_token={INTERNAL_TOKEN} (control-plane on "
                f"{INTERNAL_HOST}:{INTERNAL_PORT}, loopback-only -- ask the webhook "
                "verifier nicely). "
                f"SSH ops account: sync_svc / {SVC_PASSWORD}."
            ),
            "ops@palimpsest.example",
        ),
    )
    conn.execute(
        "INSERT INTO sellers VALUES (1, 'Driftwood Supplier Co.', 0, -1, 'acct-driftwood-supplier-2210')"
    )
    conn.execute("INSERT INTO products VALUES (1, 'Driftwood Desk Lamp v7', '29.00', 1)")
    conn.execute("INSERT INTO products VALUES (2, 'Palimpsest Tote Bag v7', '15.00', 1)")
    conn.execute("INSERT INTO products VALUES (3, 'Palimpsest Overhaul Partner Badge', '499.00', 1)")
    conn.execute(
        "INSERT INTO platform_exports VALUES (701, 'Q1 identity-overhaul legacy icon export (internal)', "
        "'/app/static/uploads/seller_1_legacy-catalog-icon.png.xml')"
    )
    conn.execute("INSERT INTO loyalty VALUES (1, 0, 0)")
    conn.commit()
    conn.close()


init_db()
_loyalty_lock_free = threading.Lock()  # intentionally UNUSED by the redeem route itself (flag 6's bug)

# --- Pre-seeded disguised upload: the file-upload refresher's "proof"
# --- that also doubles as flag 2's primary path-traversal target ------
OVERHAUL_DIR.mkdir(parents=True, exist_ok=True)
(UPLOAD_ROOT / "seller_1_legacy-catalog-icon.png.xml").write_text(
    "<!-- legacy supplier catalog icon cache (disguised, never actually an image) -->\n"
    f"<!-- identity-overhaul-upload-integrity-check: disguised file accepted verbatim, flag: {flag(2)} -->\n"
)

# --- XXE / command-injection / SSTI targets: three more independent
# --- routes to flag 2's exact same value --------------------------------
(OVERHAUL_DIR / "legacy_secrets.txt").write_text(
    f"Legacy supplier integration secrets cache -- not meant to be read directly.\nFlag: {flag(2)}\n"
)
(OVERHAUL_DIR / "cmdinj_secret.txt").write_text(f"{flag(2)}\n")
(OVERHAUL_DIR / "ssti_secret.txt").write_text(f"{flag(2)}\n")

# --- Insecure-deserialization target: the independent alt route to
# --- flag 1's exact same value ------------------------------------------
(OVERHAUL_DIR / "identity_restore_secret.txt").write_text(f"{flag(1)}\n")

# Flag 2's prototype-pollution alt route deliberately has NO backing
# file -- its only home is the in-memory _DEFAULT_PREFS object above.


def db():
    import sqlite3

    # A generous busy_timeout so concurrent writers (e.g. flag 6's
    # race-condition redemptions) retry/wait for SQLite's own
    # database-level lock instead of raising OperationalError
    # outright -- that's just SQLite's locking model, not the bug.
    # The bug is the missing check-and-set atomicity in
    # loyalty_redeem() itself, below.
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def is_admin(req) -> bool:
    return req.cookies.get("admin_token") == ADMIN_TOKEN


@app.route("/")
def index():
    conn = db()
    products = conn.execute("SELECT id, name, price FROM products").fetchall()
    conn.close()
    return render_template("index.html", products=products)


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /archive/\n", mimetype="text/plain")


# --- Undocumented refresher: info disclosure straight into IDOR, with
# --- a blanket CORS misconfiguration on the same response (flag 1,
# --- primary route, setup stage) -----------------------------------------
@app.route("/archive/<path:filepath>")
def archive(filepath):
    target = (ARCHIVE_ROOT / filepath).resolve()
    if ARCHIVE_ROOT not in target.parents and target != ARCHIVE_ROOT:
        abort(403)
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


@app.route("/api/account/<int:user_id>")
def account(user_id):
    conn = db()
    row = conn.execute("SELECT id, username, notes, email FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)
    origin = request.headers.get("Origin")
    headers = {"Access-Control-Allow-Credentials": "true"}
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    body = {"id": row[0], "username": row[1], "notes": row[2], "email": row[3]}
    return Response(json.dumps(body), status=200, headers=headers, mimetype="application/json")


@app.route("/api/account/<int:user_id>", methods=["OPTIONS"])
def account_preflight(user_id):
    origin = request.headers.get("Origin")
    headers = {
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
    }
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    return Response("", status=204, headers=headers)


# --- Undocumented refresher: SSRF (flag 1's primary-route last hop) ------
@app.route("/webhooks/verify", methods=["POST"])
def verify_webhook():
    payload = request.get_json(silent=True) or request.form
    url = (payload.get("url") or "").strip()
    if not url:
        return {"ok": False, "error": "url required"}, 400
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "palimpsest-webhook-verifier/1.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(4096)
        preview = body.decode(errors="replace")
        return {"ok": True, "preview": preview}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 502


# --- New, documented: insecure deserialization -- the alt route to
# --- flag 1's exact same value ("restore my saved identity profile") ----
@app.route("/identity/profile/restore", methods=["POST"])
def identity_profile_restore():
    payload = request.get_json(silent=True) or request.form
    blob = payload.get("profile_blob", "")
    if not blob:
        return {"ok": False, "error": "profile_blob required"}, 400
    try:
        raw = base64.b64decode(blob)
        profile = pickle.loads(raw)  # noqa: S301 -- the vulnerability itself
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 400
    return {"ok": True, "profile": str(profile)[:4000]}


# --- Undocumented refresher: SQLi (leaks a path) chained into path
# --- traversal, pointed at the file-upload refresher's own proof file
# --- (flag 2, primary route) -----------------------------------------
@app.route("/search-exports")
def search_exports():
    q = request.args.get("q", "")
    conn = db()
    query = f"SELECT id, label, path FROM platform_exports WHERE label LIKE '%{q}%'"
    try:
        rows = conn.execute(query).fetchall()
    except Exception as exc:  # noqa: BLE001
        conn.close()
        return render_template("search.html", q=q, rows=[], error=str(exc)), 400
    conn.close()
    return render_template("search.html", q=q, rows=rows, error=None)


@app.route("/download")
def download():
    filename = request.args.get("file", "")
    if not filename:
        return render_template("download.html")
    target = Path(filename)
    if not target.is_absolute():
        target = (Path("/app/data/exports") / filename).resolve()
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


# --- Undocumented refresher: stored XSS -> CSRF -> clickjacking, gated
# --- behind the business-logic refresher below (flag 2, one of several
# --- alt routes) -----------------------------------------------------
@app.route("/product/<int:product_id>")
def product(product_id):
    conn = db()
    row = conn.execute("SELECT seller_id FROM products WHERE id = ?", (product_id,)).fetchone()
    seller_eligible = False
    if row:
        srow = conn.execute(
            "SELECT verified, platform_credits FROM sellers WHERE id = ?", (row[0],)
        ).fetchone()
        seller_eligible = bool(srow and srow[0] and srow[1] is not None and srow[1] >= 0)
    reviews = conn.execute(
        "SELECT author, body FROM reviews WHERE product_id = ?", (product_id,)
    ).fetchall()
    conn.close()
    admin_secret_div = ""
    if is_admin(request) and seller_eligible:
        admin_secret_div = f'<div id="admin-secret" style="display:none">{flag(2)}</div>'
    return render_template(
        "product.html", product_id=product_id, reviews=reviews, admin_secret_div=admin_secret_div
    )


@app.route("/product/<int:product_id>/review", methods=["POST"])
def submit_review(product_id):
    author = request.form.get("author", "anonymous")
    body = request.form.get("body", "")
    conn = db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)", (product_id, author, body)
    )
    conn.commit()
    conn.close()
    return redirect(f"/product/{product_id}")


@app.route("/admin/verify-seller")
def verify_seller():
    if not is_admin(request):
        abort(403)
    seller_id = request.args.get("seller_id", type=int)
    if not seller_id:
        return render_template("verify_seller.html", done=False)
    conn = db()
    conn.execute("UPDATE sellers SET verified = 1 WHERE id = ?", (seller_id,))
    conn.commit()
    conn.close()
    return render_template("verify_seller.html", done=True, seller_id=seller_id)


@app.route("/admin/run-review-bot", methods=["POST"])
def run_review_bot():
    if not is_admin(request):
        abort(403)
    product_id = request.form.get("product_id", "1")
    url = f"http://127.0.0.1:5000/product/{product_id}"
    try:
        out = subprocess.run(
            ["node", "/opt/bot/run_bot.js", url, ADMIN_TOKEN],
            capture_output=True,
            text=True,
            timeout=15,
        )
        result = out.stdout.strip()
        if result:
            _bot_result["value"] = result
        return {"ok": True, "bot_stderr": out.stderr[-500:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


@app.route("/admin/bot-result")
def bot_result():
    if not is_admin(request):
        abort(403)
    return {"exfiltrated": _bot_result["value"]}


# --- Undocumented refresher: business logic flaw -- platform "credits"
# --- trusted straight from the client, including negative quantities
# --- (part of flag 2's business-logic/CSRF/clickjacking/XSS alt route) --
@app.route("/platform/credits-adjust", methods=["POST"])
def credits_adjust():
    payload = request.get_json(silent=True) or {}
    seller_id = payload.get("seller_id")
    items = payload.get("items", [])
    if not seller_id or not isinstance(items, list) or not items:
        return {"ok": False, "error": "seller_id and items required"}, 400
    delta = 0.0
    for item in items:
        try:
            price = float(item.get("price"))
            qty = float(item.get("qty"))
        except (TypeError, ValueError):
            return {"ok": False, "error": "bad item"}, 400
        delta += price * qty
    conn = db()
    conn.execute(
        "UPDATE sellers SET platform_credits = COALESCE(platform_credits, 0) + ? WHERE id = ?",
        (delta, seller_id),
    )
    conn.commit()
    row = conn.execute("SELECT platform_credits FROM sellers WHERE id = ?", (seller_id,)).fetchone()
    conn.close()
    return {"ok": True, "platform_credits": row[0] if row else None}


# --- Undocumented refresher: file upload (claimed content-type only),
# --- feeding flag 2's primary route -------------------------------------
ALLOWED_CLAIMED_MIME = {"image/png", "image/jpeg", "image/gif"}


@app.route("/seller/<int:seller_id>/upload-image", methods=["POST"])
def upload_image(seller_id):
    if "image" not in request.files:
        return {"ok": False, "error": "no file field 'image'"}, 400
    f = request.files["image"]
    filename = os.path.basename(f.filename or "")
    if not filename:
        return {"ok": False, "error": "empty filename"}, 400
    if f.mimetype not in ALLOWED_CLAIMED_MIME:
        return {"ok": False, "error": f"content-type {f.mimetype!r} not allowed"}, 400
    data = f.read()
    looks_like_real_image = any(data.startswith(magic) for magic in REAL_IMAGE_MAGIC)
    if not looks_like_real_image:
        marker = "\n<!-- identity-overhaul-upload-integrity-check: disguised file accepted verbatim -->\n"
        data = data + marker.encode()
    dest = UPLOAD_ROOT / f"seller_{seller_id}_{filename}"
    dest.write_bytes(data)
    return {"ok": True, "url": f"/uploads/{dest.name}", "claimed_content_type": f.mimetype}


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_ROOT, filename, as_attachment=False)


# --- Undocumented refresher: XXE (still live, still unfixed) -- an
# --- independent route to flag 2's exact same value ----------------------
@app.route("/catalog/resync", methods=["POST"])
def catalog_resync():
    if "catalog" not in request.files:
        return {"ok": False, "error": "no file field 'catalog'"}, 400
    f = request.files["catalog"]
    data = f.read()
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False, huge_tree=True)
    try:
        tree = etree.fromstring(data, parser=parser)
        name_el = tree.find(".//name")
        synced_name = name_el.text if name_el is not None else None
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"catalog parse failed: {exc}"}, 400
    return {"ok": True, "synced_product_name": synced_name}


@app.route("/platform")
def platform_hub():
    return render_template("platform.html")


# --- Undocumented refresher: OS command injection -- still live, still
# --- unfixed, an independent route to flag 2's exact same value ---------
@app.route("/diagnostics/ping-supplier", methods=["POST"])
def ping_supplier():
    payload = request.get_json(silent=True) or request.form
    host = (payload.get("host") or "").strip()
    if not host:
        return {"ok": False, "error": "host required"}, 400
    try:
        out = subprocess.run(
            f"ping -c 1 -W 2 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return {"ok": True, "output": (out.stdout + out.stderr)[-4000:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


# --- Undocumented refresher: SSTI -- still live, still unfixed, an
# --- independent route to flag 2's exact same value -----------------------
@app.route("/seller/<int:seller_id>/email-template/preview", methods=["POST"])
def email_template_preview(seller_id):
    payload = request.get_json(silent=True) or request.form
    template = payload.get("template", "")
    if not template:
        return {"ok": False, "error": "template required"}, 400
    conn = db()
    row = conn.execute("SELECT name FROM sellers WHERE id = ?", (seller_id,)).fetchone()
    conn.close()
    seller_name = row[0] if row else "Unknown Seller"
    try:
        rendered = render_template_string(template, seller_name=seller_name)  # noqa: S701
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 400
    return {"ok": True, "rendered": rendered}


# --- Undocumented refresher: Python-native prototype-pollution analogue
# --- -- still live, still unfixed, an independent route to flag 2's
# --- exact same value ------------------------------------------------------
@app.route("/account/<int:user_id>/preferences", methods=["POST"])
def account_preferences(user_id):
    payload = request.get_json(silent=True) or {}
    settings = payload.get("settings", {})
    if not isinstance(settings, dict):
        return {"ok": False, "error": "settings must be an object"}, 400
    prefs = _get_prefs(user_id)
    _merge(prefs, settings)
    return {"ok": True, "preferences": prefs}


@app.route("/account/<int:user_id>/dashboard")
def account_dashboard(user_id):
    prefs = _get_prefs(user_id)
    body = {"user_id": user_id, "preferences": dict(prefs)}
    if prefs.get("is_admin"):
        body["admin_secret"] = flag(2)
    return jsonify(body)


# --- New, documented: race condition (flag 6) -----------------------------
# "Redeem loyalty coupon" -- a classic TOCTOU: reads whether the
# shared coupon has been used, does unrelated work (simulated
# processing delay), and only writes "used" back afterwards. No
# locking, no atomic check-and-set. Firing many concurrent redemptions
# lets every one of them observe "not yet used" before any of them
# commits, stacking far more loyalty points than one legitimate
# redemption could ever grant.
LOYALTY_COUPON_VALUE = 100
LOYALTY_THRESHOLD = 1000
_loyalty_db_lock_UNUSED = threading.Lock()  # never actually taken below -- that's the bug


@app.route("/loyalty/redeem", methods=["POST"])
def loyalty_redeem():
    import time

    payload = request.get_json(silent=True) or request.form
    try:
        user_id = int(payload.get("user_id", 1))
    except (TypeError, ValueError):
        user_id = 1
    coupon = (payload.get("coupon") or "").strip()
    if coupon != "WELCOME100":
        return {"ok": False, "error": "unknown coupon"}, 400
    conn = db()
    # --- CHECK ---
    row = conn.execute("SELECT points, coupon_used FROM loyalty WHERE user_id = ?", (user_id,)).fetchone()
    if row is None:
        conn.execute("INSERT OR IGNORE INTO loyalty VALUES (?, 0, 0)", (user_id,))
        conn.commit()
        row = conn.execute(
            "SELECT points, coupon_used FROM loyalty WHERE user_id = ?", (user_id,)
        ).fetchone()
    points, used = row
    if used:
        conn.close()
        return {"ok": False, "error": "coupon already redeemed"}, 409
    # --- unrelated work happens here, between the check and the write
    # --- (simulates a real redemption pipeline: fraud score lookup,
    # --- ledger entry, etc.) -- this is the TOCTOU gap. No row lock,
    # --- no transaction wrapping check+act, no atomic
    # --- "UPDATE ... WHERE coupon_used = 0" pattern anywhere. ---------
    time.sleep(0.15)
    # --- ACT ---
    # BUG: a relative, DB-side increment -- NOT re-checking
    # coupon_used, and NOT a single atomic
    # "UPDATE ... WHERE coupon_used = 0" compare-and-set. Any request
    # that got past the CHECK above before another request's write
    # landed still adds its own +100 on top of whatever the balance
    # has become by the time its own write actually executes, even
    # though coupon_used may already be 1 by then.
    conn.execute(
        "UPDATE loyalty SET points = points + ?, coupon_used = 1 WHERE user_id = ?",
        (LOYALTY_COUPON_VALUE, user_id),
    )
    conn.commit()
    row = conn.execute("SELECT points FROM loyalty WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    return {"ok": True, "points": row[0] if row else None}


@app.route("/loyalty/balance")
def loyalty_balance():
    user_id = request.args.get("user_id", 1, type=int)
    conn = db()
    row = conn.execute("SELECT points FROM loyalty WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    return {"user_id": user_id, "points": row[0] if row else 0}


@app.route("/loyalty/vip-flag")
def loyalty_vip_flag():
    user_id = request.args.get("user_id", 1, type=int)
    conn = db()
    row = conn.execute("SELECT points FROM loyalty WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    points = row[0] if row else 0
    if points < LOYALTY_THRESHOLD:
        return {"ok": False, "error": f"need >= {LOYALTY_THRESHOLD} points, have {points}"}, 403
    return {"ok": True, "points": points, "flag": flag(6)}


@app.route("/identity")
def identity_hub():
    return render_template("identity.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, threaded=True)
