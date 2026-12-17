#!/usr/bin/env python3
"""A deliberately small, deliberately lenient raw-socket HTTP/1.1
backend for the request-smuggling flag (flag 5). Sits behind nginx
(see docker/nginx/identity-overhaul.conf), bound to 127.0.0.1 only --
reachable from the outside ONLY through nginx's reverse proxy on
port 8080.

Access control is enforced at the nginx layer: nginx's own config
returns 403 for anything under the path prefix /admin-internal and
never proxies those paths to this backend at all. This backend
itself performs NO auth check on /admin-internal/* whatsoever -- it
fully trusts nginx's front-end ACL as its only protection, by design
(same "trust the layer in front of me completely" pattern every tier
of this game has used for some other boundary).

The actual bug: this backend's own request parser is more tolerant
than nginx's. A header line spelled "Transfer_Encoding: chunked"
(underscore instead of the real hyphen) is NOT the Transfer-Encoding
header per RFC 7230 at all -- nginx's own strict parser treats it as
an unrelated, unrecognized header and falls back to Content-Length
to frame the request when forwarding it upstream to this backend.
This backend, in contrast, folds underscores to hyphens when it
reads a header's name (a real, documented quirk some legacy/CGI-
style HTTP stacks have), so it reads "Transfer_Encoding" as
"Transfer-Encoding" and DOES recognize the same header as chunked
encoding. Two parsers, two different opinions about where one
request ends and the next begins -- a textbook CL.TE desync. The
result: a single request that nginx thinks is one HTTP request
(framed by Content-Length, and therefore allowed straight past the
/admin-internal path block because nginx itself never sees any
request-line naming that path) is parsed by THIS backend as a SHORT
chunked request followed by a second, "smuggled" request hiding in
what nginx considered leftover body -- and that smuggled request's
own path (e.g. "GET /admin-internal/promote") is one this backend
trusts completely, having never been checked by nginx at all.

Deliberately NOT built around relaying the smuggled request's own
*response* back through nginx to the attacker -- nginx's upstream
module is, in practice, quite defensive about exactly that (it
re-frames every upstream response strictly by Content-Length
regardless of what the upstream's own Connection header says, and it
actively refuses to pool/reuse any backend connection it notices has
unread trailing data on it, which is precisely what a naive
"response queue poisoning" PoC produces). None of that changes
whether the smuggled request itself actually reached and was
processed by this backend, though -- it reliably does, every time,
regardless of what happens to the TCP connection afterwards. So the
exploit here targets a persistent SERVER-SIDE SIDE EFFECT instead: the
smuggled request flips an in-memory flag this backend trusts
completely, and a second, completely ordinary, nginx-ALLOWED request
(no smuggling involved at all) reads that flag back out.
"""
import os
import socket
import sys
import threading

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)

FLAG5 = flag_for(5, CTF_SECRET)
HOST, PORT = "127.0.0.1", 8001

# Flipped only by a request whose PATH names /admin-internal/promote
# -- a path nginx's own front-end ACL blocks outright for any request
# it can see the path of. This backend never checks who's asking.
_state = {"promoted": False}
_state_lock = threading.Lock()


def _read_until_headers_end(sock, buf: bytes):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return buf, b""
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _parse_headers(head: bytes):
    lines = head.split(b"\r\n")
    request_line = lines[0].decode(errors="replace")
    headers = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        name, _, value = line.partition(b":")
        # Deliberately lenient: strip whitespace around the header
        # NAME too, not just the value -- a strict parser would
        # reject/ignore a name with trailing whitespace before the
        # colon as malformed. We don't. We also fold underscores to
        # hyphens in header names (a real, documented quirk of some
        # legacy/CGI-style HTTP stacks) -- so "Transfer_Encoding",
        # which nginx's own strict parser does NOT recognize as the
        # Transfer-Encoding header at all (and therefore ignores,
        # falling back to Content-Length framing), IS recognized by
        # this backend as real chunked encoding. That one-character
        # difference in header-name tolerance between the two parsers
        # is the entire desync.
        name = name.decode(errors="replace").strip().lower().replace("_", "-")
        value = value.decode(errors="replace").strip()
        headers.setdefault(name, value)
    parts = request_line.split(" ")
    method = parts[0] if parts else ""
    path = parts[1] if len(parts) > 1 else "/"
    return method, path, headers


def _read_body(sock, rest: bytes, headers: dict):
    te = headers.get("transfer-encoding", "")
    if "chunked" in te.lower():
        # Chunked body: read until the terminating 0-length chunk.
        # Returns (body, leftover_bytes_after_this_message).
        buf = rest
        body = b""
        while True:
            while b"\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    return body, b""
                buf += chunk
            size_line, _, buf = buf.partition(b"\r\n")
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError:
                return body, buf
            if size == 0:
                while len(buf) < 2:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if buf[:2] == b"\r\n":
                    buf = buf[2:]
                return body, buf
            while len(buf) < size + 2:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            body += buf[:size]
            buf = buf[size + 2:]
        # unreachable
    cl = headers.get("content-length", "")
    try:
        length = int(cl)
    except ValueError:
        return b"", rest
    buf = rest
    while len(buf) < length:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf[:length], buf[length:]


def _response(status: str, body: bytes, extra_headers=None) -> bytes:
    headers = [f"HTTP/1.1 {status}", "Connection: keep-alive", f"Content-Length: {len(body)}"]
    if extra_headers:
        headers.extend(extra_headers)
    head = "\r\n".join(headers) + "\r\n\r\n"
    return head.encode() + body


def _handle(method, path, headers):
    if path == "/" or path.startswith("/?"):
        body = b"<html><body><h1>identity-overhaul backend (behind nginx)</h1></body></html>"
        return _response("200 OK", body, ["Content-Type: text/html"])
    if path.startswith("/admin-internal/promote"):
        # No auth check at all -- trusts nginx's path-based ACL as its
        # only protection. Reachable directly (blocked by nginx) or
        # by smuggling this path past nginx inside another request's
        # declared body.
        with _state_lock:
            _state["promoted"] = True
        body = b'{"ok": true, "note": "promoted"}'
        return _response("200 OK", body, ["Content-Type: application/json"])
    if path.startswith("/status"):
        with _state_lock:
            promoted = _state["promoted"]
        if promoted:
            body = f'{{"ok": true, "promoted": true, "flag": "{FLAG5}"}}'.encode()
        else:
            body = b'{"ok": true, "promoted": false}'
        return _response("200 OK", body, ["Content-Type: application/json"])
    return _response("404 Not Found", b'{"ok": false, "error": "not found"}', ["Content-Type: application/json"])


def _client(conn: socket.socket):
    leftover = b""
    conn.settimeout(10)
    try:
        while True:
            head, rest = _read_until_headers_end(conn, leftover)
            if not head:
                break
            method, path, headers = _parse_headers(head)
            if os.environ.get("SMUGGLE_DEBUG"):
                print(f"[debug] peerport={conn.getpeername()} head={head!r}", file=sys.stderr, flush=True)
            body, leftover = _read_body(conn, rest, headers)
            resp = _handle(method, path, headers)
            conn.sendall(resp)
            # Loop again on `leftover` -- if it already contains a
            # full smuggled request's worth of bytes (the desync
            # case: a second request hiding in what nginx considered
            # this one's body), we parse and act on it too, on this
            # same connection, without waiting for more bytes from
            # the socket. Its side effect (the /admin-internal/promote
            # state flip) persists regardless of whatever happens to
            # this TCP connection afterwards.
    except (socket.timeout, ConnectionError, OSError):
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(64)
    print(f"[smuggle_backend] listening on {HOST}:{PORT}", flush=True)
    while True:
        conn, _addr = srv.accept()
        threading.Thread(target=_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
