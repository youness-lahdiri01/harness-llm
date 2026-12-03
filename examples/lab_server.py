"""Tiny loopback-only fixture for HTTP/browser tools. Not a production application."""
import argparse
import json
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


class LabHandler(BaseHTTPRequestHandler):
    def send(self, status, body, content_type="text/html; charset=utf-8", cookie=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self.send(200, '<!doctype html><title>Harness lab</title><h1>Local tool lab</h1>'
                      '<form action="/login" method="post"><label>User <input name="user"></label>'
                      '<button type="submit">Sign in</button></form><a href="/account">Account</a>')
        elif self.path == "/account":
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            if not token and "session" in cookies:
                token = cookies["session"].value
            user = {"demo-alice": "alice", "demo-bob": "bob"}.get(token)
            self.send(200 if user else 401, json.dumps({"account": user, "authenticated": bool(user)}), "application/json")
        else:
            self.send(404, "Not found", "text/plain")

    do_HEAD = do_GET

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 4096:
            self.send(413, "Request too large")
            return
        fields = parse_qs(self.rfile.read(length).decode())
        user = fields.get("user", [""])[0]
        if self.path != "/login" or user not in {"alice", "bob"}:
            self.send(400, "Use alice or bob in this demonstration")
            return
        self.send(200, '<title>Signed in</title><a href="/account">Account</a>',
                  cookie=f"session=demo-{user}; Path=/; HttpOnly; SameSite=Lax")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), LabHandler)
    print(f"Local lab: http://127.0.0.1:{args.port} (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
