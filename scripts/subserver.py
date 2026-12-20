"""Minimal subscription server: serves ONLY /<token>/<file> that exists under ROOT.
No directory listings, no other paths. Bind to localhost; reach it through the proxy
(server.home.arpa:<port>) or a Cloudflare Tunnel route.
usage: subserver.py ROOT HOST PORT"""
import http.server, os, re, sys

ROOT, HOST, PORT = sys.argv[1], sys.argv[2], int(sys.argv[3])
FILES = {"clash.yaml": "text/yaml; charset=utf-8",
         "sing-box.json": "application/json",
         "links.txt": "text/plain; charset=utf-8",
         "links.b64": "text/plain; charset=utf-8"}
PATH_RE = re.compile(r"^/([A-Za-z0-9_-]{20,64})/([a-z.-]+)$")


class H(http.server.BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def _send(self, head_only: bool):
        m = PATH_RE.match(self.path.split("?", 1)[0])
        f = None
        if m and m.group(2) in FILES:
            f = os.path.join(ROOT, m.group(1), m.group(2))
        if not f or not os.path.isfile(f):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = open(f, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", FILES[m.group(2)])
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if m.group(2) == "clash.yaml":
            self.send_header("Content-Disposition", "attachment; filename*=UTF-8''homeproxy.yaml")
            self.send_header("profile-update-interval", "12")
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def do_GET(self):
        self._send(False)

    def do_HEAD(self):
        self._send(True)

    def log_message(self, fmt, *args):  # never log tokens
        sys.stderr.write("%s %s\n" % (self.command, "/***/" + self.path.rsplit("/", 1)[-1]))


http.server.ThreadingHTTPServer((HOST, PORT), H).serve_forever()
