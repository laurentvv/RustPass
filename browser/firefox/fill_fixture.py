"""Disposable HTTPS login forms on loopback only. Requires Python 3 and openssl."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
import subprocess
import tempfile
import threading

PAGE = b"""<!doctype html><meta charset="utf-8"><title>Orbit | RustPass test</title>
<style>
body{background:#031c19;color:#ebfffa;font:16px system-ui}
main{max-width:340px;margin:12vh auto;background:#092c27;padding:32px;border-radius:18px}
strong,a{color:#36f1cf}label,input{display:block}
input{box-sizing:border-box;width:100%;padding:12px;margin:6px 0 18px;
background:#001714;border:1px solid #38776b;color:white;font:inherit;border-radius:8px}
</style>
<main><strong>RustPass / Firefox test</strong><h1>Sign in to Orbit</h1>
<p>Synthetic credentials only. Submission is blocked.</p>
<form method="post" action="/login" autocomplete="off">
<label>Email<input type="email" autocomplete="username"></label>
<label>Password<input type="password" autocomplete="current-password"></label>
</form><a href="/">Reset fields</a></main>"""


class Form(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/" or self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(PAGE)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; "
                         "form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(PAGE)


def context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.NamedTemporaryFile() as key, tempfile.NamedTemporaryFile() as cert, \
            tempfile.NamedTemporaryFile(mode="w") as config:
        config.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\n"
                     "[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
        config.flush()
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-config", config.name, "-subj", "/CN=127.0.0.1",
                        "-keyout", key.name, "-out", cert.name], check=True)
        subprocess.run(["openssl", "x509", "-in", cert.name, "-noout",
                        "-fingerprint", "-sha256"], check=True)
        ctx.load_cert_chain(cert.name, key.name)
    return ctx


if __name__ == "__main__":
    tls = context()
    with ThreadingHTTPServer(("127.0.0.1", 8787), Form) as first, ThreadingHTTPServer(("127.0.0.1", 8788), Form) as second:
        for server in (first, second):
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            print(f"https://127.0.0.1:{server.server_port}/", flush=True)
        threading.Thread(target=second.serve_forever, daemon=True).start()
        try:
            first.serve_forever()
        except KeyboardInterrupt:
            second.shutdown()
