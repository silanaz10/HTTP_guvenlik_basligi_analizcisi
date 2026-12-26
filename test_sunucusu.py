import argparse
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer

GUVENLI_CSP = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"

SENARYOLAR = {
    "/eksik": {},
    "/zayif": {
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "X-Frame-Options": "ALLOW-FROM https://ornek.test",
        "Strict-Transport-Security": "max-age=0",
    },
    "/guvenli": {
        "Content-Security-Policy": GUVENLI_CSP,
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    },
    "/sadece-csp": {"Content-Security-Policy": GUVENLI_CSP},
}


class Isleyici(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/yonlendir":
            self.send_response(302)
            self.send_header("Location", "/guvenli")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        govde = b"<h1>Yerel test sayfasi</h1>"
        self.send_response(200 if self.path in SENARYOLAR else 404)
        for ad, deger in SENARYOLAR.get(self.path, {}).items():
            self.send_header(ad, deger)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(govde)))
        self.end_headers()
        self.wfile.write(govde)


secenekler = argparse.ArgumentParser()
secenekler.add_argument("--port", type=int, default=8000)
secenekler.add_argument("--sertifika")
secenekler.add_argument("--anahtar")
girdi = secenekler.parse_args()
sunucu = HTTPServer(("127.0.0.1", girdi.port), Isleyici)
if girdi.sertifika:
    baglam = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    baglam.load_cert_chain(girdi.sertifika, girdi.anahtar)
    sunucu.socket = baglam.wrap_socket(sunucu.socket, server_side=True)
print(f"Test sunucusu 127.0.0.1:{girdi.port} adresinde calisiyor")
sunucu.serve_forever()
