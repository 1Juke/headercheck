from http.server import BaseHTTPRequestHandler, HTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/old":
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", "visit=1")
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "sessionid=abc123")
        self.send_header("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(b"<h1>Test server</h1>")


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8000), DemoHandler)
    print("Test server running on http://127.0.0.1:8000 (Press Ctrl+C to stop)")
    server.serve_forever()
