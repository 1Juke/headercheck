from http.server import BaseHTTPRequestHandler, HTTPServer

class TestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "sessionid=abc123")
        self.end_headers()
        self.wfile.write(b"<h1>Test server</h1>")


server = HTTPServer(("127.0.0.1", 8000), TestHandler)
print("Test server running on http://127.0.0.1:8000 (Press Ctrl+C to stop)")
server.serve_forever()