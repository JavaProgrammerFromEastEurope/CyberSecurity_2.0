"""Loopback reference fixture, created only within a local test; no public listening address."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        self.send_response(200);self.send_header('Content-Type','text/plain');self.send_header('Content-Length','19');self.end_headers();self.wfile.write(b'DAY04-REFERENCE-OK\n')
    def do_HEAD(self):
        self.send_response(200);self.send_header('Content-Type','text/plain');self.send_header('Content-Length','19');self.end_headers()
@contextmanager
def fixture(handler=Handler):
    with HTTPServer(('127.0.0.1',0),handler) as server:
        thread=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':0.02});thread.start()
        try:yield server.server_port
        finally:server.shutdown();thread.join()
