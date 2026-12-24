"""The shop of the demo: a page, and a cart that adds up prices."""

import http.server
import importlib
import logging
import sys
import time

import prices

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr
)


class Shop(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = -1

    def do_GET(self):
        importlib.reload(prices)  # a saved file counts at once
        time.sleep(0.008)
        code, text = 200, b"ok"
        if self.path == "/cart":
            try:
                logging.info("cart costs %d", prices.total(["tea", "cup"]))
            except TypeError:
                logging.exception("cart failed")
                code, text = 500, b"error"
        logging.info("GET %s %d", self.path.replace("\r", "").replace("\n", ""), code)
        self.send_response(code)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 256


if __name__ == "__main__":
    Server(("127.0.0.1", 8155), Shop).serve_forever()
