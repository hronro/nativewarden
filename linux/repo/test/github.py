#!/usr/bin/env python3
"""GitHub Releases, as far as the repository Worker (../worker.js) uses it, for try.sh: a
release's asset is a redirect to where it is stored, as GitHub's is.

Usage: github.py <port> <assets>

<assets> holds each release's files as <tag>/<asset>. Every request is written to standard
error, as `asked <path>`, for the test to count."""

import http.server
import os
import shutil
import sys
import urllib.parse

port, assets = int(sys.argv[1]), os.path.realpath(sys.argv[2])
RELEASES = "/releases/"
STORAGE = "/storage/"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.answer(body=True)

    def do_HEAD(self):
        self.answer(body=False)

    def answer(self, body):
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        print(f"asked {path}", file=sys.stderr, flush=True)
        if path.startswith(RELEASES):
            self.send_response(302)
            self.send_header("Location", STORAGE + path[len(RELEASES):])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        file = os.path.realpath(os.path.join(assets, path[len(STORAGE):]))
        if not path.startswith(STORAGE) or not file.startswith(assets + os.sep) or not os.path.isfile(file):
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(os.path.getsize(file)))
        self.end_headers()
        if body:
            with open(file, "rb") as stored:
                shutil.copyfileobj(stored, self.wfile)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
