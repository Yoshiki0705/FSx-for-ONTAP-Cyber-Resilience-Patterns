"""The small HTTP service of M4: it answers with the SHA-256 of itself and of the data manifest, and the version of the pinned package.

Standard library only (no external package is needed to run it; the pinned package is only reported). ``GET /`` returns JSON.
Usage: ``PYTHONPATH=/opt/p5m/lib python3.11 app.py <port> <manifest-path>``.
"""
from __future__ import annotations

import hashlib
import http.server
import importlib.metadata
import json
import sys
from pathlib import Path


def _sha256(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Handler(http.server.BaseHTTPRequestHandler):
    manifest = ""

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        try:
            version = importlib.metadata.version("packaging")
        except importlib.metadata.PackageNotFoundError:
            version = "not-installed"
        body = json.dumps({"app_sha256": _sha256(__file__), "manifest_sha256": _sha256(self.manifest), "packaging_version": version}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        return None


if __name__ == "__main__":
    Handler.manifest = sys.argv[2]
    http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
