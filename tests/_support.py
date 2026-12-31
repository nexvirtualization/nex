# SPDX-License-Identifier: AGPL-3.0-only
"""Shared helpers for Python unit tests."""
import importlib.util
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
INTEGRATION = ROOT / 'tests/integration'


def load_module(rel_path, name=None, *, register=False) -> Any:
    path = ROOT / rel_path
    if path.parent == INTEGRATION and str(INTEGRATION) not in sys.path:
        sys.path.insert(0, str(INTEGRATION))
    mod_name = name or path.stem.replace('-', '_')
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    if register:
        sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


class QuietJSONHandler(BaseHTTPRequestHandler):
    def reply(self, status, payload=None):
        body = json.dumps(payload).encode() if payload is not None else b''
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def serve_http(test_case, handler_cls):
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler_cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test_case.addCleanup(server.server_close)
    test_case.addCleanup(server.shutdown)
    return server, f'http://127.0.0.1:{server.server_port}'
