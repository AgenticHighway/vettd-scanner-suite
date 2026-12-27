#!/usr/bin/env python3
"""
Cisco AI Defense scanner HTTP shim.

Wraps the cisco-ai-skill-scanner Python API in a minimal http.server so the
TypeScript adapter can call it over localhost without spawning a new Python
process per scan. Python startup (~2.8s) is paid once; each warm scan is ~0.2s.

Scans run in worker processes, never in this one (see scanner_pool.py). A scan
still running CISCO_SHIM_SCAN_TIMEOUT_MS after its request arrived (default
28000) is killed and answered with a 504. Keep that value below the suite's
[scanners.cisco].scan_timeout_ms (30000), so the shim always ends a scan before
the suite stops waiting for it.

GOTCHA: skill_scanner.core.* is an internal (non-public) API, used only in
scan_worker.py. Re-validate import paths whenever cisco-ai-skill-scanner is
upgraded.

Pool size is CISCO_SHIM_CONCURRENCY (default 1) and must be >= the suite's
[scanners.cisco].concurrency, or scans wait for each other here.

POST /scan-ai runs Cisco's LLM judge instead of its rules. It is off, and
answers 404, unless CISCO_SHIM_AI_MODEL names a model (a LiteLLM id, or
bedrock-mantle/<id> for Gemma 4 on Bedrock, signed with the task's AWS role). It
costs money. The reply names every file the judge saw only in part (partlyRead)
or not at all (unread). Such a scan is killed after CISCO_SHIM_AI_TIMEOUT_MS (default 45000), and
CISCO_SHIM_AI_CONCURRENCY (default 1) of them run at once.

Run standalone (python3 shims/cisco/server.py); the suite's cisco adapter
connects to it via [scanners.cisco].shim_url in scanner-suite.toml. Binds to
127.0.0.1 by default; set CISCO_SHIM_BIND=0.0.0.0 to accept connections from
other containers (e.g. the Docker Compose deployment).
"""

import importlib.metadata
import json
import logging
import os
import shutil
import tempfile
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import scan_worker
from scanner_pool import ScanFailed, ScannerPool, ScanTimeout, WorkerDied

_SCANNER_VERSION: str = importlib.metadata.version("cisco-ai-skill-scanner")

PORT = int(os.environ.get("CISCO_SHIM_PORT", "8787"))

logging.basicConfig(level=logging.INFO, stream=__import__("sys").stderr,
                    format="[cisco-shim] %(message)s")
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Path sanitisation
# ---------------------------------------------------------------------------

def _safe_rel_path(name: str) -> str | None:
    """Return the name unchanged if it is a safe relative path, else None."""
    if not name:
        return None
    p = Path(name)
    if p.is_absolute():
        return None
    # Resolve against a dummy root to catch traversal (../../etc/passwd)
    try:
        root = Path("/tmp/safe-check").resolve()
        resolved = (root / p).resolve()
        resolved.relative_to(root)
    except (ValueError, OSError):
        return None
    return name


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class ShimHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # suppress default access log to stdout
        log.debug(fmt, *args)

    def _send_json(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"ok": True, "version": _SCANNER_VERSION,
                                  "ai": self.server.ai_pool is not None})
        else:
            self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if self.path == "/scan":
            self._handle_scan(self.server.pool, self.server.scan_timeout_s,
                              lambda sarif: {"sarif": sarif})
        elif self.path == "/scan-ai" and self.server.ai_pool is not None:
            self._handle_scan(self.server.ai_pool, self.server.ai_timeout_s,
                              lambda reply: {**reply, "model": self.server.ai_model})
        else:
            self._send_json(404, {"ok": False, "error": "not found"})

    def _handle_scan(self, pool, timeout_s: float, to_body) -> None:
        deadline = time.monotonic() + timeout_s
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            self._send_json(400, {"ok": False, "error": "empty body",
                                  "exception_type": "BadRequest"})
            return

        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._send_json(400, {"ok": False, "error": str(exc),
                                  "exception_type": type(exc).__name__})
            return

        files: dict = data.get("files", {})
        if not files:
            self._send_json(400, {"ok": False, "error": "no files provided",
                                  "exception_type": "BadRequest"})
            return

        tmp_dir = tempfile.mkdtemp(prefix="cisco-shim-")
        # Scratch space for the worker, kept out of the scanned directory.
        work_dir = tempfile.mkdtemp(prefix="cisco-shim-work-")
        try:
            # Write skill files to a clean temp dir
            for name, content in files.items():
                rel = _safe_rel_path(str(name))
                if rel is None:
                    self._send_json(400, {"ok": False,
                                          "error": f"invalid path: {name!r}",
                                          "exception_type": "BadRequest"})
                    return
                dest = Path(tmp_dir) / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(str(content), encoding="utf-8")

            reply = pool.scan(Path(tmp_dir), Path(work_dir), deadline)
            self._send_json(200, {"ok": True, **to_body(reply),
                                  "version": _SCANNER_VERSION})

        except ScanTimeout as exc:
            log.error("scan timed out: %s", exc)
            self._send_json(504, {"ok": False, "error": str(exc),
                                  "exception_type": "ScanTimeout"})
        except ScanFailed as exc:
            if exc.exception_type == "MemoryError":
                log.error("OOM during scan: %s", exc)
                self._send_json(503, {"ok": False, "error": "out of memory",
                                      "exception_type": "MemoryError"})
            else:
                # The worker has already logged the traceback.
                self._send_json(500, {"ok": False, "error": str(exc),
                                      "exception_type": exc.exception_type})
        except Exception as exc:
            log.error("scan failed: %s\n%s", exc, traceback.format_exc())
            self._send_json(500, {"ok": False, "error": str(exc),
                                  "exception_type": type(exc).__name__})
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            shutil.rmtree(work_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------


class ShimServer(ThreadingHTTPServer):
    """Threaded HTTP server carrying the scanner pools its handlers share."""

    # One thread per request. Daemonised so a request waiting for a worker can
    # never keep the process alive after shutdown.
    daemon_threads = True

    def __init__(self, address, pool, scan_timeout_s, *,
                 ai_pool=None, ai_timeout_s=45.0, ai_model=None):
        self.pool = pool
        self.scan_timeout_s = scan_timeout_s
        self.ai_pool = ai_pool  # None: the AI judge is off
        self.ai_timeout_s = ai_timeout_s
        self.ai_model = ai_model
        super().__init__(address, ShimHandler)


def _read_positive_int(name: str, default: int) -> int:
    """A whole number >= 1 from the environment. Fails loudly on a bad value."""
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"[cisco-shim] {name} must be an integer, got {raw!r}")
    if value < 1:
        raise SystemExit(f"[cisco-shim] {name} must be >= 1, got {value}")
    return value


def build_ai_pool(size: int, scanner_factory=scan_worker.build_ai_scanner) -> ScannerPool | None:
    """The AI judge's workers, or None when they can't start (a bad model name, a missing key).

    The rules scan must not go down with an optional one, so this only logs; /health then says
    that there is no AI judge, and its runs are skipped.
    """
    try:
        return ScannerPool(size, scanner_factory, scan_worker.ai_reply)
    except WorkerDied as exc:
        log.error("AI judge is off, check CISCO_SHIM_AI_MODEL and its settings: %s", exc)
        return None


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    HOST = os.environ.get("CISCO_SHIM_BIND", "127.0.0.1")
    scan_timeout_s = _read_positive_int("CISCO_SHIM_SCAN_TIMEOUT_MS", 28_000) / 1000
    # Returns once every worker has built and warmed its scanner.
    pool = ScannerPool(_read_positive_int("CISCO_SHIM_CONCURRENCY", 1))
    ai_model = os.environ.get("CISCO_SHIM_AI_MODEL") or None
    ai_timeout_s = _read_positive_int("CISCO_SHIM_AI_TIMEOUT_MS", 45_000) / 1000
    ai_pool = None
    if ai_model:
        ai_pool = build_ai_pool(_read_positive_int("CISCO_SHIM_AI_CONCURRENCY", 1))
    server = ShimServer((HOST, PORT), pool, scan_timeout_s,
                        ai_pool=ai_pool, ai_timeout_s=ai_timeout_s, ai_model=ai_model)
    log.info("listening on %s:%d (cisco-ai-skill-scanner %s, pool=%d, scan timeout %.0fs, AI judge %s)",
              HOST, PORT, _SCANNER_VERSION, pool.size, scan_timeout_s, ai_model if ai_pool else "off")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
