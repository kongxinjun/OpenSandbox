"""HTTP-aware Docker Engine API proxy that can hold, delay, fail or cut matching requests.

Round 3 (2026-12-10). The server talks to Docker through a unix socket this proxy owns
(``DOCKER_HOST=unix://<gate.path>``). Each request on a client connection is
parsed (request line, headers, Content-Length or chunked body) and matched
against the active rules before it is forwarded; responses stream back raw.
Upgraded / hijacked connections (exec start, attach) switch to raw piping.

Rules are what make transient lifecycle states observable: hold
``POST /containers/<id>/commit`` and the sandbox stays "snapshot in progress"
until ``release()``; hold ``POST .../pause`` and the server stays inside its
pause call (lifecycle lock taken), and so on.

    gate = Gate(); gate.start()
    rule = gate.add(method="POST", path=r"/containers/[^/]+/commit", action="hold")
    ...                                  # rule.hit.wait() -> the request arrived
    gate.release(rule)                   # forward it now
"""
from __future__ import annotations

import os
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

UPSTREAM = os.environ.get("HUNT_DOCKER_SOCK", str(Path.home() / ".colima/default/docker.sock"))


@dataclass
class Rule:
    method: str | None
    path: re.Pattern
    action: str  # hold | delay | error | close
    arg: float | int = 0
    count: int = -1  # matches left; -1 = unlimited
    hit: threading.Event = field(default_factory=threading.Event)
    go: threading.Event = field(default_factory=threading.Event)
    seen: list = field(default_factory=list)

    def matches(self, method: str, path: str) -> bool:
        if self.count == 0:
            return False
        if self.method and self.method != method:
            return False
        return bool(self.path.search(path))


class Gate:
    def __init__(self, path: str | None = None, upstream: str = UPSTREAM):
        self.path = path or f"/tmp/osb-hunt/gate-{os.getpid()}.sock"
        self.upstream = upstream
        self.rules: list[Rule] = []
        self.lock = threading.Lock()
        self.log: list[tuple[float, str, str]] = []
        self._srv: socket.socket | None = None

    @property
    def docker_host(self) -> str:
        return f"unix://{self.path}"

    # --- control ---------------------------------------------------------
    def add(self, path: str, method: str | None = None, action: str = "hold", arg: float = 0,
            count: int = 1) -> Rule:
        r = Rule(method, re.compile(path), action, arg, count)
        with self.lock:
            self.rules.append(r)
        return r

    def release(self, rule: Rule | None = None):
        with self.lock:
            targets = [rule] if rule else list(self.rules)
            for r in targets:
                r.go.set()
                if r in self.rules:
                    self.rules.remove(r)

    def clear(self):
        self.release(None)

    # --- proxy -----------------------------------------------------------
    def start(self):
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        if os.path.exists(self.path):
            os.unlink(self.path)
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.path)
        self._srv.listen(256)
        threading.Thread(target=self._accept, daemon=True).start()
        return self

    def stop(self):
        self.clear()
        if self._srv:
            self._srv.close()
        if os.path.exists(self.path):
            os.unlink(self.path)

    def _accept(self):
        while True:
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _match(self, method: str, target: str) -> Rule | None:
        with self.lock:
            for r in self.rules:
                if r.matches(method, target):
                    if r.count > 0:
                        r.count -= 1
                    return r
        return None

    @staticmethod
    def _read_head(buf: bytearray, sock: socket.socket) -> bytes | None:
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return None
            buf += chunk
        i = buf.index(b"\r\n\r\n") + 4
        head = bytes(buf[:i])
        del buf[:i]
        return head

    @staticmethod
    def _read_body(head: bytes, buf: bytearray, sock: socket.socket) -> bytes:
        lower = head.lower()
        m = re.search(rb"\r\ncontent-length:\s*(\d+)", lower)
        if m:
            n = int(m.group(1))
            while len(buf) < n:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
            body = bytes(buf[:n])
            del buf[:n]
            return body
        if b"\r\ntransfer-encoding: chunked" in lower:
            out = bytearray()
            while True:
                while b"\r\n" not in buf:
                    buf += sock.recv(65536)
                i = buf.index(b"\r\n")
                size = int(buf[:i].split(b";")[0], 16)
                need = i + 2 + size + 2
                while len(buf) < need:
                    buf += sock.recv(65536)
                out += buf[:need]
                del buf[:need]
                if size == 0:
                    return bytes(out)
        return b""

    def _serve(self, c: socket.socket):
        u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            u.connect(self.upstream)
        except OSError:
            c.close()
            return
        back = threading.Thread(target=self._pipe, args=(u, c), daemon=True)
        back.start()
        buf = bytearray()
        try:
            while True:
                head = self._read_head(buf, c)
                if head is None:
                    break
                line = head.split(b"\r\n", 1)[0].decode("latin1")
                method, target = line.split(" ")[:2]
                body = self._read_body(head, buf, c)
                rule = self._match(method, target)
                self.log.append((time.time(), method, target))
                if rule is not None:
                    rule.seen.append((method, target))
                    rule.hit.set()
                    if rule.action == "hold":
                        rule.go.wait()
                    elif rule.action == "delay":
                        time.sleep(float(rule.arg))
                    elif rule.action == "error":
                        msg = b'{"message":"hunt gate: injected error"}'
                        c.sendall(b"HTTP/1.1 %d Injected\r\nContent-Type: application/json\r\n"
                                  b"Content-Length: %d\r\n\r\n%s" % (int(rule.arg or 500), len(msg), msg))
                        continue
                    elif rule.action == "close":
                        break
                u.sendall(head + body)
                if b"\r\nupgrade:" in head.lower() or b"\r\nconnection: upgrade" in head.lower():
                    self._pipe(c, u, bytes(buf))
                    return
        except (OSError, ValueError):
            pass
        finally:
            for s in (c, u):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    @staticmethod
    def _pipe(a: socket.socket, b: socket.socket, first: bytes = b""):
        try:
            if first:
                b.sendall(first)
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            try:
                b.shutdown(socket.SHUT_WR)
            except OSError:
                pass
