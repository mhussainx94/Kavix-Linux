"""Unix-domain-socket IPC: JSON lines, caller identity from SO_PEERCRED (filled in by the kernel)."""
from __future__ import annotations

import json
import logging
import os
import socket
import struct
import threading

log = logging.getLogger("kavix.ipc")
MAX_LINE = 64 * 1024
MAX_CLIENTS = 16
IDLE_TIMEOUT = 5.0


class IPCError(Exception):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def peer_cred(sock: socket.socket) -> tuple[int, int, int]:
    pid, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return pid, uid, gid


def send(sock: socket.socket, obj: dict):
    sock.sendall((json.dumps(obj, default=str) + "\n").encode())


class LineReader:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.buf = b""

    def readline(self) -> bytes | None:
        while b"\n" not in self.buf:
            if len(self.buf) > MAX_LINE:
                raise IPCError("too_large", "line exceeds 64 KiB")
            chunk = self.sock.recv(65536)
            if not chunk:
                return None
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        if len(line) > MAX_LINE:
            raise IPCError("too_large", "line exceeds 64 KiB")
        return line


class Server:
    """Thread-per-client server (bounded). `handler(peer, op, args)` returns a result dict or raises IPCError.
    `on_subscribe(sock, peer, args)` registers a long-lived subscriber."""

    def __init__(self, path: str, handler, on_subscribe, stopping: threading.Event, heartbeat=None):
        self.path = path
        self.handler = handler
        self.on_subscribe = on_subscribe
        self.stopping = stopping
        self.heartbeat = heartbeat or (lambda: None)
        self.slots = threading.BoundedSemaphore(MAX_CLIENTS)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def bind(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        if os.path.exists(self.path):
            os.unlink(self.path)
        self.sock.bind(self.path)
        os.chmod(self.path, 0o666)   # every local user may connect; the protocol offers no privileged ops
        self.sock.listen(16)
        self.sock.settimeout(1.0)

    def serve(self):
        from kavix.daemon import set_thread_name
        set_thread_name("kx-ipc")
        while not self.stopping.is_set():
            self.heartbeat()
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                try:
                    send(conn, {"v": 1, "ok": False, "error": {"code": "busy", "message": "too many clients"}})
                finally:
                    conn.close()
                continue
            threading.Thread(target=self._client, args=(conn,), name="kx-ipc-client", daemon=True).start()
        self.sock.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def _client(self, conn: socket.socket):
        from kavix.daemon import set_thread_name
        set_thread_name("kx-ipc-client")
        keep = False
        try:
            peer = peer_cred(conn)
            conn.settimeout(IDLE_TIMEOUT)
            reader = LineReader(conn)
            while not self.stopping.is_set():
                try:
                    line = reader.readline()
                except socket.timeout:
                    break
                if line is None:
                    break
                rid = None
                try:
                    req = json.loads(line)
                    if not isinstance(req, dict) or "op" not in req:
                        raise IPCError("bad_request", "expected {op, args}")
                    rid = req.get("id")
                    op, args = req["op"], req.get("args") or {}
                    if op == "events.subscribe":
                        send(conn, {"v": 1, "id": rid, "ok": True, "result": {"subscribed": True}})
                        conn.settimeout(None)
                        self.on_subscribe(conn, peer, args)
                        keep = True
                        return
                    result = self.handler(peer, op, args)
                    send(conn, {"v": 1, "id": rid, "ok": True, "result": result})
                except IPCError as e:
                    send(conn, {"v": 1, "id": rid, "ok": False, "error": {"code": e.code, "message": e.message}})
                except (ValueError, TypeError) as e:
                    send(conn, {"v": 1, "id": rid, "ok": False, "error": {"code": "bad_request", "message": str(e)}})
        except (OSError, IPCError):
            pass
        finally:
            self.slots.release()
            if not keep:
                conn.close()


class Client:
    def __init__(self, path: str, timeout: float = 5.0):
        self.path = path
        self.timeout = timeout
        self._id = 0

    def _connect(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.path)
        except OSError as e:
            s.close()
            raise IPCError("unavailable", f"daemon not reachable at {self.path}: {e.strerror or e}")
        return s

    def request(self, op: str, args: dict | None = None) -> dict:
        self._id += 1
        with self._connect() as s:
            send(s, {"v": 1, "id": self._id, "op": op, "args": args or {}})
            line = LineReader(s).readline()
        if line is None:
            raise IPCError("unavailable", "daemon closed the connection")
        resp = json.loads(line)
        if not resp.get("ok"):
            e = resp.get("error", {})
            raise IPCError(e.get("code", "error"), e.get("message", ""))
        return resp.get("result", {})

    def subscribe(self, min_severity: str = "info"):
        s = self._connect()
        send(s, {"v": 1, "id": 1, "op": "events.subscribe", "args": {"min_severity": min_severity}})
        s.settimeout(None)
        reader = LineReader(s)
        try:
            ack = reader.readline()
            if ack is None:
                return
            while True:
                line = reader.readline()
                if line is None:
                    return
                msg = json.loads(line)
                if "event" in msg:
                    yield msg["event"]
        finally:
            s.close()
