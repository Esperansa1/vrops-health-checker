"""Receives the vROps User Activity Audit over syslog and attributes logins to users.

vROps publishes session totals only; the audit log is where user names and client IPs are.
Broadcom does not document the line format, so every field is found by a configurable
regular expression, and lines without a user are counted as `unparsed`.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socketserver
import threading
import time
from collections import Counter, OrderedDict, deque

from .config import SyslogConfig
from .metrics import Result

log = logging.getLogger(__name__)

MAX_LINE = 65536
MAX_TRACKED = 50_000
RESULTS = ("login", "logout", "login_failed", "activity", "unparsed", "rejected")


class AuditTracker:
    def __init__(self, cfg: SyslogConfig, clock=time.time):
        self.cfg = cfg
        self.clock = clock
        self._lock = threading.Lock()
        self._re = {name: re.compile(getattr(cfg, f"{name}_regex"))
                    for name in ("user", "client_ip", "session", "login", "logout", "failure")}
        self._logins: deque[tuple[float, str, str]] = deque(maxlen=MAX_TRACKED)
        self._sessions: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._counts = Counter({r: 0 for r in RESULTS})
        self._last_message = clock()

    def reject(self) -> None:
        with self._lock:
            self._counts["rejected"] += 1

    def handle(self, line: str) -> str:
        fields = {name: self._re[name].search(line) for name in ("user", "client_ip", "session")}
        now = self.clock()
        with self._lock:
            self._last_message = now
            if not fields["user"]:
                self._counts["unparsed"] += 1
                if self._counts["unparsed"] == 1:
                    log.warning("audit line without a user, check syslog.*_regex: %.300r", line)
                return "unparsed"
            user = fields["user"].group(1).lower()
            ip = fields["client_ip"].group(1) if fields["client_ip"] else ""
            session = fields["session"].group(1) if fields["session"] else ""
            if self._re["logout"].search(line):
                result = "logout"
            elif self._re["login"].search(line):
                result = "login_failed" if self._re["failure"].search(line) else "login"
            else:
                result = "activity"
            self._counts[result] += 1
            if result == "login":
                self._logins.append((now, user, ip))
            if session:
                key = (user, session)
                self._sessions.pop(key, None)
                if result in ("login", "activity"):
                    self._sessions[key] = now  # most recently used last
                    if len(self._sessions) > MAX_TRACKED:
                        self._sessions.popitem(last=False)
            return result

    def result(self) -> Result:
        out = Result()
        now = self.clock()
        with self._lock:
            while self._logins and self._logins[0][0] < now - 60 * self.cfg.window_minutes:
                self._logins.popleft()
            while self._sessions:
                key, seen = next(iter(self._sessions.items()))
                if seen >= now - 60 * self.cfg.session_idle_minutes:
                    break
                del self._sessions[key]
            logins = Counter((user, ip) for _, user, ip in self._logins)
            open_sessions = Counter(user for user, _ in self._sessions)
            counts = dict(self._counts)
            age = max(0.0, now - self._last_message)
        # Only the top users become labels, so an attacker cannot flood Prometheus.
        for (user, ip), count in logins.most_common(self.cfg.top_users):
            out.add("vrops_user_recent_logins", count, user=user, client_ip=ip)
        for user, count in open_sessions.most_common(self.cfg.top_users):
            out.add("vrops_user_open_sessions", count, user=user)
        for result, count in counts.items():
            out.add("vrops_audit_messages", count, result=result)
        out.add("vrops_audit_last_message_age_seconds", age)
        return out


class SyslogServer:
    """Listens on UDP and TCP (newline or octet-counted framing) on the same port."""

    def __init__(self, cfg: SyslogConfig, tracker: AuditTracker):
        networks = [ipaddress.ip_network(n, strict=False) for n in cfg.allowed_sources]

        def allowed(address: str) -> bool:
            if not networks or any(ipaddress.ip_address(address) in n for n in networks):
                return True
            tracker.reject()
            return False

        def feed(data: bytes) -> None:
            text = data.decode("utf-8", "replace").strip("\r\n\0 ")
            if text:
                tracker.handle(text)

        class Udp(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                if allowed(self.client_address[0]):
                    feed(self.request[0])

        class Tcp(socketserver.StreamRequestHandler):
            timeout = 3600

            def handle(self) -> None:
                if not allowed(self.client_address[0]):
                    return
                try:
                    while line := self._next():
                        feed(line)
                except OSError:
                    pass

            def _next(self) -> bytes:
                digits = b""
                while (char := self.rfile.read(1)).isdigit() and len(digits) < 6:
                    digits += char
                if digits and char == b" ":
                    return self.rfile.read(min(int(digits), MAX_LINE)) or b""
                if char == b"\n":
                    return digits + char
                return digits + char + self.rfile.readline(MAX_LINE) if char else digits

        class UdpServer(socketserver.UDPServer):
            max_packet_size = MAX_LINE

        class TcpServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.tcp = TcpServer((cfg.listen, cfg.port), Tcp)
        self.port = self.tcp.server_address[1]
        self.udp = UdpServer((cfg.listen, self.port), Udp)

    def start(self) -> None:
        for server in (self.udp, self.tcp):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        for server in (self.udp, self.tcp):
            server.shutdown()
            server.server_close()
