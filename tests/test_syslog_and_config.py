import socket
import time

import pytest

from vrops_health.config import ConfigError, SyslogConfig, load
from vrops_health.syslog import AuditTracker, SyslogServer


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def samples(tracker):
    return {(n, *ls): v for (n, ls), v in tracker.result().samples.items()}


def line(user, ip, session, message):
    return f'<14>vrops-a audit: User Name="{user}", Client IP={ip}, Session={session}, Category=AUTH, Message={message}'


def test_spammer_is_named_and_expires():
    clock = Clock()
    tracker = AuditTracker(SyslogConfig(), clock)
    for i in range(30):
        assert tracker.handle(line("CORP\\Script", "10.0.0.9", f"s{i}", "Login")) == "login"
    tracker.handle(line("alice", "10.0.0.5", "a1", "Logged in"))
    got = samples(tracker)
    assert got[("vrops_user_recent_logins", "corp\\script", "10.0.0.9")] == 30
    assert got[("vrops_user_open_sessions", "corp\\script")] == 30
    assert got[("vrops_user_open_sessions", "alice")] == 1

    assert tracker.handle(line("alice", "10.0.0.5", "a1", "Logout")) == "logout"
    assert ("vrops_user_open_sessions", "alice") not in samples(tracker)
    clock.now += 11 * 60  # past the login window, within the idle time
    got = samples(tracker)
    assert ("vrops_user_recent_logins", "corp\\script", "10.0.0.9") not in got
    assert got[("vrops_user_open_sessions", "corp\\script")] == 30
    clock.now += 20 * 60
    assert ("vrops_user_open_sessions", "corp\\script") not in samples(tracker)


def test_failures_and_unparsed_lines():
    tracker = AuditTracker(SyslogConfig())
    assert tracker.handle("userName=bob clientIp=fe80::1 message=Login failed") == "login_failed"
    assert tracker.handle("something else entirely") == "unparsed"
    got = samples(tracker)
    assert got[("vrops_audit_messages", "unparsed")] == 1
    assert not any(k[0] == "vrops_user_recent_logins" for k in got)


def test_user_labels_are_capped():
    tracker = AuditTracker(SyslogConfig(top_users=5))
    for i in range(100):
        tracker.handle(line(f"u{i}", "10.0.0.1", f"s{i}", "Login"))
    assert sum(k[0] == "vrops_user_recent_logins" for k in samples(tracker)) == 5


@pytest.mark.parametrize("sources, expected", [([], 4), (["10.0.0.0/8"], 0)])
def test_server_udp_and_tcp(sources, expected):
    cfg = SyslogConfig(listen="127.0.0.1", port=0, allowed_sources=sources)
    tracker = AuditTracker(cfg)
    server = SyslogServer(cfg, tracker)
    server.start()
    try:
        msg = line("eve", "10.1.1.1", "x", "Login").encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(msg, ("127.0.0.1", server.port))
        with socket.create_connection(("127.0.0.1", server.port)) as s:
            try:
                s.sendall(msg + b"\n" + b"%d " % len(msg) + msg + msg + b"\n")
            except OSError:
                pass  # rejected
        deadline = time.time() + 5
        while time.time() < deadline:
            got = samples(tracker)
            if got.get(("vrops_user_recent_logins", "eve", "10.1.1.1"), 0) == 4 or got[("vrops_audit_messages", "rejected")] == 2:
                break
            time.sleep(0.02)
        assert got.get(("vrops_user_recent_logins", "eve", "10.1.1.1"), 0) == expected
    finally:
        server.stop()


ENV = {"VROPS_HOST": "vrops.lab", "VROPS_USERNAME": "u", "VROPS_PASSWORD": "p"}


def test_config_example_is_valid():
    cfg = load("config.example.yml", {"VROPS_PASSWORD": "p"})
    assert not cfg.vrops.verify_tls and cfg.vrops.password == "p"


def test_config_errors(tmp_path):
    path = tmp_path / "c.yml"
    for text in ("nope: 1", "vrops: {hots: x}", "thresholds: {cpu: 1}", "port: abc", "vrops: {verify_tls: 'no'}",
                 "intervals: {nodes: 0}"):
        path.write_text(text)
        with pytest.raises(ConfigError):
            load(str(path), ENV)
    with pytest.raises(ConfigError):
        load(None, {})


def test_config_password_file_and_threshold_override(tmp_path):
    (tmp_path / "pw").write_text("s3cret\n")
    (tmp_path / "c.yml").write_text("thresholds: {sessions_active: 7}")
    cfg = load(str(tmp_path / "c.yml"), {**ENV, "VROPS_PASSWORD": "", "VROPS_PASSWORD_FILE": str(tmp_path / "pw")})
    assert cfg.vrops.password == "s3cret"
    assert cfg.thresholds["sessions_active"] == 7
    assert cfg.thresholds["disk_used_percent_critical"] == 90
