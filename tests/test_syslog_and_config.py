import logging
import socket
import time

import pytest

from vrops_health.config import ConfigError, EnvSettings, SyslogConfig, load
from vrops_health.metrics import Store
from vrops_health.runner import Runner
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


@pytest.fixture
def setenv(monkeypatch):
    for name in EnvSettings.model_fields:
        monkeypatch.delenv(f"VROPS_{name.upper()}", raising=False)

    def set_all(**values):
        for name, value in values.items():
            monkeypatch.setenv(f"VROPS_{name}", str(value))

    return set_all


CONNECTION = {"HOST": "vrops.lab", "USERNAME": "u", "PASSWORD": "p"}


def test_config_example_is_valid(setenv):
    setenv(PASSWORD="p")
    cfg = load("config.example.yml")
    assert not cfg.vrops.verify_tls and cfg.vrops.password == "p"


def test_config_errors(tmp_path, setenv):
    with pytest.raises(ConfigError, match="vrops.host is required"):
        load()
    setenv(**CONNECTION)
    path = tmp_path / "c.yml"
    for text in ("nope: 1", "vrops: {hots: x}", "thresholds: {cpu: 1}", "port: abc", "vrops: {verify_tls: 'no'}",
                 "intervals: {nodes: 0}", "log_level: loud"):
        path.write_text(text)
        with pytest.raises(ConfigError):
            load(str(path))


def test_environment_overrides_the_file(tmp_path, setenv):
    path = tmp_path / "c.yml"
    path.write_text("vrops: {host: from-file, username: from-file, auth_source: AD}\nthresholds: {sessions_active: 7}")
    setenv(CONFIG=path, HOST="from-env", PASSWORD="p", VERIFY_TLS="true", LOG_LEVEL="debug", USERNAME="")
    cfg = load()
    assert (cfg.vrops.host, cfg.vrops.username, cfg.vrops.auth_source) == ("from-env", "from-file", "AD")
    assert cfg.vrops.verify_tls is True and cfg.log_level == "DEBUG"
    assert cfg.thresholds["sessions_active"] == 7
    assert cfg.thresholds["disk_used_percent_critical"] == 90


def test_invalid_environment_value_is_named_but_not_shown(setenv):
    setenv(**CONNECTION, VERIFY_TLS="hunter2")
    with pytest.raises(ConfigError, match="VROPS_VERIFY_TLS") as error:
        load()
    assert "hunter2" not in str(error.value)


def test_password_file(tmp_path, setenv):
    (tmp_path / "pw").write_text("s3cret\n")
    setenv(**{**CONNECTION, "PASSWORD": ""}, PASSWORD_FILE=tmp_path / "pw")
    cfg = load()
    assert cfg.vrops.password == "s3cret"
    assert "s3cret" not in repr(cfg)


def test_logs_show_logins_and_recovery_but_no_secrets(env, caplog):
    caplog.set_level(logging.DEBUG)
    runner = Runner(env.cfg, env.client, Store("lab"))
    env.vrops.fail["adapters"] = 500
    runner.run_check("collectors")
    env.vrops.fail.clear()
    runner.run_check("collectors")
    assert "logged in to vROps as u" in caplog.text
    assert "check collectors failed" in caplog.text
    assert "check collectors works again" in caplog.text
    assert "secret" not in caplog.text and "token-1" not in caplog.text
