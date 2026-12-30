import shutil
import ssl
import subprocess

import pytest
import requests

from vrops_health.checks.nodes import match_proxies, parse_node, split_key
from vrops_health.client import AuthError, VropsClient, VropsError
from vrops_health.config import VropsConfig
from vrops_health.metrics import Result, Store
from vrops_health.runner import Runner

NODE_A = "vRealize Operations Manager Node-vrops-a"


def test_availability(env):
    out = env.run("availability")
    assert env.value(out, "vrops_up") == 1
    assert env.value(out, "vrops_login_success") == 1
    assert env.value(out, "vrops_info", "VMware Aria Operations 8.18.0") == 1


def test_wrong_password_is_reported_and_not_hammered(env):
    env.client.cfg.password = "wrong"
    out = env.run("availability")
    assert env.value(out, "vrops_up") == 0
    assert env.value(out, "vrops_login_success") == 0
    env.client.cfg.password = "secret"  # would work now, but the backoff still holds
    with pytest.raises(AuthError):
        env.run("nodes")
    assert env.vrops.logins == 0


def test_unreachable_is_not_a_credentials_problem(env):
    env.cfg.vrops.endpoints = [env.cfg.vrops.host]
    assert env.value(env.run("availability"), "vrops_endpoint_up") == 1
    env.vrops.stop(env.server)
    out = env.run("availability")
    assert env.value(out, "vrops_up") == 0
    assert env.value(out, "vrops_login_success") is None
    assert env.value(out, "vrops_endpoint_up") == 0


def test_one_session_is_reused_and_released(env):
    for check in ("availability", "services", "nodes", "collectors", "metric_probe") * 2:
        env.run(check)
    assert env.vrops.logins == 1
    env.vrops.tokens.clear()  # expired on the server
    env.run("nodes")
    assert env.vrops.logins == 2
    env.client.close()
    assert not env.vrops.tokens


def test_connection_is_reused(env):
    for _ in range(3):
        env.run("nodes")
    assert len(env.vrops.connections) == 1


def test_401_logs_in_once_and_retries_once(env):
    env.vrops.fail["collectors"] = 401  # stays 401 with a fresh token
    with pytest.raises(VropsError):
        env.client.get("collectors")
    assert env.vrops.logins == 2


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")
def test_tls_verification_is_off_unless_enabled(env, tmp_path, monkeypatch):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    env.server.socket = context.wrap_socket(env.server.socket, server_side=True)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", requests.certs.where())  # must not switch verification back on

    def fetch(**settings):
        port = env.server.server_address[1]
        client = VropsClient(VropsConfig(host=f"localhost:{port}", username="u", password="secret", **settings))
        try:
            return client.get("versions/current")
        finally:
            client.close()

    assert fetch()
    with pytest.raises(VropsError, match="CERTIFICATE_VERIFY_FAILED"):
        fetch(verify_tls=True)
    assert fetch(verify_tls=True, ca_file=str(cert))


def test_services_503_is_an_answer(env):
    assert env.value(env.run("services"), "vrops_services_healthy") == 1
    env.vrops.services["API"] = "Error"
    out = env.run("services")
    assert env.value(out, "vrops_services_healthy") == 0
    assert env.value(out, "vrops_service_healthy", "API") == 0
    assert env.value(out, "vrops_service_healthy", "ADMINUI") == 1
    env.vrops.fail["deployment/node/status"] = 503
    assert env.value(env.run("services"), "vrops_node_online") == 0
    env.vrops.fail["deployment/node/status"] = 500
    with pytest.raises(VropsError):
        env.run("services")


def test_node_cpu_and_mounts(env):
    out = env.run("nodes")
    disk = "vrops_node_disk_used_percent"
    assert env.value(out, "vrops_node_cpu_used_percent", NODE_A) == 20
    assert env.value(out, disk, NODE_A, "/") == 40  # used / (used + available)
    assert env.value(out, disk, NODE_A, "/storage/db") == 50
    assert env.value(out, disk, NODE_A, "/storage/log") == 30  # from PercentLogStorageAvailable
    assert env.value(out, disk, NODE_A, "/dev/shm") is None
    assert env.value(out, "vrops_node_memory_used_percent", NODE_A) == 75
    assert env.value(out, "vrops_node_inodes_used_percent", NODE_A) == 10


def test_cloud_proxies_use_own_data_or_their_vm(env):
    out = env.run("nodes")
    assert env.value(out, "vrops_node_cpu_used_percent", "cp1", "cloud_proxy", "self") == 15
    assert env.value(out, "vrops_node_cpu_used_percent", "site-cp1", "cloud_proxy", "vm") == 22
    assert env.value(out, "vrops_node_disk_used_percent", "site-cp1", "/storage/log") == 44
    assert env.value(out, "vrops_node_reporting", "cp1") == 1
    assert env.value(out, "vrops_node_reporting", "site-cp1") == 1
    del env.vrops.stats["n3"]["cpu|allCpuCombined_percent"]  # disks remain; no VM is named cp1
    assert env.value(env.run("nodes"), "vrops_node_reporting", "cp1") == 0
    env.vrops.stats["vm2"].clear()
    assert env.value(env.run("nodes"), "vrops_node_reporting", "site-cp1") == 0


def test_silent_node_and_missing_sessions_are_visible(env):
    env.vrops.stats["n2"].clear()
    env.vrops.stats["ui"].clear()
    env.vrops.stats["api"].clear()
    out = env.run("nodes")
    assert env.value(out, "vrops_node_reporting", "vRealize Operations Manager Node-vrops-b") == 0
    assert env.value(out, "vrops_signal_available", "sessions") == 0


def test_sessions(env):
    out = env.run("nodes")
    assert env.value(out, "vrops_sessions_active", "vC-Ops-UI") == 12
    assert env.value(out, "vrops_sessions_active", "vC-Ops-Suite-API") == 5


def test_collectors(env):
    out = env.run("collectors")
    assert env.value(out, "vrops_collector_metrics_collected", "cp1") == 5700
    assert env.value(out, "vrops_collector_metrics_collected", "vrops-a") is None  # runs no adapters
    assert env.value(out, "vrops_collector_adapters", "vrops-a") == 0
    assert env.value(out, "vrops_adapter_healthy", "vc-prod") == 1


def test_proxy_that_collects_nothing(env):
    for a in env.vrops.adapters[:2]:
        a["numberOfMetricsCollected"] = 0
    env.vrops.adapters[0]["lastCollected"] -= 3_600_000
    out = env.run("collectors")
    assert env.value(out, "vrops_collector_up", "cp1") == 1  # up, and still broken
    assert env.value(out, "vrops_collector_metrics_collected", "cp1") == 0
    assert env.value(out, "vrops_adapter_missed_collections", "vc-prod") == pytest.approx(12, abs=0.1)


def test_stopped_adapter_is_not_a_fault(env):
    env.vrops.set_state("a3", state="STOPPED")
    env.vrops.adapters[2]["numberOfMetricsCollected"] = 0
    out = env.run("collectors")
    assert env.value(out, "vrops_adapter_running", "nsx-prod") == 0
    assert env.value(out, "vrops_adapter_metrics_collected", "nsx-prod") is None
    assert env.value(out, "vrops_collector_adapters", "site-cp1") == 0


def test_missing_metric_counts_are_not_zero(env):
    for a in env.vrops.adapters:
        del a["numberOfMetricsCollected"], a["numberOfResourcesCollected"]
    out = env.run("collectors")
    assert env.value(out, "vrops_collector_metrics_collected", "cp1") is None
    assert env.value(out, "vrops_signal_available", "adapter_counts") == 0


def test_metric_probe(env):
    out = env.run("metric_probe")
    assert env.value(out, "vrops_metric_probe_success_ratio") == 1
    assert env.value(out, "vrops_metric_probe_data_age_seconds") == pytest.approx(60, abs=5)
    env.vrops.probe_empty = True
    out = env.run("metric_probe")
    assert env.value(out, "vrops_metric_probe_success_ratio") == 0
    assert env.value(out, "vrops_metric_probe_data_age_seconds") is None


def test_failed_check_drops_old_values(env):
    store = Store("lab")
    runner = Runner(env.cfg, env.client, store)

    def series():
        return {(s.name, *s.labels.values()): s.value for f in store.collect() for s in f.samples}

    assert runner.run_check("collectors")
    assert ("vrops_collector_up", "lab", "cp1", "CLOUD_PROXY", "false") in series()
    env.vrops.fail["adapters"] = 500
    assert not runner.run_check("collectors")
    after = series()
    assert after[("vrops_check_success", "lab", "collectors")] == 0
    assert not any(k[0].startswith("vrops_collector") for k in after)


@pytest.mark.parametrize("key, expected", [
    ("disk|fileSystem:/storage/db|used", ("disk|fileSystem|used", "/storage/db")),
    ("disk:/|fileSystem|used", ("disk|fileSystem|used", "/")),
    ("disk|fileSystem|/storage/db|used", ("disk|fileSystem|used", "/storage/db")),
    ("disk|fileSystem|used", ("disk|fileSystem|used", "")),
    ("ActiveSessionsCount", ("ActiveSessionsCount", "")),
])
def test_split_key(key, expected):
    assert split_key(key) == expected


def test_disk_percent_without_mount_data():
    import re
    never = re.compile(r"(?!)")
    assert parse_node({"PercentDBStorageAvailable": 5}, never).disks == {"/storage/db": 95}
    assert parse_node({"disk|db|used": 3, "disk|db|total": 4}, never).disks == {"/storage/db": 75}
    assert parse_node({}, never).disks == {}


def test_match_proxies():
    nodes = ["Node-cp1", "Node-site-cp1", "Node-cp10", "Node-cp1.corp.local"]
    assert match_proxies(nodes, ["cp1", "site-cp1"]) == {
        "Node-cp1": "cp1", "Node-site-cp1": "site-cp1", "Node-cp1.corp.local": "cp1"}


def test_result_rejects_wrong_labels_and_duplicates():
    out = Result()
    with pytest.raises(ValueError):
        out.add("vrops_up", 1, node="x")
    out.add("vrops_up", 1)
    out.add("vrops_up", 0)
    assert list(out.samples.values()) == [1]
