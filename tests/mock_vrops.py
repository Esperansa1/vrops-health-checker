"""A fake vROps that follows the published suite-api schemas.

Used by the tests, and runnable for a local demo:  python tests/mock_vrops.py [port] [--broken]
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SELF = "vCenter Operations Adapter"


def node_stats(cpu: float, db_used: float) -> dict[str, float]:
    return {
        "cpu|allCpuCombined_percent": cpu,
        "disk|fileSystem:/|used": 40, "disk|fileSystem:/|available": 60, "disk|fileSystem:/|total": 105,
        "disk|fileSystem:/|files": 1000, "disk|fileSystem:/|filesFree": 900,
        "disk|fileSystem:/storage/db|used": db_used, "disk|fileSystem:/storage/db|available": 100 - db_used,
        "disk|fileSystem:/dev/shm|used": 99, "disk|fileSystem:/dev/shm|available": 1,
        "PercentLogStorageAvailable": 70,
        "mem|actualUsed": 24, "mem|used": 31, "mem|total": 32, "swap|used": 1, "swap|total": 10,
        "resourceLimit|openFiles": 100, "resourceLimit|openFilesMax": 1000,
        "resourceLimit|numProcesses": 10, "resourceLimit|numProcessesMax": 100,
        "device:sda|await": 4, "ntp|unreachableCount": 0,
    }


class MockVrops:
    def __init__(self) -> None:
        self.password = "secret"
        self.tokens: set[str] = set()
        self.logins = self.releases = 0
        self.connections: list = []
        self.fail: dict[str, int] = {}  # path -> HTTP status
        self.services = {"API": "OK", "ADMINUI": "OK", "CASSANDRA": "OK"}
        self.probe_empty = False
        self.resources: list[dict] = []
        self.stats: dict[str, dict[str, float]] = {}
        now = self.now()

        self.add("n1", "vRealize Operations Manager Node-vrops-a", "vC-Ops-Node", stats=node_stats(20, 50))
        self.add("n2", "vRealize Operations Manager Node-vrops-b", "vC-Ops-Node", stats=node_stats(35, 60))
        self.add("n3", "vRealize Operations Manager Node-cp1", "vC-Ops-Node", stats=node_stats(15, 10))
        self.add("ui", "vRealize Operations Manager UI-vrops-a", "vC-Ops-UI", stats={"ActiveSessionsCount": 12})
        self.add("api", "vRealize Operations Manager Suite API-vrops-a", "vC-Ops-Suite-API",
                 stats={"ActiveSessionsCount": 5})
        self.add("wd", "vRealize Operations Manager Watchdog-vrops-a", "vC-Ops-Watchdog",
                 stats={"Service:analytics|Restarts": 0})
        self.add("vm2", "site-cp1", "VirtualMachine", "VMWARE",
                 {"cpu|usage_average": 22, "guestfilesystem:/|percentage": 33,
                  "guestfilesystem:/storage/log|percentage": 44})

        self.collectors = [
            {"id": "1", "name": "vrops-a", "state": "UP", "local": True, "type": "INTERNAL", "lastHeartbeat": now},
            {"id": "2", "name": "cp1", "state": "UP", "local": False, "type": "CLOUD_PROXY", "lastHeartbeat": now},
            {"id": "3", "name": "site-cp1", "state": "UP", "local": False, "type": "UNIFIED_CLOUD_PROXY",
             "lastHeartbeat": now},
        ]
        self.adapters: list[dict] = []
        self.add_adapter("a1", "vc-prod", 2, 5000)
        self.add_adapter("a2", "vc-dev", 2, 700)
        self.add_adapter("a3", "nsx-prod", 3, 900, kind="NSXTAdapter")

    @staticmethod
    def now() -> int:
        return int(time.time() * 1000)

    def add(self, rid, name, kind, adapter_kind=SELF, stats=None, state="STARTED", status="DATA_RECEIVING"):
        self.resources.append({
            "identifier": rid,
            "resourceKey": {"name": name, "adapterKindKey": adapter_kind, "resourceKindKey": kind},
            "resourceStatusStates": [{"adapterInstanceId": rid, "resourceState": state, "resourceStatus": status}],
        })
        self.stats[rid] = stats or {}

    def add_adapter(self, aid, name, collector, metrics, kind="VMWARE"):
        self.adapters.append({
            "id": aid, "collectorId": collector, "monitoringInterval": 5,
            "resourceKey": {"name": name, "adapterKindKey": kind, "resourceKindKey": f"{kind} Adapter Instance"},
            "numberOfMetricsCollected": metrics, "numberOfResourcesCollected": metrics // 10,
            "lastCollected": self.now(),
        })
        self.add(aid, name, f"{kind} Adapter Instance", kind, {"summary|x": 1})

    def set_state(self, rid, state=None, status=None):
        entry = next(r for r in self.resources if r["identifier"] == rid)["resourceStatusStates"][0]
        entry["resourceState"] = state or entry["resourceState"]
        entry["resourceStatus"] = status or entry["resourceStatus"]

    def break_everything(self) -> None:
        self.stats["n1"].update(node_stats(97, 95))
        self.stats["n1"].update({"mem|actualUsed": 31, "swap|used": 8, "resourceLimit|openFiles": 950,
                                 "resourceLimit|numProcesses": 95, "device:sda|await": 200,
                                 "ntp|unreachableCount": 2, "FPing|Packet Loss|Average": 30,
                                 "disk|fileSystem:/|filesFree": 10})
        self.stats["n2"].clear()
        self.stats["ui"]["ActiveSessionsCount"] = 400
        self.services["CASSANDRA"] = "Error"
        self.collectors[1].update(state="DOWN", lastHeartbeat=self.now() - 7_200_000)
        for a in self.adapters[:2]:
            a.update(numberOfMetricsCollected=0, numberOfResourcesCollected=0, lastCollected=self.now() - 7_200_000)
        self.set_state("a1", status="ERROR")
        self.set_state("a3", state="STOPPED")
        self.probe_empty = True

    # -- API -----------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, body: dict, token: str | None):
        if path in self.fail:
            return self.fail[path], {}
        if path == "auth/token/acquire":
            if body.get("password") != self.password:
                return 401, {}
            self.logins += 1
            new = f"token-{self.logins}"
            self.tokens.add(new)
            return 200, {"token": new, "validity": 0}
        if token not in self.tokens:
            return 401, {}
        page = {k: int(query.get(k, [d])[0]) for k, d in (("page", 0), ("pageSize", 1000))}
        if path == "auth/token/release":
            self.releases += 1
            self.tokens.discard(token)
            return 200, {}
        if path == "versions/current":
            return 200, {"releaseName": "VMware Aria Operations 8.18.0"}
        if path == "deployment/node/status":
            return 200, {"status": "ONLINE", "systemTime": self.now()}
        if path == "deployment/node/services/info":
            healthy = all(h == "OK" for h in self.services.values())
            return (200 if healthy else 503), {
                "service": [{"name": n, "health": h} for n, h in self.services.items()]}
        if path == "collectors":
            return 200, {"collector": self.collectors}
        if path == "adapters":
            return 200, {"adapterInstancesInfoDto": self.adapters}
        if path == "resources/query" and method == "POST":
            found = [r for r in self.resources if self._matches(r, body)]
            start = page["page"] * page["pageSize"]
            return 200, {"pageInfo": {**page, "totalCount": len(found)},
                         "resourceList": found[start:start + page["pageSize"]]}
        if path == "resources/stats/latest/query":
            return 200, self._stats(body["resourceId"], None)
        if path == "resources/stats/query":
            return 200, {"values": []} if self.probe_empty else self._stats(body["resourceId"], body["statKey"])
        if path.startswith("resources/") and path.endswith("/statkeys"):
            return 200, {"stat-key": [{"key": k} for k in self.stats[path.split("/")[1]]]}
        return 404, {}

    @staticmethod
    def _matches(res: dict, q: dict) -> bool:
        key, state = res["resourceKey"], res["resourceStatusStates"][0]
        return all(
            field not in q or value in q[field]
            for field, value in {
                "adapterKind": key["adapterKindKey"], "resourceKind": key["resourceKindKey"], "name": key["name"],
                "resourceId": res["identifier"], "resourceState": state["resourceState"],
                "resourceStatus": state["resourceStatus"]}.items())

    def _stats(self, ids: list[str], keys: list[str] | None) -> dict:
        return {"values": [
            {"resourceId": rid, "stat-list": {"stat": [
                {"statKey": {"key": k}, "timestamps": [self.now() - 60_000], "data": [v]}
                for k, v in self.stats[rid].items() if keys is None or k in keys]}}
            for rid in ids if self.stats.get(rid)]}

    def serve(self, port: int = 0, host: str = "127.0.0.1") -> ThreadingHTTPServer:
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"  # keep connections open, as vROps does
            disable_nagle_algorithm = True

            def setup(self):
                super().setup()
                mock.connections.append(self.connection)

            def _do(self):
                url = urlparse(self.path)
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                token = (self.headers.get("Authorization") or "").removeprefix("vRealizeOpsToken ")
                status, body = mock.handle(self.command, url.path.removeprefix("/suite-api/api/"),
                                           parse_qs(url.query), json.loads(raw or b"{}"), token)
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _do

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        return server

    def stop(self, server: ThreadingHTTPServer) -> None:
        server.shutdown()
        server.server_close()
        for conn in self.connections:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # already closed


if __name__ == "__main__":
    vrops = MockVrops()
    if "--broken" in sys.argv:
        vrops.break_everything()
    ports = [int(a) for a in sys.argv[1:] if a.isdigit()]
    print("mock vROps on port", vrops.serve(ports[0] if ports else 8080, "0.0.0.0").server_address[1], flush=True)
    while True:  # keep the healthy parts fresh
        time.sleep(20)
        if "--broken" not in sys.argv:
            for item in vrops.collectors:
                item["lastHeartbeat"] = vrops.now()
            for item in vrops.adapters:
                item["lastCollected"] = vrops.now()
