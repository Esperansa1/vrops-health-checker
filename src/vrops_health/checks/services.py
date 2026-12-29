"""Node status and the health of each vROps service."""

from ..client import ApiError, VropsClient
from ..config import Config
from ..metrics import Result


def run(client: VropsClient, cfg: Config, out: Result) -> None:
    # Both endpoints use HTTP 503 to say "not healthy", so 503 is an answer here.
    resp = client.raw("GET", "deployment/node/status")
    if resp.status_code not in (200, 503):
        raise ApiError(resp.status_code, f"deployment/node/status: HTTP {resp.status_code}")
    online = resp.status_code == 200 and _body(resp).get("status") == "ONLINE"
    out.add("vrops_node_online", online)

    resp = client.raw("GET", "deployment/node/services/info")
    if resp.status_code not in (200, 503):
        raise ApiError(resp.status_code, f"deployment/node/services/info: HTTP {resp.status_code}")
    health = {s["name"]: s.get("health") == "OK" for s in _body(resp).get("service") or []}
    out.add("vrops_services_healthy", resp.status_code == 200 and all(health.values()))
    for name, ok in health.items():
        out.add("vrops_service_healthy", ok, service=name)


def _body(resp) -> dict:
    try:
        body = resp.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}
