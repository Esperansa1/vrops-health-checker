"""Is vROps reachable, does it accept our login, and does its API answer?"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from ..client import AuthError, VropsClient, VropsError
from ..config import Config
from ..metrics import Result

log = logging.getLogger(__name__)


def run(client: VropsClient, cfg: Config, out: Result) -> None:
    start = time.monotonic()
    try:
        version = client.get("versions/current")
    except AuthError as exc:
        log.error("vROps login failed: %s", exc)
        out.add("vrops_up", 0)
        out.add("vrops_login_success", 0)
    except VropsError as exc:
        log.error("vROps is not available: %s", exc)
        out.add("vrops_up", 0)
        # vrops_login_success stays absent: the credentials were not judged.
    else:
        out.add("vrops_up", 1)
        out.add("vrops_login_success", 1)
        out.add("vrops_api_latency_seconds", time.monotonic() - start)
        out.add("vrops_info", 1, version=version.get("releaseName") or "unknown")

    endpoints = list(dict.fromkeys(cfg.vrops.endpoints))
    if endpoints:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for url, up in zip(endpoints, pool.map(lambda u: _responds(client, u), endpoints)):
                out.add("vrops_endpoint_up", up, endpoint=url)


def _responds(client: VropsClient, url: str) -> bool:
    try:
        resp = requests.get(url, verify=client.verify, timeout=client.cfg.timeout_seconds, stream=True)
        resp.close()
    except requests.RequestException as exc:
        log.warning("endpoint %s does not answer: %s", url, exc)
        return False
    return resp.status_code < 500
