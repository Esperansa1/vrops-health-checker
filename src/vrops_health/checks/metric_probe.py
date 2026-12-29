"""Pick random metrics of random objects and verify that vROps returns data for them.

One random metric can be empty for good reasons, so several are drawn and the share
that returned data is exported.
"""

from __future__ import annotations

import logging
import random
import re
import time

from ..client import VropsClient, VropsError
from ..config import Config
from ..metrics import Result

log = logging.getLogger(__name__)


def run(client: VropsClient, cfg: Config, out: Result) -> None:
    probe = cfg.metric_probe
    exclude = re.compile(probe.exclude_key_regex or r"(?!)")
    query: dict = {"resourceStatus": ["DATA_RECEIVING"], "resourceState": ["STARTED"]}
    if probe.adapter_kinds:
        query["adapterKind"] = probe.adapter_kinds
    first = client.post("resources/query", query, page=0, pageSize=1)
    total = (first.get("pageInfo") or {}).get("totalCount") or 0

    ok = points = 0
    slowest = 0.0
    newest = None
    for _ in range(probe.samples if total else 0):
        target = "no object"
        try:
            page = client.post("resources/query", query, page=random.randrange(total), pageSize=1)
            resource = (page.get("resourceList") or [None])[0]
            if not resource:
                continue
            target = resource["resourceKey"]["name"]
            stat_keys = client.get(f"resources/{resource['identifier']}/statkeys").get("stat-key") or []
            keys = [k["key"] for k in stat_keys if not exclude.search(k["key"])]
            if not keys:
                log.warning("metric probe: %s has no metrics", target)
                continue
            key = random.choice(keys)
            target = f"{target} / {key}"
            end = int(time.time() * 1000)
            start = time.monotonic()
            data = client.post("resources/stats/query", {
                "resourceId": [resource["identifier"]], "statKey": [key],
                "begin": end - probe.window_minutes * 60_000, "end": end, "rollUpType": "NONE",
            })
            slowest = max(slowest, time.monotonic() - start)
        except VropsError as exc:
            log.warning("metric probe: %s failed: %s", target, exc)
            continue
        stamps = [
            ts for value in data.get("values") or []
            for stat in (value.get("stat-list") or {}).get("stat") or [] if stat.get("data")
            for ts in stat.get("timestamps") or []
        ]
        log.info("metric probe: %s returned %d points", target, len(stamps))
        if stamps:
            ok += 1
            points += len(stamps)
            newest = max(newest or 0, *stamps)

    out.add("vrops_metric_probe_success_ratio", ok / probe.samples)
    out.add("vrops_metric_probe_datapoints", points)
    if ok:
        out.add("vrops_metric_probe_latency_seconds", slowest)
        out.add("vrops_metric_probe_data_age_seconds", max(0.0, time.time() - newest / 1000))
