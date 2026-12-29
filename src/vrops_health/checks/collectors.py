"""Collectors, Cloud Proxies and the adapter instances that run on them."""

from __future__ import annotations

import logging
import re
import time

from ..client import VropsClient
from ..config import Config
from ..metrics import Result

log = logging.getLogger(__name__)

_NO_STATUS = {None, "", "NONE", "UNKNOWN"}


def run(client: VropsClient, cfg: Config, out: Result) -> None:
    skip_collector = re.compile(cfg.collectors.exclude_collector_regex or r"(?!)")
    skip_adapter = re.compile(cfg.collectors.exclude_adapter_regex or r"(?!)")
    now_ms = time.time() * 1000

    collectors = [c for c in client.get("collectors").get("collector") or []]
    owner = {aid: str(c["id"]) for c in collectors for aid in c.get("adapterInstanceIds") or []}
    adapters = client.get("adapters").get("adapterInstancesInfoDto") or []
    states = _states(client, [a["id"] for a in adapters if a.get("id")])

    collectors = [c for c in collectors if not skip_collector.search(c.get("name") or "")]
    names = {str(c["id"]): c.get("name") or f"collector-{c['id']}" for c in collectors}
    seen: set[str] = set()
    for cid, name in names.items():  # keep series unique
        if name in seen:
            names[cid] = f"{name} ({cid})"
        seen.add(names[cid])

    running: dict[str, list[dict]] = {cid: [] for cid in names}
    counts_seen = False
    for adapter in adapters:
        key = adapter.get("resourceKey") or {}
        name, aid = key.get("name") or "unknown", adapter.get("id") or ""
        collector_id = adapter.get("collectorId")
        cid = str(collector_id) if collector_id is not None else owner.get(aid, "")
        if skip_adapter.search(name) or cid not in names:
            continue
        labels = {"adapter": name, "adapter_id": aid,
                  "adapter_kind": key.get("adapterKindKey") or "", "collector": names[cid]}
        state, status, message = states.get(aid, (None, None, ""))
        is_running = state not in ("STOPPED", "STOPPING", "REMOVING", "NOT_EXISTING")
        out.add("vrops_adapter_running", is_running, **labels)
        if not is_running:
            continue  # stopped on purpose: nothing below should raise an alert
        running[cid].append(adapter)

        if status not in _NO_STATUS:
            healthy = status == "DATA_RECEIVING"
            out.add("vrops_adapter_healthy", healthy, **labels)
            if not healthy:
                log.warning("adapter %s on %s: %s %s", name, names[cid], status,
                            message or adapter.get("messageFromAdapterInstance") or "")
        for field, metric in (("numberOfMetricsCollected", "vrops_adapter_metrics_collected"),
                              ("numberOfResourcesCollected", "vrops_adapter_objects_collected")):
            if adapter.get(field) is not None:
                counts_seen = True
                out.add(metric, adapter[field], **labels)
        if adapter.get("lastCollected"):
            age = max(0.0, (now_ms - adapter["lastCollected"]) / 1000)
            out.add("vrops_adapter_last_collection_age_seconds", age, **labels)
            interval = 60 * (adapter.get("monitoringInterval") or 0) + (adapter.get("monitoringIntervalSeconds") or 0)
            out.add("vrops_adapter_missed_collections", age / (interval or 300), **labels)

    for collector in collectors:
        cid = str(collector["id"])
        local = bool(collector.get("local"))
        labels = {"collector": names[cid], "local": str(local).lower(),
                  "type": collector.get("type") or ("INTERNAL" if local else "REMOTE")}
        out.add("vrops_collector_up", collector.get("state") == "UP", **labels)
        if collector.get("lastHeartbeat"):
            out.add("vrops_collector_heartbeat_age_seconds",
                    max(0.0, (now_ms - collector["lastHeartbeat"]) / 1000), **labels)
        out.add("vrops_collector_adapters", len(running[cid]), **labels)
        for field, metric in (("numberOfMetricsCollected", "vrops_collector_metrics_collected"),
                              ("numberOfResourcesCollected", "vrops_collector_objects_collected")):
            values = [a[field] for a in running[cid] if a.get(field) is not None]
            if values:
                out.add(metric, sum(values), **labels)

    if any(running.values()):
        out.add("vrops_signal_available", counts_seen, signal="adapter_counts")


def _states(client: VropsClient, ids: list[str]) -> dict[str, tuple[str | None, str | None, str]]:
    states = {}
    for i in range(0, len(ids), 500):
        for res in client.resources({"resourceId": ids[i:i + 500]}):
            entries = res.get("resourceStatusStates") or []
            # An adapter instance is listed with its own status; prefer that entry.
            entry = next((e for e in entries if e.get("adapterInstanceId") == res["identifier"]),
                         entries[0] if entries else None)
            if entry:
                states[res["identifier"]] = (
                    entry.get("resourceState"), entry.get("resourceStatus"), entry.get("statusMessage") or "")
    return states
