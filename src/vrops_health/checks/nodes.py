"""Node resources and session totals, from the vROps self-monitoring objects.

Objects are recognised by the stat keys they publish, not by their type name, because
type names differ between versions. Cloud Proxies that have no self-monitoring data
fall back to the metrics of their vCenter VM.
"""

from __future__ import annotations

import logging
import re
from collections import Counter
from dataclasses import dataclass, field

from ..client import VropsClient
from ..config import Config
from ..metrics import Result

log = logging.getLogger(__name__)

CPU_KEY = "cpu|allCpuCombined_percent"
SESSION_KEYS = ("ActiveSessionsCount", "SessionCount")
_PACKET_LOSS = re.compile(r"(?i)fping.*loss.*(avg|average)")


@dataclass
class Node:
    cpu: float | None = None
    disks: dict[str, float] = field(default_factory=dict)
    inodes: dict[str, float] = field(default_factory=dict)
    await_seconds: dict[str, float] = field(default_factory=dict)
    gauges: dict[str, float] = field(default_factory=dict)  # metric name -> value

    def fill_from(self, other: Node) -> None:
        """Take over what this node does not have yet."""
        self.cpu = other.cpu if self.cpu is None else self.cpu
        for name in ("disks", "inodes", "await_seconds", "gauges"):
            setattr(self, name, {**getattr(other, name), **getattr(self, name)})


def split_key(key: str) -> tuple[str, str]:
    """'disk|fileSystem:/storage/db|used' -> ('disk|fileSystem|used', '/storage/db')"""
    names, instance = [], ""
    for part in key.split("|"):
        name, sep, inst = part.partition(":")
        names.append(name)
        if sep and not instance:
            instance = inst
    # Some keys carry the instance as a segment of its own.
    if len(names) == 4 and names[:2] == ["disk", "fileSystem"]:
        instance = instance or names.pop(2)
    return "|".join(names), instance


def percent(used: float | None, total: float | None) -> float | None:
    if used is None or not total or total <= 0:
        return None
    return 100 * used / total


def parse_node(stats: dict[str, float], exclude_mount: re.Pattern) -> Node:
    node = Node(cpu=stats.get(CPU_KEY))
    groups: dict[tuple[str, str], dict[str, float]] = {}
    for key, value in stats.items():
        base, instance = split_key(key)
        group, _, leaf = base.rpartition("|")
        groups.setdefault((group, instance), {})[leaf] = value
        if base == "device|await":
            node.await_seconds[instance or "all"] = value / 1000
        elif _PACKET_LOSS.search(key):
            worst = node.gauges.get("vrops_node_packet_loss_percent", 0)
            node.gauges["vrops_node_packet_loss_percent"] = max(worst, value)

    def disk_used(group: dict[str, float]) -> float | None:
        used, available = group.get("used"), group.get("available")
        if used is not None and available is not None:
            return percent(used, used + available)  # as df does; ignores reserved blocks
        return percent(used, group.get("total"))

    mounts = {inst: g for (name, inst), g in groups.items() if name == "disk|fileSystem"}
    if len(mounts) > 1:
        mounts.pop("", None)  # the aggregate says nothing about a mount point
    for mount, group in mounts.items():
        mount = mount or "all"
        if exclude_mount.search(mount):
            continue
        if (used := disk_used(group)) is not None:
            node.disks[mount] = used
        files, free = group.get("files"), group.get("filesFree")
        if files and free is not None:
            node.inodes[mount] = 100 * (files - free) / files

    # Dedicated keys for the main partitions, if the per-mount data lacks them.
    for name, mount, available_key in (
        ("disk|db", "/storage/db", "PercentDBStorageAvailable"),
        ("disk|log", "/storage/log", "PercentLogStorageAvailable"),
        ("disk|installation", "installation", ""),
    ):
        if mount in node.disks:
            continue
        used = disk_used(groups.get((name, ""), {}))
        if used is None and available_key in stats:
            used = 100 - stats[available_key]
        if used is not None:
            node.disks[mount] = used

    mem_used = stats.get("mem|actualUsed", stats.get("mem|used"))
    for name, value in {
        "vrops_node_memory_used_percent": percent(mem_used, stats.get("mem|total")),
        "vrops_node_swap_used_percent": percent(stats.get("swap|used"), stats.get("swap|total")),
        "vrops_node_open_files_used_percent": percent(
            stats.get("resourceLimit|openFiles"), stats.get("resourceLimit|openFilesMax")),
        "vrops_node_processes_used_percent": percent(
            stats.get("resourceLimit|numProcesses"), stats.get("resourceLimit|numProcessesMax")),
        "vrops_node_ntp_unreachable": stats.get("ntp|unreachableCount"),
    }.items():
        if value is not None:
            node.gauges[name] = value
    return node


def parse_vm(stats: dict[str, float], exclude_mount: re.Pattern) -> Node:
    node = Node(cpu=stats.get("cpu|usage_average"))
    for key, value in stats.items():
        base, mount = split_key(key)
        if base == "guestfilesystem|percentage" and mount and not exclude_mount.search(mount):
            node.disks[mount] = value
    return node


def match_proxies(node_names: list[str], proxies: list[str]) -> dict[str, str]:
    """Map node name -> Cloud Proxy name. Object names embed the proxy name at the end;
    the longest proxy name wins, so 'cp1' does not claim the object of 'site-cp1'."""
    matches = {}
    for node in node_names:
        for proxy in sorted(proxies, key=len, reverse=True):
            if re.search(rf"(?i)(^|[^a-z0-9]){re.escape(proxy)}(\.[\w.-]+)?$", node):
                matches[node] = proxy
                break
    return matches


def unique_names(resources: list[dict]) -> dict[str, str]:
    """Resource id -> name, with part of the id added where names repeat."""
    count = Counter(r["resourceKey"]["name"] for r in resources)
    return {
        r["identifier"]: name if count[name] == 1 else f"{name} ({r['identifier'][:8]})"
        for r in resources
        for name in [r["resourceKey"]["name"]]
    }


def run(client: VropsClient, cfg: Config, out: Result) -> None:
    exclude_kind = re.compile(cfg.nodes.exclude_kind_regex or r"(?!)")
    exclude_mount = re.compile(cfg.nodes.exclude_mount_regex or r"(?!)")
    node_kind = re.compile(cfg.nodes.node_kind_regex)

    resources = [
        r for r in client.resources({"adapterKind": cfg.nodes.adapter_kinds})
        if not exclude_kind.search(r["resourceKey"]["resourceKindKey"])
    ]
    names = unique_names(resources)
    kinds = {r["identifier"]: r["resourceKey"]["resourceKindKey"] for r in resources}
    all_stats = client.latest_stats(list(names))

    nodes: dict[str, Node] = {}
    sessions_found = False
    for rid, name in names.items():
        stats = all_stats.get(rid, {})
        if CPU_KEY in stats or node_kind.search(kinds[rid]):
            nodes[name] = parse_node(stats, exclude_mount)
        for key in SESSION_KEYS:
            if key in stats:
                out.add("vrops_sessions_active", stats[key], resource=name, kind=kinds[rid])
                sessions_found = True
                break
        for key, value in stats.items():
            base, service = split_key(key)
            if base.lower() == "service|restarts":
                out.add("vrops_watchdog_restarts", value, resource=name, service=service or "all")

    proxies = [
        c["name"] for c in client.get("collectors").get("collector") or []
        # Older versions do not report a type; there, every non-local collector counts.
        if c.get("name") and ("CLOUD_PROXY" in c["type"] if c.get("type") else not c.get("local"))
    ]
    matches = match_proxies(list(nodes), proxies)
    own: dict[str, Node] = {proxy: Node() for proxy in proxies}
    for name, node in nodes.items():
        if name in matches:
            own[matches[name]].fill_from(node)
        else:
            _emit(out, name, "node", "self", node)
            out.add("vrops_node_reporting", _complete(node), node=name, role="node")

    # Cloud Proxies go by their own name, whichever object the data comes from.
    for proxy, node in own.items():
        _emit(out, proxy, "cloud_proxy", "self", node)
        if not _complete(node):
            vm = _proxy_vm(client, cfg, proxy, exclude_mount)
            missing = Node(cpu=vm.cpu if node.cpu is None else None, disks={} if node.disks else vm.disks)
            _emit(out, proxy, "cloud_proxy", "vm", missing)
            node.fill_from(missing)
        if not _complete(node):
            log.warning("no CPU or disk data for Cloud Proxy %s; see nodes.cloud_proxy_vms", proxy)
        out.add("vrops_node_reporting", _complete(node), node=proxy, role="cloud_proxy")

    out.add("vrops_signal_available", any(n.cpu is not None for n in nodes.values()), signal="node_cpu")
    out.add("vrops_signal_available", any(n.disks for n in nodes.values()), signal="node_disk")
    out.add("vrops_signal_available", sessions_found, signal="sessions")


def _complete(node: Node) -> bool:
    return node.cpu is not None and bool(node.disks)


def _emit(out: Result, name: str, role: str, source: str, node: Node) -> None:
    labels = {"node": name, "role": role, "source": source}
    if node.cpu is not None:
        out.add("vrops_node_cpu_used_percent", node.cpu, **labels)
    for mount, value in node.disks.items():
        out.add("vrops_node_disk_used_percent", value, mount=mount, **labels)
    for mount, value in node.inodes.items():
        out.add("vrops_node_inodes_used_percent", value, mount=mount, **labels)
    for device, value in node.await_seconds.items():
        out.add("vrops_node_disk_await_seconds", value, device=device, **labels)
    for metric, value in node.gauges.items():
        out.add(metric, value, **labels)


def _proxy_vm(client: VropsClient, cfg: Config, proxy: str, exclude_mount: re.Pattern) -> Node:
    vm_name = cfg.nodes.cloud_proxy_vms.get(proxy, proxy)
    query = {"adapterKind": ["VMWARE"], "resourceKind": ["VirtualMachine"], "name": [vm_name]}
    ids = [r["identifier"] for r in client.resources(query)
           if r["resourceKey"]["name"].lower() == vm_name.lower()]
    if len(ids) != 1:
        if ids:
            log.warning("%d VMs are named %s; not used for Cloud Proxy %s", len(ids), vm_name, proxy)
        return Node()
    return parse_vm(client.latest_stats(ids).get(ids[0], {}), exclude_mount)
