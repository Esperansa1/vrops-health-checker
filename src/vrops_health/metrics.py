"""Metric catalogue, and the store that checks publish into and Prometheus reads from."""

from __future__ import annotations

import logging
import threading
from typing import Iterable

from prometheus_client.core import GaugeMetricFamily

log = logging.getLogger(__name__)

NODE = ("node", "role", "source")
COLLECTOR = ("collector", "type", "local")
ADAPTER = ("adapter", "adapter_id", "adapter_kind", "collector")

# name -> (help, labels). Every metric also carries a `vrops` label.
METRICS: dict[str, tuple[str, tuple[str, ...]]] = {
    # availability
    "vrops_up": ("1 if the API answered an authenticated request", ()),
    "vrops_login_success": ("1 if the credentials are accepted", ()),
    "vrops_api_latency_seconds": ("Duration of the availability request", ()),
    "vrops_info": ("Product version", ("version",)),
    "vrops_endpoint_up": ("1 if the endpoint answers HTTP with a status below 500", ("endpoint",)),
    # services
    "vrops_node_online": ("1 if vROps reports its node status as ONLINE", ()),
    "vrops_services_healthy": ("1 if vROps reports all its services as healthy", ()),
    "vrops_service_healthy": ("1 if the service health is OK", ("service",)),
    # nodes
    "vrops_node_reporting": ("1 if CPU and disk data exist for the node", ("node", "role")),
    "vrops_node_cpu_used_percent": ("CPU usage", NODE),
    "vrops_node_disk_used_percent": ("Used space per mount point", NODE + ("mount",)),
    "vrops_node_inodes_used_percent": ("Used inodes per mount point", NODE + ("mount",)),
    "vrops_node_memory_used_percent": ("Used memory", NODE),
    "vrops_node_swap_used_percent": ("Used swap", NODE),
    "vrops_node_open_files_used_percent": ("Open files relative to the limit", NODE),
    "vrops_node_processes_used_percent": ("Processes relative to the limit", NODE),
    "vrops_node_disk_await_seconds": ("Average disk transaction time", NODE + ("device",)),
    "vrops_node_ntp_unreachable": ("Number of unreachable NTP servers", NODE),
    "vrops_node_packet_loss_percent": ("Average packet loss to other nodes", NODE),
    "vrops_watchdog_restarts": ("Restarts by the watchdog, as published by vROps", ("resource", "service")),
    "vrops_sessions_active": ("Active sessions, as published by vROps", ("resource", "kind")),
    "vrops_signal_available": ("1 if vROps supplies the data that a check depends on", ("signal",)),
    # collectors and adapters
    "vrops_collector_up": ("1 if the collector state is UP", COLLECTOR),
    "vrops_collector_heartbeat_age_seconds": ("Time since the last heartbeat", COLLECTOR),
    "vrops_collector_adapters": ("Running adapter instances on the collector", COLLECTOR),
    "vrops_collector_metrics_collected": ("Metrics collected by running adapters", COLLECTOR),
    "vrops_collector_objects_collected": ("Objects collected by running adapters", COLLECTOR),
    "vrops_adapter_running": ("0 if the adapter instance was stopped", ADAPTER),
    "vrops_adapter_healthy": ("1 if the adapter instance status is DATA_RECEIVING", ADAPTER),
    "vrops_adapter_metrics_collected": ("Metrics collected by the adapter instance", ADAPTER),
    "vrops_adapter_objects_collected": ("Objects collected by the adapter instance", ADAPTER),
    "vrops_adapter_last_collection_age_seconds": ("Time since the last collection", ADAPTER),
    "vrops_adapter_missed_collections": ("Age of the last collection, in collection intervals", ADAPTER),
    # random metric probe
    "vrops_metric_probe_success_ratio": ("Share of randomly chosen metrics that returned data", ()),
    "vrops_metric_probe_datapoints": ("Data points returned by the last probe", ()),
    "vrops_metric_probe_latency_seconds": ("Slowest metric query of the last probe", ()),
    "vrops_metric_probe_data_age_seconds": ("Age of the newest data point returned", ()),
    # user activity audit (syslog)
    "vrops_audit_messages": ("Syslog messages received since start", ("result",)),
    "vrops_audit_last_message_age_seconds": ("Time since the last audit message (or since start)", ()),
    "vrops_user_recent_logins": ("Logins within the window", ("user", "client_ip")),
    "vrops_user_open_sessions": ("Estimated open sessions, from the audit log", ("user",)),
    # exporter
    "vrops_threshold": ("Alert threshold from the exporter configuration", ("name",)),
    "vrops_check_success": ("1 if the last run of the check completed", ("check",)),
    "vrops_check_duration_seconds": ("Duration of the last run", ("check",)),
    "vrops_check_age_intervals": ("Time since the last run finished, in check intervals", ("check",)),
}


class Result:
    """The samples produced by one run of one check."""

    def __init__(self) -> None:
        self.samples: dict[tuple[str, tuple[str, ...]], float] = {}

    def add(self, name: str, value: float | bool, /, **labels: str) -> None:
        _, label_names = METRICS[name]
        if set(labels) != set(label_names):
            raise ValueError(f"{name} needs labels {label_names}, got {tuple(labels)}")
        key = (name, tuple(str(labels[label]) for label in label_names))
        if key in self.samples:
            # Two identical series would make Prometheus reject the whole scrape.
            log.warning("duplicate series dropped: %s%s", name, key[1])
            return
        self.samples[key] = float(value)


class Store:
    """Prometheus collector. Each check replaces its samples as a whole, so series of
    removed nodes or adapters disappear, and failed checks leave no stale values."""

    def __init__(self, vrops_name: str) -> None:
        self.vrops = vrops_name
        self._lock = threading.Lock()
        self._results: dict[str, Result] = {}
        self._live: list = []

    def publish(self, source: str, result: Result) -> None:
        with self._lock:
            self._results[source] = result

    def add_live(self, producer) -> None:
        """Register a callable that returns a Result at scrape time."""
        self._live.append(producer)

    def collect(self) -> Iterable[GaugeMetricFamily]:
        with self._lock:
            results = list(self._results.values())
        results += [producer() for producer in self._live]
        families: dict[str, GaugeMetricFamily] = {}
        for result in results:
            for (name, labels), value in result.samples.items():
                if name not in families:
                    doc, label_names = METRICS[name]
                    families[name] = GaugeMetricFamily(name, doc, labels=("vrops",) + label_names)
                families[name].add_metric((self.vrops,) + labels, value)
        return list(families.values())

    def describe(self) -> list:
        return []
