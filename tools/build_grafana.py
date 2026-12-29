"""Generates the Grafana alert rules and dashboard.

    python tools/build_grafana.py [--datasource-uid UID]

Edit the tables below, not the generated files. Limits are not here: rules compare with
vrops_threshold{name=...}, which the exporter serves from its config file.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "grafana/provisioning/alerting/vrops-rules.yml"
DASHBOARD_FILE = ROOT / "grafana/dashboards/vrops-health.json"
DATASOURCE_UID = "prometheus"
DASHBOARD_UID = "vrops-health"


# --------------------------------------------------------------------------- alerts

@dataclass
class Rule:
    uid: str
    title: str
    severity: str
    wait: str  # how long the condition must hold
    expr: str
    op: str  # "<" or ">"
    limit: float | str  # a number, or the name of an exporter threshold
    summary: str
    no_data: str = "OK"


def val(ref: str, fmt: str = "humanize") -> str:
    # Grafana also expands summaries when there is no data, hence the `with`.
    return f"{{{{ with $values.{ref} }}}}{{{{ {fmt} .Value }}}}{{{{ end }}}}"


V, L = val("A"), val("B")
NODE = "{{ $labels.node }}"
COL = "{{ $labels.collector }}"
ADA = "{{ $labels.adapter }} on {{ $labels.collector }}"

GROUPS: dict[str, list[Rule]] = {
    "availability": [
        Rule("exporter-down", "Health exporter is down", "critical", "3m", 'up{job="vrops-health"}', "<", 1,
             "Prometheus cannot scrape the vROps health exporter: vROps is not monitored", no_data="Alerting"),
        Rule("down", "vROps is not accessible", "critical", "2m", "vrops_up", "<", 1,
             "vROps {{ $labels.vrops }} does not answer API requests"),
        Rule("login", "vROps login fails", "critical", "2m", "vrops_login_success", "<", 1,
             "vROps {{ $labels.vrops }} rejects the monitoring account"),
        Rule("endpoint", "vROps endpoint is down", "warning", "3m", "vrops_endpoint_up", "<", 1,
             "{{ $labels.endpoint }} does not answer"),
        Rule("api-slow", "vROps API is slow", "warning", "10m", "vrops_api_latency_seconds", ">",
             "api_latency_seconds", f"API requests take {V}s (limit {L}s)"),
        Rule("node-offline", "vROps node status is not ONLINE", "critical", "5m", "vrops_node_online", "<", 1,
             "vROps {{ $labels.vrops }} reports its node as offline"),
        Rule("service", "vROps service is unhealthy", "critical", "5m", "vrops_service_healthy", "<", 1,
             "Service {{ $labels.service }} is not OK"),
        Rule("services", "vROps reports unhealthy services", "critical", "5m",
             "vrops_services_healthy unless on (vrops) (vrops_service_healthy == 0)", "<", 1,
             "vROps {{ $labels.vrops }} reports unhealthy services without naming them"),
        Rule("watchdog", "vROps watchdog restarted a service", "warning", "0s",
             "max_over_time(vrops_watchdog_restarts[1h]) - min_over_time(vrops_watchdog_restarts[1h])", ">", 0,
             "{{ $labels.service }} was restarted within the last hour ({{ $labels.resource }})"),
    ],
    "nodes": [
        Rule("disk-warning", "Mount point is filling up", "warning", "10m", "vrops_node_disk_used_percent", ">",
             "disk_used_percent_warning", f"{NODE}: {{{{ $labels.mount }}}} is {V}% full (limit {L}%)"),
        Rule("disk-critical", "Mount point is almost full", "critical", "5m", "vrops_node_disk_used_percent", ">",
             "disk_used_percent_critical", f"{NODE}: {{{{ $labels.mount }}}} is {V}% full (limit {L}%)"),
        Rule("disk-predicted", "Mount point will be full within 24 hours", "warning", "1h",
             "predict_linear(vrops_node_disk_used_percent[6h], 86400) and vrops_node_disk_used_percent > 50", ">", 100,
             f"{NODE}: {{{{ $labels.mount }}}} will be full within 24 hours at the current rate"),
        Rule("inodes", "Mount point runs out of inodes", "warning", "10m", "vrops_node_inodes_used_percent", ">",
             "inodes_used_percent", f"{NODE}: {{{{ $labels.mount }}}} uses {V}% of its inodes (limit {L}%)"),
        Rule("cpu-warning", "Node CPU usage is high", "warning", "15m", "vrops_node_cpu_used_percent", ">",
             "cpu_used_percent_warning", f"{NODE}: CPU usage is {V}% (limit {L}%)"),
        Rule("cpu-critical", "Node CPU is saturated", "critical", "15m", "vrops_node_cpu_used_percent", ">",
             "cpu_used_percent_critical", f"{NODE}: CPU usage is {V}% (limit {L}%)"),
        Rule("memory", "Node memory usage is high", "warning", "15m", "vrops_node_memory_used_percent", ">",
             "memory_used_percent", f"{NODE}: memory usage is {V}% (limit {L}%)"),
        Rule("swap", "Node is swapping", "warning", "15m", "vrops_node_swap_used_percent", ">",
             "swap_used_percent", f"{NODE}: swap usage is {V}% (limit {L}%)"),
        Rule("open-files", "Node runs out of file handles", "warning", "10m", "vrops_node_open_files_used_percent",
             ">", "open_files_used_percent", f"{NODE}: {V}% of the open file limit is used (limit {L}%)"),
        Rule("processes", "Node runs out of processes", "warning", "10m", "vrops_node_processes_used_percent",
             ">", "processes_used_percent", f"{NODE}: {V}% of the process limit is used (limit {L}%)"),
        Rule("disk-latency", "Node disk latency is high", "warning", "15m", "vrops_node_disk_await_seconds", ">",
             "disk_await_seconds", f"{NODE}: {{{{ $labels.device }}}} takes {V}s per transaction (limit {L}s)"),
        Rule("ntp", "Node cannot reach its NTP servers", "warning", "15m", "vrops_node_ntp_unreachable", ">", 0,
             f"{NODE}: {V} NTP servers are unreachable"),
        Rule("packet-loss", "Packet loss between nodes", "warning", "10m", "vrops_node_packet_loss_percent", ">",
             "packet_loss_percent", f"{NODE}: {V}% packet loss to other nodes (limit {L}%)"),
        Rule("node-silent", "Node does not report CPU or disk data", "critical", "15m", "vrops_node_reporting",
             "<", 1, f"{NODE}: no CPU or disk data, so its limits are not being checked"),
    ],
    "collection": [
        Rule("collector-down", "Collector or Cloud Proxy is down", "critical", "5m", "vrops_collector_up", "<", 1,
             f"{COL} ({{{{ $labels.type }}}}) is not UP"),
        Rule("collector-heartbeat", "Collector heartbeat is old", "critical", "5m",
             "vrops_collector_heartbeat_age_seconds", ">", "heartbeat_age_seconds",
             f"{COL}: last heartbeat was {val('A', 'humanizeDuration')} ago"),
        Rule("proxy-no-metrics", "Cloud Proxy collects no metrics", "critical", "15m",
             'vrops_collector_metrics_collected{local="false"}', "<", 1,
             f"{COL} has running adapters but collected 0 metrics"),
        Rule("proxy-no-adapters", "Cloud Proxy has no running adapters", "warning", "30m",
             'vrops_collector_adapters{local="false"}', "<", 1, f"{COL} has nothing to collect"),
        Rule("metric-drop", "Collector lost a large share of its metrics", "warning", "30m",
             "100 * (1 - vrops_collector_metrics_collected / (avg_over_time(vrops_collector_metrics_collected[1d]) > 0))",
             ">", "metric_drop_percent", f"{COL} collects {V}% fewer metrics than its daily average (limit {L}%)"),
        Rule("collector-gone", "Collector disappeared", "warning", "10m",
             "count by (vrops) (vrops_collector_up offset 1h) - count by (vrops) (vrops_collector_up)", ">", 0,
             f"{V} fewer collectors are registered than an hour ago"),
        Rule("adapter-unhealthy", "Adapter instance is not receiving data", "warning", "15m",
             "vrops_adapter_healthy", "<", 1, f"{ADA}: status is not DATA_RECEIVING"),
        Rule("adapter-stale", "Adapter instance stopped collecting", "critical", "10m",
             "vrops_adapter_missed_collections", ">", "adapter_missed_collections",
             f"{ADA}: last collection was {V} intervals ago (limit {L})"),
        Rule("adapter-no-metrics", "Adapter instance collects no metrics", "warning", "15m",
             "vrops_adapter_metrics_collected", "<", 1, f"{ADA} collected 0 metrics"),
        Rule("adapter-no-objects", "Adapter instance collects no objects", "warning", "15m",
             "vrops_adapter_objects_collected", "<", 1, f"{ADA} collected 0 objects"),
    ],
    "metric-probe": [
        Rule("probe-none", "No random metric is retrievable", "critical", "6m",
             "vrops_metric_probe_success_ratio", "<", 0.0001, "None of the randomly chosen metrics returned data"),
        Rule("probe-some", "Many random metrics are not retrievable", "warning", "20m",
             "vrops_metric_probe_success_ratio", "<", "probe_success_ratio",
             f"Only {val('A', 'humanizePercentage')} of the randomly chosen metrics returned data "
             f"(limit {val('B', 'humanizePercentage')})"),
        Rule("probe-old", "Retrieved metric data is old", "warning", "10m", "vrops_metric_probe_data_age_seconds",
             ">", "probe_data_age_seconds",
             f"The newest data point found is {val('A', 'humanizeDuration')} old"),
    ],
    "sessions": [
        Rule("sessions-high", "Too many vROps sessions", "warning", "10m",
             "sum by (vrops) (vrops_sessions_active)", ">", "sessions_active",
             f"{V} sessions are active (limit {L})"),
        Rule("sessions-spike", "vROps sessions rose sharply", "warning", "10m",
             "sum by (vrops) (vrops_sessions_active) / "
             "clamp_min(sum by (vrops) (avg_over_time(vrops_sessions_active[1d])), 10)", ">", "sessions_spike_ratio",
             f"Active sessions are {V} times the daily average (limit {L})"),
        Rule("user-logins", "A user is spamming vROps logins", "critical", "0s", "vrops_user_recent_logins", ">",
             "user_recent_logins",
             f"{{{{ $labels.user }}}} logged in {V} times from {{{{ $labels.client_ip }}}} (limit {L})"),
        Rule("user-sessions", "A user holds too many vROps sessions", "warning", "5m", "vrops_user_open_sessions",
             ">", "user_open_sessions", f"{{{{ $labels.user }}}} holds about {V} open sessions (limit {L})"),
        Rule("audit-silent", "No audit messages from vROps", "warning", "10m",
             "vrops_audit_last_message_age_seconds", ">", "audit_silence_seconds",
             f"No User Activity Audit message for {val('A', 'humanizeDuration')}: "
             "sessions cannot be attributed to users"),
        Rule("audit-unparsed", "Audit messages are not understood", "warning", "30m",
             'sum by (vrops) (increase(vrops_audit_messages{result="unparsed"}[1h])) / '
             'clamp_min(sum by (vrops) (increase(vrops_audit_messages{result!="rejected"}[1h])), 1)', ">", 0.5,
             "Most audit messages contain no recognisable user; adjust syslog.user_regex"),
    ],
    "checker": [
        Rule("check-failed", "Health check cannot run", "warning", "10m",
             'vrops_check_success{check!="availability"} and on (vrops) vrops_up == 1', "<", 1,
             "Check {{ $labels.check }} fails although vROps is up; see the exporter log"),
        Rule("check-stale", "Health check is stuck", "warning", "5m", "vrops_check_age_intervals", ">", 5,
             "Check {{ $labels.check }} has not finished for 5 intervals"),
        Rule("signal-missing", "vROps does not publish data that a check needs", "warning", "30m",
             "vrops_signal_available", "<", 1,
             "No {{ $labels.signal }} data in vROps, so the related alerts cannot fire; run --discover"),
    ],
}


def rule_yaml(rule: Rule, ds: str) -> dict:
    def query(ref: str, expr: str) -> dict:
        return {
            "refId": ref, "datasourceUid": ds, "relativeTimeRange": {"from": 600, "to": 0},
            "model": {"refId": ref, "expr": expr, "instant": True, "range": False},
        }

    data = [query("A", rule.expr)]
    if isinstance(rule.limit, str):
        data.append(query("B", f'max by (vrops) (vrops_threshold{{name="{rule.limit}"}})'))
        condition = {"type": "math", "expression": f"$A {rule.op} $B"}
    else:
        condition = {
            "type": "threshold", "expression": "A",
            "conditions": [{"evaluator": {"type": "gt" if rule.op == ">" else "lt", "params": [rule.limit]}}],
        }
    data.append({"refId": "C", "datasourceUid": "__expr__", "relativeTimeRange": {"from": 0, "to": 0},
                 "model": {"refId": "C", **condition}})
    return {
        "uid": f"vrops-{rule.uid}", "title": rule.title, "condition": "C", "data": data,
        "for": rule.wait, "noDataState": rule.no_data, "execErrState": "Error",
        "labels": {"severity": rule.severity, "service": "vrops"},
        "annotations": {"summary": rule.summary},
    }


def build_rules(ds: str = DATASOURCE_UID) -> str:
    doc = {"apiVersion": 1, "groups": [
        {"orgId": 1, "name": f"vrops-{name}", "folder": "vROps", "interval": "1m",
         "rules": [rule_yaml(r, ds) for r in rules]}
        for name, rules in GROUPS.items()]}
    return ("# Generated by tools/build_grafana.py. Do not edit.\n"
            + yaml.safe_dump(doc, sort_keys=False, width=120, allow_unicode=True))


# ------------------------------------------------------------------------ dashboard

GOOD, WARNING, CRITICAL = "#0aac23", "#fbb315", "#dc3c3d"
SEL = 'vrops=~"$vrops"'
DS = {"type": "prometheus", "uid": "${datasource}"}


def limit(name: str) -> str:
    return f'max(vrops_threshold{{{SEL},name="{name}"}})'


def target(ref: str, expr: str, legend: str = "", table: bool = False, instant: bool = False) -> dict:
    out = {"refId": ref, "datasource": DS, "expr": expr, "legendFormat": legend or "__auto"}
    if table or instant:
        out.update(instant=True, range=False)
    if table:
        out["format"] = "table"
    return out


def steps(*pairs: tuple[float | None, str]) -> dict:
    return {"mode": "absolute", "steps": [{"value": v, "color": c} for v, c in pairs]}


def panel(kind: str, title: str, w: int, h: int, targets: list, *, defaults=None, overrides=None, options=None,
          description="", transformations=None) -> dict:
    out = {"type": kind, "title": title, "gridPos": {"w": w, "h": h}, "datasource": DS, "targets": targets,
           "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []}, "options": options or {}}
    if description:
        out["description"] = description
    if transformations:
        out["transformations"] = transformations
    return out


def state(title: str, expr: str, good: str, bad: str) -> dict:
    """1 is good, 0 is bad; always worded, never colour alone."""
    return panel("stat", title, 3, 4, [target("A", f"min({expr})", instant=True)], defaults={
        "noValue": "No data",
        "mappings": [{"type": "value", "options": {"1": {"text": good, "color": GOOD, "index": 0},
                                                   "0": {"text": bad, "color": CRITICAL, "index": 1}}}]},
        options={"colorMode": "background", "graphMode": "none", "reduceOptions": {"calcs": ["lastNotNull"]}})


def count(title: str, expr: str, bad: str = CRITICAL, description: str = "") -> dict:
    """A number of problems: 0 is good."""
    return panel("stat", title, 3, 4, [target("A", expr, instant=True)], description=description,
                 defaults={"noValue": "No data", "color": {"mode": "thresholds"},
                           "thresholds": steps((None, GOOD), (1, bad))},
                 options={"colorMode": "background", "graphMode": "none", "reduceOptions": {"calcs": ["lastNotNull"]}})


def lines(title: str, targets: list, w: int, h: int = 8, unit: str = "short", description: str = "", **extra) -> dict:
    """Series colours follow the series name. Limits are dashed and named in the legend."""
    dashed = [
        {"matcher": {"id": "byName", "options": name}, "properties": [
            {"id": "color", "value": {"mode": "fixed", "fixedColor": color}},
            {"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [8, 6]}},
            {"id": "custom.lineWidth", "value": 1}]}
        for name, color in (("Limit", CRITICAL), ("Critical limit", CRITICAL), ("Warning limit", WARNING))]
    return panel(
        "timeseries", title, w, h, targets, description=description, overrides=dashed,
        defaults={"unit": unit, "min": 0, "color": {"mode": "palette-classic-by-name"},
                  "custom": {"lineWidth": 2, "fillOpacity": 0, "showPoints": "never", "spanNulls": False}, **extra},
        options={"tooltip": {"mode": "multi", "sort": "desc"},
                 "legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]}})


def table(title: str, columns: list[tuple[str, str, dict]], names: dict[str, str], w: int, h: int = 9,
          sort: tuple[str, bool] | None = None, description: str = "", value_width: int = 0) -> dict:
    """One instant query per column, merged on their labels."""
    targets, overrides = [], []
    rename = dict(names)
    for i, (header, expr, props) in enumerate(columns):
        ref = chr(65 + i)
        targets.append(target(ref, expr, table=True))
        rename["Value" if len(columns) == 1 else f"Value #{ref}"] = header
        if value_width:  # leave the rest of the row to the names
            props = {"custom.width": value_width, **props}
        overrides.append({"matcher": {"id": "byName", "options": header},
                          "properties": [{"id": k, "value": v} for k, v in props.items()]})
    order = {name: i for i, name in enumerate(rename)}
    options = {"footer": {"show": False}}
    if sort:
        options["sortBy"] = [{"displayName": sort[0], "desc": sort[1]}]
    return panel("table", title, w, h, targets, overrides=overrides, options=options, description=description,
                 defaults={"custom": {"align": "auto", "filterable": True}},
                 transformations=[{"id": "merge", "options": {}},
                                  {"id": "organize", "options": {"excludeByName": {"Time": True},
                                                                 "indexByName": order, "renameByName": rename}}])


COLOR_TEXT = {"type": "color-background", "mode": "basic"}


# Without this, Grafana paints empty cells in the lowest threshold colour.
EMPTY = {"type": "special", "options": {"match": "null", "result": {"text": "-", "color": "transparent", "index": 9}}}


def flag(good: str, bad: str) -> dict:
    return {"custom.cellOptions": COLOR_TEXT, "custom.width": 110, "mappings": [{"type": "value", "options": {
        "1": {"text": good, "color": GOOD, "index": 0}, "0": {"text": bad, "color": CRITICAL, "index": 1}}}, EMPTY]}


ZERO_IS_BAD = {"custom.cellOptions": COLOR_TEXT, "unit": "short", "color": {"mode": "thresholds"},
               "thresholds": steps((None, "transparent")), "mappings": [
                   {"type": "value", "options": {"0": {"text": "0", "color": CRITICAL, "index": 0}}}, EMPTY]}


def build_dashboard() -> str:
    def m(name: str, extra: str = "") -> str:
        return f"{name}{{{SEL}{',' + extra if extra else ''}}}"

    def problems(expr: str, base: str) -> str:
        """Count of matches; 0 if there is data but no match; empty if there is no data."""
        return f"count({expr}) or 0 * count({base})"

    by_node = "max by (node)"
    by_col = "max by (collector, type)"
    by_ada = "max by (adapter, adapter_kind, collector)"
    remote = 'local="false"'
    pct = {"unit": "percent", "decimals": 0}

    rows = [
        ("Overview", [
            state("vROps API", m("vrops_up"), "UP", "DOWN"),
            state("Login", m("vrops_login_success"), "OK", "REJECTED"),
            state("Node status", m("vrops_node_online"), "ONLINE", "OFFLINE"),
            state("Services", m("vrops_services_healthy"), "HEALTHY", "UNHEALTHY"),
            count("Full mount points", problems(
                f'{m("vrops_node_disk_used_percent")} > on () group_left () {limit("disk_used_percent_warning")}',
                m("vrops_node_disk_used_percent")), description="Mount points above the warning limit"),
            count("Busy nodes", problems(
                f'{m("vrops_node_cpu_used_percent")} > on () group_left () {limit("cpu_used_percent_warning")}',
                m("vrops_node_cpu_used_percent")), description="Nodes above the CPU warning limit"),
            count("Proxies not collecting", problems(
                f'({m("vrops_collector_up", remote)} == 0) or ({m("vrops_collector_metrics_collected", remote)} == 0)',
                m("vrops_collector_up", remote)), description="Cloud Proxies that are down or collected 0 metrics"),
            panel("stat", "Active sessions", 3, 4, [target("A", f'sum({m("vrops_sessions_active")})')],
                  defaults={"noValue": "No data", "color": {"mode": "fixed", "fixedColor": "text"}},
                  options={"colorMode": "value", "graphMode": "area", "reduceOptions": {"calcs": ["lastNotNull"]}}),
            panel("alertlist", "Firing alerts", 24, 7, [], options={
                "alertInstanceLabelFilter": '{service="vrops"}', "sortOrder": 3, "groupMode": "default",
                "viewMode": "list", "maxItems": 30, "alertName": "", "dashboardAlerts": False,
                "stateFilter": {"firing": True, "pending": False, "noData": True, "normal": False, "error": True}}),
        ]),
        ("Nodes and Cloud Proxies", [
            lines("CPU usage", [target("A", m("vrops_node_cpu_used_percent"), "{{node}}"),
                                target("B", limit("cpu_used_percent_warning"), "Warning limit"),
                                target("C", limit("cpu_used_percent_critical"), "Critical limit")],
                  12, 9, "percent", max=100),
            lines("Fullest mount points",
                  [target("A", f'topk(10, {m("vrops_node_disk_used_percent")})', "{{node}} {{mount}}"),
                   target("B", limit("disk_used_percent_warning"), "Warning limit"),
                   target("C", limit("disk_used_percent_critical"), "Critical limit")],
                  12, 9, "percent", max=100, description="The 10 fullest at each point in time"),
            table("Mount points", [
                ("Used", f'max by (node, mount) ({m("vrops_node_disk_used_percent")})',
                 {"unit": "percent", "min": 0, "max": 100, "decimals": 0, "custom.cellOptions": {
                     "type": "gauge", "mode": "basic"}, "color": {"mode": "fixed", "fixedColor": "#338ced"}}),
            ], {"node": "Node", "mount": "Mount point"}, 24, sort=("Used", True)),
            table("Node resources", [
                ("Data", f'min by (node) ({m("vrops_node_reporting")})', flag("OK", "MISSING")),
                ("CPU", f'{by_node} ({m("vrops_node_cpu_used_percent")})', pct),
                ("Memory", f'{by_node} ({m("vrops_node_memory_used_percent")})', pct),
                ("Swap", f'{by_node} ({m("vrops_node_swap_used_percent")})', pct),
                ("Inodes", f'{by_node} ({m("vrops_node_inodes_used_percent")})', pct),
                ("Open files", f'{by_node} ({m("vrops_node_open_files_used_percent")})', pct),
                ("Processes", f'{by_node} ({m("vrops_node_processes_used_percent")})', pct),
                ("Disk latency", f'{by_node} ({m("vrops_node_disk_await_seconds")})', {"unit": "s"}),
                ("NTP down", f'{by_node} ({m("vrops_node_ntp_unreachable")})', {}),
                ("Packet loss", f'{by_node} ({m("vrops_node_packet_loss_percent")})', pct),
            ], {"node": "Node"}, 24, 7, sort=("CPU", True), value_width=112),
        ]),
        ("Collection", [
            table("Collectors and Cloud Proxies", [
                ("State", f'min by (collector, type) ({m("vrops_collector_up")})', flag("UP", "DOWN")),
                ("Metrics", f'{by_col} ({m("vrops_collector_metrics_collected")})', ZERO_IS_BAD),
                ("Objects", f'{by_col} ({m("vrops_collector_objects_collected")})', {"unit": "short"}),
                ("Adapters", f'{by_col} ({m("vrops_collector_adapters")})', {}),
                ("Heartbeat", f'{by_col} ({m("vrops_collector_heartbeat_age_seconds")})', {"unit": "s"}),
            ], {"collector": "Collector", "type": "Type"}, 15, 8, value_width=105),
            lines("Metrics collected per Cloud Proxy",
                  [target("A", m("vrops_collector_metrics_collected", remote), "{{collector}}")], 9),
            table("Adapter instances", [
                ("Running", f'min by (adapter, adapter_kind, collector) ({m("vrops_adapter_running")})',
                 {"custom.width": 110, "mappings": [{"type": "value", "options": {
                     "1": {"text": "RUNNING", "index": 0}, "0": {"text": "STOPPED", "index": 1}}}]}),
                ("Status", f'min by (adapter, adapter_kind, collector) ({m("vrops_adapter_healthy")})',
                 flag("RECEIVING", "NO DATA")),
                ("Metrics", f'{by_ada} ({m("vrops_adapter_metrics_collected")})', ZERO_IS_BAD),
                ("Objects", f'{by_ada} ({m("vrops_adapter_objects_collected")})', ZERO_IS_BAD),
                ("Last collection", f'{by_ada} ({m("vrops_adapter_last_collection_age_seconds")})', {"unit": "s"}),
            ], {"adapter": "Adapter", "adapter_kind": "Kind", "collector": "Collector"}, 24, 7,
                sort=("Last collection", True)),
        ]),
        ("Sessions", [
            lines("Active sessions", [
                target("A", f'sum by (kind) ({m("vrops_sessions_active")})', "{{kind}}"),
                target("B", f'sum({m("vrops_sessions_active")})', "Total"),
                target("C", limit("sessions_active"), "Limit")], 12,
                description="Published by vROps about every 5 minutes"),
            lines("Open sessions per user (estimate)", [
                target("A", f'topk(10, {m("vrops_user_open_sessions")})', "{{user}}"),
                target("B", limit("user_open_sessions"), "Limit")], 12,
                description="From the User Activity Audit; needs syslog forwarding from vROps"),
            table("Recent logins by user and address", [
                ("Logins", f'max by (user, client_ip) ({m("vrops_user_recent_logins")})', {})],
                {"user": "User", "client_ip": "Client IP"}, 12, 8, sort=("Logins", True)),
            lines("Audit messages per minute", [
                target("A", f'60 * sum by (result) (rate({m("vrops_audit_messages")}[5m]))', "{{result}}")], 12),
        ]),
        ("Random metric probe", [
            lines("Metrics that returned data", [
                target("A", m("vrops_metric_probe_success_ratio"), "Success ratio"),
                target("B", limit("probe_success_ratio"), "Limit")], 8, 7, "percentunit", max=1),
            lines("Query latency", [
                target("A", m("vrops_metric_probe_latency_seconds"), "Metric query"),
                target("B", m("vrops_api_latency_seconds"), "Availability request")], 8, 7, "s"),
            lines("Age of the newest data point", [
                target("A", m("vrops_metric_probe_data_age_seconds"), "Age"),
                target("B", limit("probe_data_age_seconds"), "Limit")], 8, 7, "s"),
        ]),
        ("Checker", [
            table("Checks", [
                ("Last run", f'min by (check) ({m("vrops_check_success")})', flag("OK", "FAILED")),
                ("Duration", f'max by (check) ({m("vrops_check_duration_seconds")})', {"unit": "s"}),
                ("Age in intervals", f'max by (check) ({m("vrops_check_age_intervals")})', {"decimals": 1}),
            ], {"check": "Check"}, 12, 7),
            table("Data that vROps supplies", [
                ("Available", f'min by (signal) ({m("vrops_signal_available")})', flag("YES", "NO"))],
                {"signal": "Signal"}, 12, 7),
        ]),
    ]

    panels, y = [], 0
    for title, items in rows:
        panels.append({"type": "row", "title": title, "collapsed": False, "panels": [],
                       "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}})
        y += 1
        x = height = 0
        for item in items:
            pos = item["gridPos"]
            if x + pos["w"] > 24:
                x, y, height = 0, y + height, 0
            pos.update(x=x, y=y)
            x, height = x + pos["w"], max(height, pos["h"])
            panels.append(item)
        y += height
    for i, item in enumerate(panels, 1):
        item["id"] = i

    return json.dumps({
        "uid": DASHBOARD_UID, "title": "vROps health", "tags": ["vrops"], "schemaVersion": 41, "editable": True,
        "refresh": "1m", "time": {"from": "now-6h", "to": "now"}, "timezone": "browser",
        "templating": {"list": [
            {"name": "datasource", "label": "Data source", "type": "datasource", "query": "prometheus"},
            {"name": "vrops", "label": "vROps", "type": "query", "datasource": DS, "refresh": 2,
             "definition": "label_values(vrops_threshold, vrops)",
             "query": {"query": "label_values(vrops_threshold, vrops)", "refId": "vrops"}},
        ]},
        "panels": panels,
    }, indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--datasource-uid", default=DATASOURCE_UID, help="UID of your Prometheus data source")
    args = parser.parse_args()
    RULES_FILE.write_text(build_rules(args.datasource_uid))
    DASHBOARD_FILE.write_text(build_dashboard())
    print(f"{sum(map(len, GROUPS.values()))} alert rules, "
          f"{sum(p['type'] != 'row' for p in json.loads(DASHBOARD_FILE.read_text())['panels'])} panels")
