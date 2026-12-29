import json
import re

import build_grafana as bg
import yaml

from vrops_health.config import DEFAULT_THRESHOLDS
from vrops_health.metrics import METRICS

RULES = [r for rules in bg.GROUPS.values() for r in rules]
# Not a condition: descriptive or already covered by a derived metric.
NO_ALERT = {
    "vrops_info", "vrops_adapter_running", "vrops_adapter_last_collection_age_seconds",
    "vrops_collector_objects_collected", "vrops_metric_probe_datapoints",
    "vrops_metric_probe_latency_seconds", "vrops_check_duration_seconds", "vrops_threshold",
}


def names(text):
    return {n for n in re.findall(r"\bvrops_[a-z_]+", text)}


def test_generated_files_are_current():
    assert bg.RULES_FILE.read_text() == bg.build_rules()
    assert bg.DASHBOARD_FILE.read_text() == bg.build_dashboard()


def test_only_exported_metrics_are_used():
    used = names(" ".join(r.expr for r in RULES))
    for panel in json.loads(bg.build_dashboard())["panels"]:
        used |= names(" ".join(t["expr"] for t in panel.get("targets", [])))
    assert used <= set(METRICS)


def test_every_metric_has_an_alert():
    assert set(METRICS) - names(" ".join(r.expr for r in RULES)) == NO_ALERT


def test_thresholds_exist_and_are_all_used():
    assert {r.limit for r in RULES if isinstance(r.limit, str)} == set(DEFAULT_THRESHOLDS)


def test_rule_ids_are_unique_and_valid():
    rules = [r for g in yaml.safe_load(bg.build_rules())["groups"] for r in g["rules"]]
    assert len({r["uid"] for r in rules}) == len({r["title"] for r in rules}) == len(rules)
    assert all(len(r["uid"]) <= 40 for r in rules)
