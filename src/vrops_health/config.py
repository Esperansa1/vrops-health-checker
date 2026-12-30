"""Configuration: a YAML file, with VROPS_* environment variables for connection settings."""

from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    pass


@dataclass
class VropsConfig:
    host: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    password_file: str = ""
    auth_source: str = ""  # empty = let vROps use its default source
    auth_scheme: str = "vRealizeOpsToken"
    name: str = ""  # value of the `vrops` label; defaults to host
    verify_tls: bool = False
    ca_file: str = ""
    timeout_seconds: float = 30
    # After a rejected login, wait this long before trying again so that a wrong
    # password cannot lock the account.
    auth_backoff_seconds: float = 300
    # Extra base URLs (each node, the load balancer) probed without credentials.
    endpoints: list[str] = field(default_factory=list)


@dataclass
class IntervalsConfig:
    availability: float = 30
    services: float = 60
    nodes: float = 120
    collectors: float = 60
    metric_probe: float = 300


@dataclass
class NodesConfig:
    adapter_kinds: list[str] = field(default_factory=lambda: ["vCenter Operations Adapter"])
    # Object types that must report CPU and disk data.
    node_kind_regex: str = r"(?i)(node|cloud.?proxy|remote.?collector)$"
    exclude_kind_regex: str = r"(?i)fsdb"
    exclude_mount_regex: str = r"^/(proc|sys|dev|run)(/|$)"
    # vCenter VM name per Cloud Proxy, when it differs from the proxy's name.
    cloud_proxy_vms: dict[str, str] = field(default_factory=dict)


@dataclass
class CollectorsConfig:
    exclude_collector_regex: str = ""
    exclude_adapter_regex: str = ""


@dataclass
class ProbeConfig:
    samples: int = 5
    window_minutes: int = 60
    adapter_kinds: list[str] = field(default_factory=list)  # empty = any
    # Keys that vROps calculates daily, or that are not time series.
    exclude_key_regex: str = (
        r"(?i)^(badge|OnlineCapacityAnalytics|System Attributes|cost|reclaimable)"
    )


@dataclass
class SyslogConfig:
    enabled: bool = True
    listen: str = "0.0.0.0"
    port: int = 5514
    allowed_sources: list[str] = field(default_factory=list)  # CIDRs; empty = any
    window_minutes: int = 10
    session_idle_minutes: int = 30
    top_users: int = 50
    user_regex: str = r'(?i)\buser(?:[ _-]?name)?\s*[=:]\s*"?([^",;|\]\s]+)'
    client_ip_regex: str = (
        r'(?i)\b(?:client|source|remote)[ _-]?(?:ip|address)(?:[ _-]?address)?'
        r'\s*[=:]\s*"?([0-9a-fA-F.:]*[0-9a-fA-F])'
    )
    session_regex: str = r'(?i)\bsession(?:[ _-]?id)?\s*[=:]\s*"?([\w.-]+)'
    login_regex: str = r"(?i)\blog(?:ged)?[ _-]?in\b"
    logout_regex: str = r"(?i)\blog(?:ged)?[ _-]?(?:out|off)\b"
    failure_regex: str = r"(?i)\b(fail(?:ed|ure)?|denied|invalid|incorrect|rejected)\b"


# Exported as vrops_threshold{name=...}. The Grafana alerts and dashboard read these,
# so a limit is changed here and nowhere else.
DEFAULT_THRESHOLDS: dict[str, float] = {
    "disk_used_percent_warning": 80,
    "disk_used_percent_critical": 90,
    "cpu_used_percent_warning": 85,
    "cpu_used_percent_critical": 95,
    "memory_used_percent": 90,
    "swap_used_percent": 50,
    "inodes_used_percent": 85,
    "open_files_used_percent": 80,
    "processes_used_percent": 80,
    "disk_await_seconds": 0.05,
    "packet_loss_percent": 5,
    "api_latency_seconds": 5,
    "heartbeat_age_seconds": 900,
    "adapter_missed_collections": 3,
    "metric_drop_percent": 50,
    "probe_success_ratio": 0.6,
    "probe_data_age_seconds": 1800,
    "sessions_active": 100,
    "sessions_spike_ratio": 3,
    "user_recent_logins": 20,
    "user_open_sessions": 10,
    "audit_silence_seconds": 86400,
}


@dataclass
class Config:
    vrops: VropsConfig = field(default_factory=VropsConfig)
    listen: str = "0.0.0.0"
    port: int = 9877
    log_level: str = "INFO"
    intervals: IntervalsConfig = field(default_factory=IntervalsConfig)
    nodes: NodesConfig = field(default_factory=NodesConfig)
    collectors: CollectorsConfig = field(default_factory=CollectorsConfig)
    metric_probe: ProbeConfig = field(default_factory=ProbeConfig)
    syslog: SyslogConfig = field(default_factory=SyslogConfig)
    thresholds: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_THRESHOLDS))


def _build(cls: type, data: Any, path: str) -> Any:
    if data is None:
        return cls()
    if not isinstance(data, dict):
        raise ConfigError(f"{path or 'config'} must be a mapping")
    known = {f.name: f for f in dataclasses.fields(cls)}
    unknown = set(data) - set(known)
    if unknown:
        raise ConfigError(f"unknown setting(s) in {path or 'config'}: {', '.join(sorted(map(str, unknown)))}")
    defaults = cls()
    values = {}
    for key, value in data.items():
        where = f"{path}.{key}" if path else key
        default = getattr(defaults, key)
        if key == "thresholds":
            bad = set(value or {}) - set(DEFAULT_THRESHOLDS)
            if bad:
                raise ConfigError(f"unknown threshold(s): {', '.join(sorted(map(str, bad)))}")
            values[key] = {**DEFAULT_THRESHOLDS, **{k: _number(v, f"{where}.{k}") for k, v in (value or {}).items()}}
        elif dataclasses.is_dataclass(default):
            values[key] = _build(type(default), value, where)
        elif value is None:
            continue
        elif isinstance(default, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"{where} must be true or false")
            values[key] = value
        elif isinstance(default, (int, float)):
            values[key] = _number(value, where)
        elif not isinstance(value, type(default)):
            raise ConfigError(f"{where} must be a {type(default).__name__}")
        else:
            values[key] = value
    return cls(**values)


def _number(value: Any, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{where} must be a number")
    return value


def load(path: str | None, env: dict[str, str] | None = None) -> Config:
    env = dict(os.environ) if env is None else env
    data = yaml.safe_load(Path(path).read_text()) if path else {}
    cfg: Config = _build(Config, data, "")

    for name in ("host", "username", "password", "password_file", "auth_source", "name", "ca_file"):
        value = env.get(f"VROPS_{name.upper()}")
        if value:
            setattr(cfg.vrops, name, value)
    if cfg.vrops.password_file and not cfg.vrops.password:
        cfg.vrops.password = Path(cfg.vrops.password_file).read_text().rstrip("\r\n")

    cfg.vrops.host = cfg.vrops.host.rstrip("/")
    for name in ("host", "username", "password"):
        if not getattr(cfg.vrops, name):
            raise ConfigError(f"vrops.{name} is required (or set VROPS_{name.upper()})")
    if not cfg.vrops.name:
        cfg.vrops.name = cfg.vrops.host.split("://")[-1]
    if cfg.metric_probe.samples < 1:
        raise ConfigError("metric_probe.samples must be at least 1")
    for f in dataclasses.fields(cfg.intervals):
        if getattr(cfg.intervals, f.name) < 1:
            raise ConfigError(f"intervals.{f.name} must be at least 1 second")
    return cfg
