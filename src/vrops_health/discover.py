"""`vrops-health --discover`: show what this vROps really publishes.

Object types and some stat keys differ between versions and are not fully documented.
This prints them, then runs every check once and lists the metrics that got no data.
"""

from __future__ import annotations

from .checks import CHECKS
from .checks.nodes import split_key
from .client import VropsClient, VropsError
from .config import Config
from .metrics import METRICS, Result

_LIVE = ("vrops_audit_", "vrops_user_", "vrops_threshold", "vrops_check_")


def discover(client: VropsClient, cfg: Config) -> int:
    kinds: dict[str, set[str]] = {}
    ids: dict[str, str] = {}
    for res in client.resources({"adapterKind": cfg.nodes.adapter_kinds}):
        ids[res["identifier"]] = res["resourceKey"]["resourceKindKey"]
        kinds.setdefault(res["resourceKey"]["resourceKindKey"], set())
    for rid, stats in client.latest_stats(list(ids)).items():
        for key in stats:
            base, instance = split_key(key)
            kinds[ids[rid]].add(f"{base}  [{instance}]" if instance else base)
    print(f"Self-monitoring objects of {cfg.nodes.adapter_kinds}: {len(ids)}")
    for kind, keys in sorted(kinds.items()):
        print(f"\n{kind} ({sum(k == kind for k in ids.values())} objects, {len(keys)} keys)")
        for key in sorted(keys):
            print(f"  {key}")

    print("\nCollectors")
    for c in client.get("collectors").get("collector") or []:
        print(f"  {c.get('name')}  type={c.get('type')} local={c.get('local')} state={c.get('state')}")

    print("\nChecks")
    found: set[str] = set()
    failed = False
    for name, check in CHECKS.items():
        out = Result()
        try:
            check(client, cfg, out)
            print(f"  {name}: ok, {len(out.samples)} samples")
        except VropsError as exc:
            failed = True
            print(f"  {name}: FAILED: {exc}")
        found |= {metric for metric, _ in out.samples}
    missing = [m for m in METRICS if m not in found and not m.startswith(_LIVE)]
    print("\nMetrics without data (their alerts cannot fire): " + (", ".join(missing) or "none"))
    return 1 if failed else 0
