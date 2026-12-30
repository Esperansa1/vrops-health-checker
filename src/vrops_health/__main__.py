from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading

from prometheus_client import CollectorRegistry, start_http_server

from .client import VropsClient, VropsError
from .config import ConfigError, load
from .discover import discover
from .metrics import Store
from .runner import Runner
from .syslog import AuditTracker, SyslogServer

log = logging.getLogger(__name__)


def main() -> int:
    parser = argparse.ArgumentParser(prog="vrops-health", description="Prometheus exporter that checks the health of vROps")
    parser.add_argument("--config", help="path to config.yml (or VROPS_CONFIG)")
    parser.add_argument("--discover", action="store_true",
                        help="print what this vROps publishes, run every check once, and exit")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        cfg = load(args.config)
    except (ConfigError, OSError) as exc:
        log.error("configuration error: %s", exc)
        return 2
    logging.getLogger().setLevel(cfg.log_level)
    client = VropsClient(cfg.vrops)

    if args.discover:
        try:
            return discover(client, cfg)
        except VropsError as exc:
            log.error("discovery failed: %s", exc)
            return 1
        finally:
            client.close()

    store = Store(cfg.vrops.name)
    runner = Runner(cfg, client, store)
    if cfg.syslog.enabled:
        tracker = AuditTracker(cfg.syslog)
        store.add_live(tracker.result)
        SyslogServer(cfg.syslog, tracker).start()
        log.info("receiving audit messages on %s:%s (UDP and TCP)", cfg.syslog.listen, cfg.syslog.port)
    registry = CollectorRegistry()
    registry.register(store)
    start_http_server(cfg.port, cfg.listen, registry)
    runner.start()
    log.info("serving metrics for %s on %s:%s", cfg.vrops.name, cfg.listen, cfg.port)

    done = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: done.set())
    done.wait()
    log.info("shutting down")
    runner.stop()
    client.close()  # give the token back instead of leaving a session behind
    return 0


if __name__ == "__main__":
    sys.exit(main())
