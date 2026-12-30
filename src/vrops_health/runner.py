"""Runs each check in its own thread, on its own interval."""

from __future__ import annotations

import logging
import threading
import time

from .checks import CHECKS
from .client import VropsClient, VropsError
from .config import Config
from .metrics import Result, Store

log = logging.getLogger(__name__)


class Runner:
    def __init__(self, cfg: Config, client: VropsClient, store: Store):
        self.cfg, self.client, self.store = cfg, client, store
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._status: dict[str, tuple[bool, float, float]] = {}  # success, duration, finished
        self._started = time.monotonic()
        thresholds = Result()
        for name, value in cfg.thresholds.items():
            thresholds.add("vrops_threshold", value, name=name)
        store.publish("thresholds", thresholds)
        store.add_live(self.status)

    def run_check(self, name: str) -> bool:
        start = time.monotonic()
        result = Result()
        try:
            CHECKS[name](self.client, self.cfg, result)
            success = True
        except VropsError as exc:
            log.error("check %s failed: %s", name, exc)
            success = False
        except Exception:
            log.exception("check %s failed unexpectedly", name)
            success = False
        # A failed check publishes nothing: partial data could look healthy.
        self.store.publish(f"check:{name}", result if success else Result())
        with self._lock:
            now = time.monotonic()
            recovered = success and not self._status.get(name, (True,))[0]
            self._status[name] = (success, now - start, now)
        if recovered:
            log.info("check %s works again", name)
        log.debug("check %s took %.2fs, %d samples", name, now - start, len(result.samples))
        return success

    def status(self) -> Result:
        out = Result()
        now = time.monotonic()
        with self._lock:
            status = dict(self._status)
        for name in CHECKS:
            success, duration, finished = status.get(name, (None, None, self._started))
            if success is not None:
                out.add("vrops_check_success", success, check=name)
                out.add("vrops_check_duration_seconds", duration, check=name)
            interval = getattr(self.cfg.intervals, name)
            out.add("vrops_check_age_intervals", (now - finished) / interval, check=name)
        return out

    def _loop(self, name: str) -> None:
        interval = getattr(self.cfg.intervals, name)
        while not self._stop.is_set():
            start = time.monotonic()
            self.run_check(name)
            self._stop.wait(max(1.0, interval - (time.monotonic() - start)))

    def start(self) -> None:
        for name in CHECKS:
            threading.Thread(target=self._loop, args=(name,), name=name, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
