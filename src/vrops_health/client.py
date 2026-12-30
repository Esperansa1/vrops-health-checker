"""Minimal suite-api client.

It holds one token and one HTTP session and reuses both. A checker that logged in on
every poll would be the session spammer it is meant to catch.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Iterator

import requests
import urllib3

from .config import VropsConfig

log = logging.getLogger(__name__)


class VropsError(Exception):
    """vROps could not be reached or gave an unusable answer."""


class AuthError(VropsError):
    """vROps rejected the credentials."""


class ApiError(VropsError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class VropsClient:
    def __init__(self, cfg: VropsConfig):
        self.cfg = cfg
        base = cfg.host if "://" in cfg.host else f"https://{cfg.host}"
        self.base = f"{base}/suite-api/api/"
        self.verify: bool | str = (cfg.ca_file or True) if cfg.verify_tls else False
        if not cfg.verify_tls:
            log.warning("TLS certificates of vROps are not verified (vrops.verify_tls is false)")
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        # Shared by all check threads; its connection pool keeps connections open.
        self._http = requests.Session()
        self._token: str | None = None
        self._lock = threading.Lock()
        self._auth_blocked_until = 0.0

    def _send(self, method: str, path: str, token: str | None, **kwargs: Any) -> requests.Response:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"{self.cfg.auth_scheme} {token}"
        try:
            # `verify` is passed per request: REQUESTS_CA_BUNDLE would override it on the session.
            return self._http.request(
                method, self.base + path, headers=headers, verify=self.verify,
                timeout=self.cfg.timeout_seconds, **kwargs,
            )
        except requests.RequestException as exc:
            raise VropsError(f"{method} {path}: {exc}") from exc

    def _get_token(self, stale: str | None = None) -> str:
        """Return the shared token, logging in only if there is none or it is `stale`."""
        with self._lock:
            if self._token and self._token != stale:
                return self._token
            if time.monotonic() < self._auth_blocked_until:
                raise AuthError("login was rejected recently; waiting before trying again")
            if self._token:
                self._release(self._token)
                self._token = None
            body = {"username": self.cfg.username, "password": self.cfg.password}
            if self.cfg.auth_source:
                body["authSource"] = self.cfg.auth_source
            resp = self._send("POST", "auth/token/acquire", None, json=body)
            if resp.status_code in (401, 403):
                self._auth_blocked_until = time.monotonic() + self.cfg.auth_backoff_seconds
                raise AuthError(f"login rejected for {self.cfg.username!r} (HTTP {resp.status_code})")
            self._token = self._json(resp, "auth/token/acquire")["token"]
            log.info("logged in to vROps as %s%s", self.cfg.username, " again (HTTP 401)" if stale else "")
            return self._token

    def _release(self, token: str) -> None:
        try:
            self._send("POST", "auth/token/release", token)
        except VropsError as exc:
            log.debug("could not release token: %s", exc)

    def close(self) -> None:
        with self._lock:
            if self._token:
                self._release(self._token)
                self._token = None
        self._http.close()

    @staticmethod
    def _json(resp: requests.Response, path: str) -> Any:
        if resp.status_code != 200:
            raise ApiError(resp.status_code, f"{path}: HTTP {resp.status_code}")
        try:
            return resp.json()
        except ValueError as exc:
            raise VropsError(f"{path}: response is not JSON") from exc

    def raw(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        token = self._get_token()
        resp = self._send(method, path, token, **kwargs)
        if resp.status_code == 401:  # expired, or vROps restarted
            resp = self._send(method, path, self._get_token(stale=token), **kwargs)
        return resp

    def get(self, path: str, **params: Any) -> Any:
        return self._json(self.raw("GET", path, params=params), path)

    def post(self, path: str, body: dict, **params: Any) -> Any:
        return self._json(self.raw("POST", path, json=body, params=params), path)

    def resources(self, query: dict, page_size: int = 1000) -> Iterator[dict]:
        page = 0
        while True:
            data = self.post("resources/query", query, page=page, pageSize=page_size)
            items = data.get("resourceList") or []
            yield from items
            page += 1
            total = (data.get("pageInfo") or {}).get("totalCount", 0)
            if not items or page * page_size >= total:
                return

    def latest_stats(self, resource_ids: list[str], batch: int = 50) -> dict[str, dict[str, float]]:
        """All current stat values as {resource id: {stat key: value}}."""
        out: dict[str, dict[str, float]] = {}
        for i in range(0, len(resource_ids), batch):
            body = {"resourceId": resource_ids[i:i + batch], "currentOnly": True, "maxSamples": 1}
            data = self.post("resources/stats/latest/query", body)
            for item in data.get("values") or []:
                stats = out.setdefault(item["resourceId"], {})
                for stat in (item.get("stat-list") or {}).get("stat") or []:
                    if stat.get("data"):
                        stats[stat["statKey"]["key"]] = float(stat["data"][-1])
        return out
