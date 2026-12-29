import pytest
from mock_vrops import MockVrops

from vrops_health.checks import CHECKS
from vrops_health.client import VropsClient
from vrops_health.config import Config, VropsConfig
from vrops_health.metrics import Result


class Env:
    def __init__(self):
        self.vrops = MockVrops()
        self.server = self.vrops.serve()
        url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.cfg = Config(vrops=VropsConfig(host=url, username="u", password="secret", name="lab", timeout_seconds=5))
        self.client = VropsClient(self.cfg.vrops)

    def run(self, check):
        out = Result()
        CHECKS[check](self.client, self.cfg, out)
        return out

    def value(self, out, name, *labels):
        """The value of the one series whose labels include all of `labels`."""
        found = [v for (n, ls), v in out.samples.items() if n == name and set(labels) <= set(ls)]
        assert len(found) <= 1, f"{name}{labels} is ambiguous: {found}"
        return found[0] if found else None


@pytest.fixture
def env():
    e = Env()
    yield e
    e.server.shutdown()
    e.server.server_close()
