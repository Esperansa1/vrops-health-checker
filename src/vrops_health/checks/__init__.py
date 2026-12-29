from . import availability, collectors, metric_probe, nodes, services

CHECKS = {
    "availability": availability.run,
    "services": services.run,
    "nodes": nodes.run,
    "collectors": collectors.run,
    "metric_probe": metric_probe.run,
}
