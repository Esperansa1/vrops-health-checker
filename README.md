# vROps health checker

Checks the health of VMware vROps (also sold as Aria Operations and VCF Operations) from the outside,
exports the results to Prometheus, and ships a Grafana dashboard and Grafana-managed alert rules.

```
vROps suite-api ──poll──▶ exporter ──scrape──▶ Prometheus ──▶ Grafana (dashboard + alerts)
vROps audit log ─syslog─▶    │
```

## What is checked

| Area | Checks |
|---|---|
| Access | API answers, login works, API latency, each node's URL answers |
| Nodes and Cloud Proxies | CPU, every mount point (warning, critical, "full within 24 h"), memory, swap, inodes, open files, processes, disk latency, NTP, packet loss, node stopped reporting |
| Cloud Proxies | Up, heartbeat age, metrics collected is not 0, sharp drop in metrics, has adapters, disappeared |
| Adapter instances | Receiving data, last collection is recent, metrics and objects are not 0. Stopped adapters are ignored |
| Random metric | Draws random object/metric pairs, queries them, and checks that data comes back and is recent |
| Sessions | Active UI and API sessions, sudden rise, logins per user and client IP, open sessions per user |
| Services | Node status, health of each service, watchdog restarts |
| The checker itself | Exporter down, check failing or stuck, vROps not supplying data that a check needs |

## Run it

1. Create a **read-only** vROps account with access to all objects.
2. Configure:

   ```bash
   cp config.example.yml config.yml        # set vrops.host, username, endpoints
   mkdir -m 700 secrets
   printf '%s' 'the-password' > secrets/vrops_password
   chmod 644 secrets/vrops_password        # the container user must be able to read it
   echo 'GRAFANA_ADMIN_PASSWORD=change-me' > .env
   ```

3. See what your vROps publishes. **Do this before relying on the alerts** (see the next section):

   ```bash
   docker compose run --rm exporter --config /etc/vrops-health/config.yml --discover
   ```

4. Start: `docker compose up -d`. Grafana is on port 3000, folder *vROps*.
5. In vROps, open the User Activity Audit page (Administration > Audit), choose *Configure*, and send the log to
   this host, port 5514. Without this, session totals still work, but no user can be named.
6. In Grafana, route the label `service=vrops` (and `severity=critical|warning`) to a contact point.
   Notification policies are not provisioned, because that would replace your existing ones.

Existing Grafana: run `python tools/build_grafana.py --datasource-uid <uid>`, then copy
`grafana/provisioning/alerting/` and import `grafana/dashboards/vrops-health.json`. The Prometheus job must be
named `vrops-health`.

## Confirm on your system

This was built from Broadcom's published API and metric reference and tested against a mock, not a live vROps.
These points are not documented, so the code is tolerant and `--discover` or an alert shows if a guess is wrong:

| Assumption | If it is wrong |
|---|---|
| Self-monitoring objects have adapter kind `vCenter Operations Adapter` | Alert "vROps does not publish data that a check needs"; set `nodes.adapter_kinds` |
| Mount points appear in keys like `disk\|fileSystem:/storage/db\|used` | `/storage/db` and `/storage/log` still work through their own keys; `--discover` shows the real keys |
| Cloud Proxies have self-monitoring objects whose name ends in the proxy name | Falls back to the proxy's VM in vCenter (disk data needs VMware Tools); otherwise "Node does not report" fires. Set `nodes.cloud_proxy_vms` if the VM name differs |
| Format of the audit syslog lines | Alert "Audit messages are not understood"; the first such line is logged. Adjust `syslog.*_regex` |
| Key of the packet loss metric | No packet loss series; listed by `--discover` |

## Environment variables

They take precedence over `config.yml`. Empty variables are ignored, and an invalid value stops the start.

| Variable | Meaning |
|---|---|
| `VROPS_CONFIG` | Path of the config file, if `--config` is not given |
| `VROPS_HOST`, `VROPS_USERNAME`, `VROPS_AUTH_SOURCE`, `VROPS_NAME` | As in the `vrops` section |
| `VROPS_PASSWORD` or `VROPS_PASSWORD_FILE` | The password, or a file that contains it |
| `VROPS_VERIFY_TLS`, `VROPS_CA_FILE` | Certificate verification |
| `VROPS_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |

## Good to know

- **Limits** live in `config.yml` under `thresholds`. The exporter publishes them as `vrops_threshold`, and the
  alerts and dashboard lines read them, so nothing has to be regenerated.
- **Session totals** refresh about every 5 minutes, because vROps publishes them that way. Syslog data is immediate,
  but is kept in memory and restarts empty. Open sessions per user is an estimate: a session counts as closed after
  a logout or 30 idle minutes.
- **TLS certificates are not verified by default**, so someone who can intercept the traffic could read the vROps
  password. To verify them, set `vrops.verify_tls: true` and, for an internal CA, `vrops.ca_file`.
- **The checker is not a session spammer.** It logs in once and reuses the token and the connection. On a 401 it logs
  in again and retries once. It returns the token on shutdown. After a rejected login it waits 5 minutes so that a wrong password does not lock the account.
- **Failed checks publish nothing** rather than stale or partial values, and raise their own alert.
- **Syslog is unauthenticated.** Restrict it with `syslog.allowed_sources` or a firewall.
- One exporter monitors one vROps. For more, run one exporter each; the dashboard has a selector.

## Development

```bash
pip install -e '.[dev]'
pytest
python tools/build_grafana.py            # after changing alerts or panels
python tests/mock_vrops.py 8080 --broken # a failing vROps to try things on
```

To add a check: write `run(client, cfg, out)` in `src/vrops_health/checks/`, add its metrics to `METRICS`, and add a
rule to `tools/build_grafana.py`. A test fails if a metric has no alert.

## Ideas not implemented yet

- **Security and expiry:** TLS certificate days left (UI, nodes, Cloud Proxies), license days left and usage,
  failed logins per user and address, service account password expiry.
- **End-to-end freshness:** compare a VM's CPU in vCenter with the same metric in vROps to find real collection lag.
- **Canary alert:** a symptom that is always true, to prove that vROps still generates and sends alerts.
- **Outbound notifications:** send a test through each notification plugin.
- **Capacity:** objects and metrics per node and proxy against Broadcom's sizing limits.
- **Nightly jobs:** dynamic threshold and capacity calculation finished, and on time.
- **Cluster:** HA/CA state, node count changed, unbalanced nodes, Cassandra and FSDB health.
- **Drift:** nodes or Cloud Proxies on different versions, content or policies changed.
- **Backups:** age of the last successful backup or snapshot; forgotten snapshots on vROps VMs.
- **Dashboards and reports:** load a key dashboard and time it; check that scheduled reports were created.
- **Coverage:** every vCenter has an adapter, and its object count matches vCenter.
- **API abuse:** request rate per client, to find scripts that overload the suite-api.
