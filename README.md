# log-sla-audit-cli (free / MIT)

Turn raw **Nginx** (combined or custom `log_format`), **AWS ALB**, or
**Cloudflare Logpush NDJSON** access logs into a client-ready **SLA availability
report** — locally, in one Python file, with nothing uploaded anywhere.

```
python log_sla_audit.py --input access.log --sla-target 99.9
# -> sla_report.html  (print-to-PDF friendly)
# -> sla_summary.json (CI / archive / trend input)
```

## What it measures

| Metric | Output |
|---|---|
| Total requests | `total_requests` |
| 5xx error count & error rate | `errors_5xx`, `error_rate_pct` |
| SLA availability % | `availability_pct` |
| Single SLA target (default 99.9%) pass/fail | `sla.target_pct`, `sla.pass` |
| Error budget remaining | `sla.budget_remaining` (+ %) |
| P50 / P95 / P99 latency (ms) | `p50_ms`, `p95_ms`, `p99_ms` |

- **4xx is not an outage** — only 5xx (and connection failures) count against
  availability, which is the standard contract wording.
- **gzip auto-detected** — `.gz` files are streamed natively; magic-byte
  detection also catches compressed files with the wrong extension.
- **Nginx custom formats** — pass your exact `log_format` string via
  `--format`; `$request_time` / `$upstream_response_time` are turned into
  latency, `$host`/`$http_host` into the host, `$uri`/`$request_uri` into the
  URL.
- **Latency sources** — Nginx `$request_time`/`$upstream_response_time`
  (seconds), ALB processing-time sum (seconds), Cloudflare
  `OriginResponseTime`/`EdgeResponseTime` (nanoseconds, per the Logpush field
  reference).

## Install

No install. Requires **Python 3.8+** (preinstalled on most macOS/Linux; free
on Windows). Zero third-party dependencies — audit the whole source.

## Usage

```bash
# Single file, default SLA target 99.9%
python log_sla_audit.py --input /var/log/nginx/access.log

# Custom Nginx log_format with request_time
python log_sla_audit.py --input access.log \
  --format '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time'

# Stricter target + report labels
python log_sla_audit.py --input access.log --sla-target 99.95 \
  --service "Public API" --client "Acme Widgets" --period "December 2026" \
  --out-dir ./reports
```

Outputs land in `--out-dir` (default current directory).

## Self-test

```bash
python -I log_sla_audit.py --demo
```

Generates realistic sample logs in **all three formats** (Nginx combined,
Nginx custom with `$request_time`, AWS ALB, and a gzipped Cloudflare JSONL
file), parses every line, and verifies the metrics pipeline. Exit code `0` =
all checks passed.

## Why not Datadog / Better Stack?

| | Datadog Log Mgmt | Better Stack | **log-sla-audit-cli** |
|---|---|---|---|
| Pricing | ~$0.10/GB ingest + $1.70/million indexed events | $45–$375/mo (Nano–Mega) | **free (MIT)** |
| Typical 500 GB/mo | ~$900/mo (third-party estimate) | $45+/mo | $0 |
| Client-ready SLA report | manual screenshots | manual assembly | **auto-generated** |
| Logs leave your machine | yes (cloud) | yes (cloud) | **never** |
| Maintenance-window exclusion | no | no | **Pro** |
| Fault-window forensics + credit calc | no | no | **Pro** |

Need multi-site batch runs, maintenance-window exclusion, fault-window
forensics (`incidents.csv/json`), multi-SLA targets with contract **service
credit** calculation, white-label branded monthly reports, and multi-month
trends?

→ **[Upgrade to log-sla-audit-cli Pro — $16 one-time](https://github.com/lcwhgzsyzc-boop/log-sla-audit-cli/releases)**

## License

MIT — see [LICENSE](LICENSE).
