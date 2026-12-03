#!/usr/bin/env python3
"""log-sla-audit-cli (free / MIT) — offline access-log SLA audit.

Turn raw Nginx (combined/custom), AWS ALB, or Cloudflare Logpush NDJSON
access logs into an SLA availability report:

  * total requests, 5xx error count and error rate
  * SLA availability % against a single target (default 99.9%)
  * P50 / P95 / P99 latency in milliseconds
  * error-budget remaining (allowed vs. used)
  * `sla_report.html` (print-to-PDF friendly) and `sla_summary.json`

Supported files: ``.log`` / ``.jsonl`` / ``.gz`` (gzip is auto-detected).

Pure Python 3.8+ standard library. No third-party packages. No network. The
whole source is auditable — nothing ever leaves your machine.

Run the built-in self-test with:  python -I log_sla_audit.py --demo
"""

from __future__ import annotations

import argparse
import gzip
import json
import math
import random
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "1.0.0"
PRODUCT = "log-sla-audit-cli"
PROJECT_URL = "https://github.com/yourname/log-sla-audit-cli"

NGINX_DEFAULT_FORMAT = (
    '$remote_addr - $remote_user [$time_local] "$request" '
    '$status $body_bytes_sent "$http_referer" "$http_user_agent"'
)
ALB_TYPES = {"http", "https", "h2", "grpcs", "ws", "wss"}
GZIP_MAGIC = b"\x1f\x8b"

# --------------------------------------------------------------------------- #
# small parsing helpers
# --------------------------------------------------------------------------- #


def _to_int(value):
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if not s or s == "-":
        return None
    try:
        return int(s)
    except ValueError:
        return None


def _to_float(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip()
    if not s or s == "-":
        return None
    try:
        return float(s)
    except ValueError:
        return None


def parse_nginx_ts(s):
    if not s:
        return None
    s = s.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def parse_iso_ts(s):
    if not s:
        return None
    s = str(s).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def split_request(req):
    """Split ``"GET /path HTTP/1.1"`` into (method, url, protocol)."""
    parts = (req or "").split(" ", 2)
    if len(parts) == 1:
        return "", parts[0], ""
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return parts[0], parts[1], parts[2]


def tokenize(line):
    """Split a log line into tokens, honouring "quoted" and [bracketed] fields.

    Quoted and bracketed spans are returned as single tokens without their
    delimiters; whitespace between tokens is dropped; ``-`` remains its own
    token (it is a meaningful nginx placeholder).
    """
    tokens = []
    cur = []
    in_quote = False
    in_bracket = False
    for ch in line:
        if in_quote:
            if ch == '"':
                in_quote = False
                tokens.append("".join(cur))
                cur = []
            else:
                cur.append(ch)
        elif in_bracket:
            if ch == "]":
                in_bracket = False
                tokens.append("".join(cur))
                cur = []
            else:
                cur.append(ch)
        elif ch == '"':
            in_quote = True
        elif ch == "[":
            in_bracket = True
        elif ch in " \t":
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        tokens.append("".join(cur))
    return tokens


def align_format(fmt_tokens, line_tokens):
    """Map ``$variable`` format tokens onto positional line tokens.

    Literal separator tokens in the format (``-``, empty quoted spans, etc.)
    consume exactly one line token, so a custom ``log_format`` string and its
    log line share the same positional layout after tokenizing both with the
    same tokenizer.
    """
    mapping = {}
    li = 0
    n = len(line_tokens)
    for ft in fmt_tokens:
        if ft.startswith("$"):
            if li < n:
                mapping[ft[1:]] = line_tokens[li]
                li += 1
        else:
            if li < n:
                li += 1
    return mapping


# --------------------------------------------------------------------------- #
# readers
# --------------------------------------------------------------------------- #


def iter_lines(path):
    """Yield text lines from ``.log``/``.jsonl``/``.gz``, streaming.

    gzip is detected by extension *or* by the ``1f 8b`` magic bytes, so a
    compressed file is read correctly even if its name lost the ``.gz`` suffix.
    """
    p = Path(path)
    is_gz = p.suffix.lower() == ".gz"
    if not is_gz:
        try:
            with open(p, "rb") as fh:
                is_gz = fh.read(2) == GZIP_MAGIC
        except OSError:
            is_gz = False
    opener = gzip.open if is_gz else open
    with opener(p, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            yield line.rstrip("\n").rstrip("\r")


# --------------------------------------------------------------------------- #
# format parsers -> normalized records
# --------------------------------------------------------------------------- #


def parse_nginx(line, fmt_tokens):
    toks = tokenize(line)
    if not toks:
        return None
    mapping = align_format(fmt_tokens, toks)
    ts = parse_nginx_ts(mapping.get("time_local"))
    if ts is None:
        return None
    status = _to_int(mapping.get("status"))
    if status is None:
        return None

    method, url, _proto = split_request(mapping.get("request", ""))
    latency_ms = None
    rt = mapping.get("request_time")
    if rt is not None and rt != "-":
        val = _to_float(rt)
        if val is not None:
            latency_ms = val * 1000.0
    if latency_ms is None:
        urt = mapping.get("upstream_response_time")
        if urt is not None and urt != "-":
            val = _to_float(urt.split(",")[0])
            if val is not None:
                latency_ms = val * 1000.0

    host = mapping.get("host") or mapping.get("http_host") or None
    if not url:
        url = mapping.get("uri") or mapping.get("request_uri") or ""
    return {
        "ts": ts,
        "status": status,
        "latency_ms": latency_ms,
        "method": method,
        "url": url,
        "host": host,
        "fmt": "nginx",
    }


def parse_alb(line):
    toks = tokenize(line)
    if len(toks) < 13:
        return None
    ts = parse_iso_ts(toks[1])
    if ts is None:
        return None
    elb_status = _to_int(toks[8])
    target_status = _to_int(toks[9])
    status = elb_status if elb_status is not None else target_status
    if status is None:
        return None

    rp = _to_float(toks[5])
    tp = _to_float(toks[6])
    rsp = _to_float(toks[7])
    latency_ms = None
    if None not in (rp, tp, rsp) and rp >= 0 and tp >= 0 and rsp >= 0:
        latency_ms = (rp + tp + rsp) * 1000.0

    method, url, _proto = split_request(toks[12] if len(toks) > 12 else "")
    host = toks[18] if len(toks) > 18 else None
    if host in ("-", ""):
        host = None
    return {
        "ts": ts,
        "status": status,
        "latency_ms": latency_ms,
        "method": method,
        "url": url,
        "host": host,
        "fmt": "alb",
    }


def _first_present(obj, keys):
    for key in keys:
        if key in obj:
            return obj[key]
    return None


def parse_cloudflare(line):
    try:
        obj = json.loads(line)
    except Exception:
        return None
    if isinstance(obj, list):
        # Tolerate a JSON array of objects on a single line.
        records = []
        for item in obj:
            rec = _parse_cloudflare_obj(item)
            if rec:
                records.append(rec)
        return records
    return _parse_cloudflare_obj(obj)


def _parse_cloudflare_obj(obj):
    if not isinstance(obj, dict):
        return None
    ts_s = _first_present(
        obj,
        ["EdgeStartTimestamp", "EdgeEndTimestamp", "ClientRequestStartTime", "timestamp"],
    )
    ts = parse_iso_ts(ts_s)
    if ts is None:
        return None
    status = _to_int(_first_present(obj, ["EdgeResponseStatus", "OriginResponseStatus"]))
    if status is None:
        return None
    # Cloudflare Logpush reports Origin/EdgeResponseTime in nanoseconds.
    latency_ms = None
    raw = _first_present(obj, ["OriginResponseTime", "EdgeResponseTime"])
    if raw is not None and raw != "":
        val = _to_float(raw)
        if val is not None and 0 <= val <= 3.6e12:  # 0 .. 1 hour in ns
            latency_ms = val / 1e6
    method = obj.get("ClientRequestMethod") or ""
    url = obj.get("ClientRequestURI") or obj.get("ClientRequestPath") or ""
    host = obj.get("ClientRequestHost") or obj.get("Host") or None
    return {
        "ts": ts,
        "status": status,
        "latency_ms": latency_ms,
        "method": method,
        "url": url,
        "host": host,
        "fmt": "cloudflare",
    }


def sniff_format(line):
    """Detect the log family from the first non-empty line."""
    stripped = line.strip()
    if stripped.startswith("{"):
        return "cloudflare"
    parts = stripped.split(" ", 2)
    if len(parts) >= 2 and parts[0].lower() in ALB_TYPES and re_looks_iso(parts[1]):
        return "alb"
    return "nginx"


def re_looks_iso(s):
    return (
        len(s) >= 19
        and s[4] == "-"
        and s[7] == "-"
        and s[10] == "T"
        and s[13] == ":"
        and s[16] == ":"
    )


# --------------------------------------------------------------------------- #
# aggregation
# --------------------------------------------------------------------------- #


def percentile(sorted_values, p):
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (p / 100.0) * (len(sorted_values) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return sorted_values[lo]
    frac = rank - lo
    return sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac


class Analyzer:
    """Streaming, O(1)-ish aggregator (latency samples are kept for exact pctls)."""

    def __init__(self):
        self.total = 0
        self.errors_5xx = 0
        self.errors_conn = 0
        self.status_counts = Counter()
        self.method_counts = Counter()
        self.latency = []
        self.first_ts = None
        self.last_ts = None

    @property
    def total_errors(self):
        return self.errors_5xx + self.errors_conn

    def add(self, rec):
        self.total += 1
        status = rec["status"]
        self.status_counts[status] += 1
        if status >= 500:
            self.errors_5xx += 1
        elif status == 0:
            self.errors_conn += 1

        lat = rec.get("latency_ms")
        if lat is not None and lat >= 0:
            self.latency.append(lat)

        ts = rec.get("ts")
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts

        if rec.get("method"):
            self.method_counts[rec["method"]] += 1

    def metrics(self):
        total = self.total
        errors = self.total_errors
        error_rate = (errors / total * 100.0) if total else 0.0
        availability = ((total - errors) / total * 100.0) if total else 100.0
        lat = sorted(self.latency)
        return {
            "total_requests": total,
            "errors_5xx": self.errors_5xx,
            "errors_conn": self.errors_conn,
            "total_errors": errors,
            "error_rate_pct": round(error_rate, 4),
            "availability_pct": round(availability, 4),
            "p50_ms": round(percentile(lat, 50), 2) if lat else None,
            "p95_ms": round(percentile(lat, 95), 2) if lat else None,
            "p99_ms": round(percentile(lat, 99), 2) if lat else None,
            "latency_samples": len(lat),
            "status_counts": {str(k): v for k, v in sorted(self.status_counts.items())},
            "first_ts": _iso(self.first_ts),
            "last_ts": _iso(self.last_ts),
        }


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00") if dt else None


def sla_result(total, errors, target_pct):
    availability = ((total - errors) / total * 100.0) if total else 100.0
    allowed = total * (100.0 - target_pct) / 100.0
    used = errors
    remaining = allowed - used
    remaining_pct = (remaining / allowed * 100.0) if allowed > 0 else 0.0
    return {
        "target_pct": target_pct,
        "pass": availability >= target_pct,
        "availability_pct": round(availability, 4),
        "allowed_errors": round(allowed, 2),
        "errors_used": used,
        "budget_remaining": round(remaining, 2),
        "budget_remaining_pct": round(remaining_pct, 2),
    }


# --------------------------------------------------------------------------- #
# file / pipeline
# --------------------------------------------------------------------------- #


def analyze_file(path, analyzer, nginx_format=None):
    custom_fmt = tokenize(nginx_format) if nginx_format else None
    detected = None
    fmt_tokens = None
    lines = 0
    parsed = 0
    for line in iter_lines(path):
        if not line.strip():
            continue
        if detected is None:
            detected = sniff_format(line)
            if detected == "nginx":
                fmt_tokens = custom_fmt if custom_fmt else tokenize(NGINX_DEFAULT_FORMAT)
        lines += 1
        rec = None
        if detected == "nginx":
            rec = parse_nginx(line, fmt_tokens)
        elif detected == "alb":
            rec = parse_alb(line)
        elif detected == "cloudflare":
            rec = parse_cloudflare(line)
        if rec is None:
            continue
        records = rec if isinstance(rec, list) else [rec]
        for r in records:
            analyzer.add(r)
            parsed += 1
    return {
        "path": str(path),
        "format": detected or "unknown",
        "lines": lines,
        "parsed": parsed,
    }


def run_analysis(paths, out_dir, nginx_format=None, sla_target=99.9,
                 service=None, client=None, period=None):
    analyzer = Analyzer()
    files_info = [analyze_file(p, analyzer, nginx_format=nginx_format) for p in paths]
    metrics = analyzer.metrics()
    sla = sla_result(metrics["total_requests"], metrics["total_errors"], sla_target)

    if not period:
        start = metrics["first_ts"][:16] if metrics["first_ts"] else "-"
        end = metrics["last_ts"][:16] if metrics["last_ts"] else "-"
        period = f"{start} .. {end} (UTC)"

    summary = {
        "product": PRODUCT,
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00"),
        "service": service,
        "client": client,
        "period": period,
        "files": files_info,
        "metrics": metrics,
        "sla": sla,
    }

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "sla_summary.json"
    html_path = out / "sla_report.html"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    html_path.write_text(
        render_report_html(summary), encoding="utf-8"
    )
    summary["_json_path"] = str(json_path)
    summary["_html_path"] = str(html_path)
    return summary, files_info


# --------------------------------------------------------------------------- #
# HTML report
# --------------------------------------------------------------------------- #


def render_report_html(s):
    m = s["metrics"]
    sla = s["sla"]
    status_counts = m["status_counts"]

    def num(v):
        return "-" if v is None else f"{v:,}"

    rows = "".join(
        f"<tr><td>{code}</td><td class='num'>{count:,}</td></tr>"
        for code, count in status_counts.items()
    )
    ok = "PASS" if sla["pass"] else "FAIL"
    cls = "pass" if sla["pass"] else "fail"

    title = f"{s.get('service') or 'Service'} — SLA Report"
    subtitle = f"{s.get('client') or ''} · {s.get('period') or ''}".strip(" ·")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{ --ink:#0f172a; --mut:#64748b; --ok:#059669; --bad:#dc2626; --line:#e2e8f0; }}
  * {{ box-sizing: border-box; }}
  body {{ font: 15px/1.5 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         color: var(--ink); max-width: 880px; margin: 32px auto; padding: 0 24px; }}
  h1 {{ font-size: 24px; margin: 0 0 2px; }}
  .sub {{ color: var(--mut); margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; }}
  .card {{ border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; }}
  .card .k {{ font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--mut); }}
  .card .v {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 4px 12px; border-radius: 999px; font-weight: 700; }}
  .pass {{ background: #ecfdf5; color: var(--ok); }}
  .fail {{ background: #fef2f2; color: var(--bad); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 24px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line); }}
  th {{ font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: var(--mut); }}
  td.num, th.num {{ text-align: right; }}
  .foot {{ margin-top: 32px; font-size: 12px; color: var(--mut); border-top: 1px solid var(--line); padding-top: 12px; }}
  @media print {{ body {{ max-width: none; margin: 0; }} .card {{ break-inside: avoid; }} }}
</style>
</head>
<body>
  <h1>{title}</h1>
  <div class="sub">{subtitle}</div>

  <div class="grid">
    <div class="card"><div class="k">Total requests</div><div class="v">{num(m['total_requests'])}</div></div>
    <div class="card"><div class="k">5xx errors</div><div class="v">{num(m['errors_5xx'])}</div></div>
    <div class="card"><div class="k">Error rate</div><div class="v">{m['error_rate_pct']}%</div></div>
    <div class="card"><div class="k">Availability</div><div class="v">{m['availability_pct']}%</div></div>
    <div class="card"><div class="k">P50 latency</div><div class="v">{m['p50_ms'] if m['p50_ms'] is not None else '-'} ms</div></div>
    <div class="card"><div class="k">P95 latency</div><div class="v">{m['p95_ms'] if m['p95_ms'] is not None else '-'} ms</div></div>
    <div class="card"><div class="k">P99 latency</div><div class="v">{m['p99_ms'] if m['p99_ms'] is not None else '-'} ms</div></div>
  </div>

  <h2 style="margin-top:28px">SLA target {sla['target_pct']}% — <span class="badge {cls}">{ok}</span></h2>
  <table>
    <tr><th>Metric</th><th class="num">Value</th></tr>
    <tr><td>Measured availability</td><td class="num">{sla['availability_pct']}%</td></tr>
    <tr><td>Allowed errors (budget)</td><td class="num">{sla['allowed_errors']:,}</td></tr>
    <tr><td>Errors used</td><td class="num">{sla['errors_used']:,}</td></tr>
    <tr><td>Error budget remaining</td><td class="num">{sla['budget_remaining']:,} ({sla['budget_remaining_pct']}%)</td></tr>
  </table>

  <h2 style="margin-top:28px">Status code distribution</h2>
  <table>
    <tr><th>Status</th><th class="num">Requests</th></tr>
    {rows}
  </table>

  <div class="foot">
    Generated offline by <strong>{PRODUCT}</strong> v{VERSION} (MIT open source) —
    <a href="{PROJECT_URL}">{PROJECT_URL}</a>. No log data left your machine.
  </div>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# demo / self-test
# --------------------------------------------------------------------------- #


def _weighted_status(rng):
    r = rng.random()
    if r < 0.94:
        return 200
    if r < 0.965:
        return 404
    if r < 0.985:
        return 500
    if r < 0.993:
        return 502
    return 503


def _ip(rng):
    return ".".join(str(rng.randint(1, 254)) for _ in range(4))


def _ua(rng):
    return rng.choice(
        [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Gecko/20100101 Firefox/121.0",
            "curl/8.4.0",
            "python-requests/2.31.0",
        ]
    )


def generate_demo_files(base):
    """Create deterministic, realistic sample logs in all 3 formats (+ gzip).

    Returns a list of (path, nginx_format_or_None, expected_parsed, expected_5xx).
    """
    rng = random.Random(42)
    out = []
    t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    methods = ["GET", "GET", "GET", "GET", "POST", "GET", "PUT", "HEAD"]
    urls = [
        "/api/v1/orders",
        "/api/v1/products",
        "/api/v1/customers",
        "/health",
        "/login",
        "/checkout",
        "/static/app.js",
        "/favicon.ico",
    ]

    # 1) Nginx combined ---------------------------------------------------- #
    path = base / "demo_nginx_combined.log"
    expected = errs = 0
    ts = t0
    with open(path, "w", encoding="utf-8") as fh:
        for _ in range(600):
            ts += timedelta(seconds=rng.randint(1, 120))
            status = _weighted_status(rng)
            size = rng.randint(200, 8000)
            referer = rng.choice(["-", "https://example.com/", "-", "https://example.com/login"])
            fh.write(
                f'{_ip(rng)} - {rng.choice(["alice", "bob", "-", "-"])} '
                f'[{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
                f'"{rng.choice(methods)} {rng.choice(urls)} HTTP/1.1" '
                f'{status} {size} "{referer}" "{_ua(rng)}"\n'
            )
            expected += 1
            if status >= 500:
                errs += 1
    out.append((path, None, expected, errs))

    # 2) Nginx custom (with $request_time) --------------------------------- #
    custom_fmt = (
        '$remote_addr - $remote_user [$time_local] "$request" '
        '$status $body_bytes_sent "$http_referer" "$http_user_agent" $request_time'
    )
    path = base / "demo_nginx_custom.log"
    expected = errs = 0
    ts = t0
    with open(path, "w", encoding="utf-8") as fh:
        for _ in range(400):
            ts += timedelta(seconds=rng.randint(1, 90))
            status = _weighted_status(rng)
            if status >= 500:
                rt = rng.uniform(0.6, 4.0)
            else:
                rt = rng.uniform(0.01, 0.5)
            fh.write(
                f'{_ip(rng)} - {rng.choice(["alice", "-"])} '
                f'[{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] '
                f'"{rng.choice(methods)} {rng.choice(urls)} HTTP/1.1" '
                f'{status} {rng.randint(200, 8000)} "-" "{_ua(rng)}" {rt:.3f}\n'
            )
            expected += 1
            if status >= 500:
                errs += 1
    out.append((path, custom_fmt, expected, errs))

    # 3) AWS ALB ------------------------------------------------------------ #
    path = base / "demo_alb.log"
    expected = errs = 0
    ts = t0
    with open(path, "w", encoding="utf-8") as fh:
        for _ in range(500):
            ts += timedelta(seconds=rng.randint(1, 80))
            status = _weighted_status(rng)
            req_proc = rng.uniform(0.000, 0.010)
            if status >= 500:
                tgt_proc = rng.uniform(0.5, 5.0)
                tgt_status = 500
            else:
                tgt_proc = rng.uniform(0.001, 0.4)
                tgt_status = status
            resp_proc = rng.uniform(0.000, 0.010)
            elb_status = status if status != 404 else 404
            ts_s = ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            fh.write(
                f"http {ts_s} app/demo/0123456789abcdef {_ip(rng)}:54321 "
                f"10.0.0.5:8080 {req_proc:.3f} {tgt_proc:.3f} {resp_proc:.3f} "
                f"{elb_status} {tgt_status} {rng.randint(100, 2000)} {rng.randint(400, 9000)} "
                f'"{rng.choice(methods)} {rng.choice(urls)} HTTP/1.1" "{_ua(rng)}" '
                f"ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/demo/abc "
                f'"Root=1-abcdef01-0000000000000000" "api.example.com" "arn:aws:acm:us-east-1:123456789012:certificate/abc" 1 '
                f'{ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]}Z "forward" "-" "-" "-" "-" "-" "-"\n'
            )
            expected += 1
            if status >= 500:
                errs += 1
    out.append((path, None, expected, errs))

    # 4) Cloudflare Logpush NDJSON (gzipped) -------------------------------- #
    path = base / "demo_cloudflare.jsonl.gz"
    expected = errs = 0
    ts = t0
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        for _ in range(550):
            ts += timedelta(seconds=rng.randint(1, 70))
            status = _weighted_status(rng)
            if status >= 500:
                origin_ms = rng.uniform(400, 4000)
            else:
                origin_ms = rng.uniform(10, 350)
            obj = {
                "ClientIP": _ip(rng),
                "ClientRequestHost": "cdn.example.com",
                "ClientRequestURI": rng.choice(urls),
                "ClientRequestMethod": rng.choice(methods),
                "EdgeStartTimestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "EdgeEndTimestamp": (ts + timedelta(seconds=0.05)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "EdgeResponseStatus": status,
                "OriginResponseStatus": status if status != 404 else 200,
                "OriginResponseTime": int(origin_ms * 1e6),  # nanoseconds
                "EdgeResponseTime": int(origin_ms * 1e6),
            }
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")
            expected += 1
            if status >= 500:
                errs += 1
    out.append((path, None, expected, errs))

    return out


def demo():
    base = Path(__file__).resolve().parent / "demo_output"
    base.mkdir(parents=True, exist_ok=True)
    specs = generate_demo_files(base)

    analyzer = Analyzer()
    infos = []
    failures = []
    for path, fmt, exp_parsed, exp_errors in specs:
        info = analyze_file(path, analyzer, nginx_format=fmt)
        infos.append(info)
        if info["parsed"] != exp_parsed:
            failures.append(
                f"{Path(path).name}: parsed={info['parsed']} expected={exp_parsed}"
            )
        if info["format"] == "unknown":
            failures.append(f"{Path(path).name}: format not detected")

    metrics = analyzer.metrics()
    sla = sla_result(metrics["total_requests"], metrics["total_errors"], 99.9)
    expected_total = sum(s[2] for s in specs)
    expected_errors = sum(s[3] for s in specs)

    if analyzer.total != expected_total:
        failures.append(f"total requests {analyzer.total} != {expected_total}")
    if analyzer.errors_5xx != expected_errors:
        failures.append(f"5xx errors {analyzer.errors_5xx} != {expected_errors}")
    if metrics["latency_samples"] == 0:
        failures.append("no latency samples collected")
    if not (metrics["p50_ms"] <= metrics["p95_ms"] <= metrics["p99_ms"]):
        failures.append("percentile ordering broken")

    summary, _ = run_analysis(
        [s[0] for s in specs],
        base,
        nginx_format=None,
        sla_target=99.9,
        service="Demo API",
        client="Acme Widgets",
        period="2026-12 (demo)",
    )
    html = Path(summary["_html_path"]).read_text(encoding="utf-8")
    if PROJECT_URL not in html:
        failures.append("open-source footnote missing from HTML report")

    print(f"[demo] files parsed: {len(specs)}")
    for info in infos:
        print(f"  - {Path(info['path']).name:<28} format={info['format']:<10} parsed={info['parsed']}")
    print(
        f"[demo] total={metrics['total_requests']} 5xx={metrics['errors_5xx']} "
        f"error_rate={metrics['error_rate_pct']}% availability={metrics['availability_pct']}%"
    )
    print(
        f"[demo] latency p50={metrics['p50_ms']}ms p95={metrics['p95_ms']}ms p99={metrics['p99_ms']}ms"
    )
    print(
        f"[demo] SLA {sla['target_pct']}% -> {'PASS' if sla['pass'] else 'FAIL'}; "
        f"budget remaining {sla['budget_remaining_pct']}%"
    )

    if failures:
        for f in failures:
            print(f"[FAIL] {f}")
        print("[demo] RESULT: FAIL")
        return 1
    print("[demo] RESULT: PASS (exit code 0)")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def build_parser():
    p = argparse.ArgumentParser(
        description=(
            "Offline access-log SLA audit for Nginx / AWS ALB / Cloudflare logs. "
            "Emits sla_report.html and sla_summary.json."
        )
    )
    p.add_argument("--input", help="Path to a single access log (.log/.jsonl/.gz).")
    p.add_argument(
        "--format",
        help=(
            "Nginx log_format string for custom formats, e.g. "
            "'$remote_addr [$time_local] \"$request\" $status $request_time'. "
            "Defaults to the combined format."
        ),
    )
    p.add_argument("--out-dir", default=".", help="Output directory (default: .).")
    p.add_argument("--sla-target", type=float, default=99.9, help="SLA availability target %% (default: 99.9).")
    p.add_argument("--service", help="Service name shown in the report.")
    p.add_argument("--client", help="Client name shown in the report.")
    p.add_argument("--period", help="Reporting period label (default: derived from timestamps).")
    p.add_argument("--demo", action="store_true", help="Generate sample logs and run a self-test.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.demo:
        return demo()
    if not args.input:
        build_parser().print_help()
        print("\n[error] --input is required (or run --demo).")
        return 2

    summary, _ = run_analysis(
        [args.input],
        args.out_dir,
        nginx_format=args.format,
        sla_target=args.sla_target,
        service=args.service,
        client=args.client,
        period=args.period,
    )
    m = summary["metrics"]
    sla = summary["sla"]
    print(f"input          : {args.input}")
    print(f"total requests : {m['total_requests']}")
    print(f"5xx errors     : {m['errors_5xx']} ({m['error_rate_pct']}%)")
    print(f"availability   : {m['availability_pct']}%")
    print(
        f"latency        : p50={m['p50_ms']}ms p95={m['p95_ms']}ms p99={m['p99_ms']}ms"
    )
    print(
        f"SLA {sla['target_pct']}%       : {'PASS' if sla['pass'] else 'FAIL'} "
        f"(budget remaining {sla['budget_remaining_pct']}%)"
    )
    print(f"report         : {summary['_html_path']}")
    print(f"summary        : {summary['_json_path']}")
    return 0 if sla["pass"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
