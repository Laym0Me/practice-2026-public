"""Aggregate client incident bundles locally without exporting their contents."""

import argparse
import collections
import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MIB = 1024 ** 2

STAMP = re.compile(rb"(\d{4}-\d\d-\d\d)[ T]+(\d\d:\d\d:\d\d(?:\.\d+)?)")
INTEREST = re.compile(rb"handshake|connect failed|status changed|network.*route change|traffic|running on os\.", re.I)
PLATFORM = re.compile(rb"\bos\.(android|ios|huawei)\b", re.I)
TRAFFIC = re.compile(rb"traffic info changed:\s*(\d+)\s+bytes limit,\s*(\d+)\s+bytes used\b", re.I)
LIMIT_HIT = re.compile(rb"\btraffic limit\b.*(?:reached|exceeded|blocked)|\b(?:reached|exceeded)\b.*\btraffic limit", re.I)
CONNECTED = re.compile(rb"\bstatus changed(?:\s+to)?[:\s]+connected\b", re.I)
RELINK = re.compile(rb"\bnetwork\b.*\broute change\b", re.I)
REASONS = (
    ("dns_lookup", re.compile(rb"failed host lookup|no address associated|name or service not known|nodename nor servname", re.I)),
    ("timeout", re.compile(rb"time[ d-]*out|deadline exceeded|timeout", re.I)),
    ("connection_refused", re.compile(rb"connection refused", re.I)),
    ("http_status", re.compile(rb"status code.{0,12}\b[45]\d\d\b", re.I)),
    ("tls_certificate", re.compile(rb"certificate|tls", re.I)),
    ("socket_other", re.compile(rb"socketexception|socket exception|network is unreachable|no route to host", re.I)),
)
CORE_INTEREST = re.compile(rb"app/dns|connection refused", re.I)
CORE_DNS_FAIL = re.compile(rb"app/dns:.*failed|app/dns:.*deadline exceeded", re.I)
CORE_TIMEOUT = re.compile(rb"deadline exceeded|time[ d-]*out|timeout", re.I)


def last_bundles(archive):
    latest = {}
    count = 0
    for entry in archive.infolist():
        parts = entry.filename.split("/")
        if len(parts) != 3 or not parts[1].isdecimal() or not parts[2].endswith(".zip"):
            continue
        count += 1
        key = parts[1]
        previous = latest.get(key)
        if previous is None or (entry.date_time, entry.filename) > (previous.date_time, previous.filename):
            latest[key] = entry
    return latest, count


def metadata(db, keys):
    wanted = {key.encode("ascii") for key in keys}
    registered = set()
    with (db / "users.csv").open("rb") as stream:
        for line in stream:
            key = line.split(b";", 1)[0]
            if key in wanted:
                registered.add(key.decode("ascii"))
    paid = set()
    with (db / "orders.csv").open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.reader(stream, delimiter=";"):
            if row[1] in keys and row[4] == "paid":
                paid.add(row[1])
    return registered, paid


def timestamp(line):
    stamp = STAMP.search(line[:85])
    if stamp:
        return datetime.fromisoformat((stamp[1] + b" " + stamp[2]).decode("ascii"))
    return None


def read_bundle(bundle, limit):
    apps = sorted(
        (i for i in bundle.infolist() if i.filename.lower().endswith(".log")),
        key=lambda i: (Path(i.filename).name.strip(), i.date_time),
        reverse=True,
    )[:limit]
    core = [i for i in bundle.infolist() if Path(i.filename).name.lower() == "vpn_error_log.txt"]
    events = []
    traffic = []
    platform = set()
    marks = collections.Counter()
    seen = set()
    for file in apps:
        with bundle.open(file) as stream:
            for line in stream:
                if not INTEREST.search(line):
                    continue
                signature = hashlib.blake2b(line.rstrip(), digest_size=16).digest()
                if signature in seen:
                    continue
                seen.add(signature)
                when = timestamp(line)
                tag = PLATFORM.search(line)
                if tag and b"running on os." in line.lower():
                    platform.add(tag[1].decode("ascii").lower())
                traffic_numbers = TRAFFIC.search(line)
                if traffic_numbers:
                    cap, used = map(int, traffic_numbers.groups())
                    traffic.append((when, cap, used))
                if LIMIT_HIT.search(line):
                    marks["app_limit_message"] += 1
                lower = line.lower()
                if b"connect handshake get" in lower:
                    event = "begin"
                elif b"handshake failed" in lower:
                    event = "handshake_fail"
                    reason = next((name for name, pattern in REASONS if pattern.search(line)), "other")
                    marks[f"handshake_{reason}"] += 1
                elif b"connect failed" in lower:
                    event = "connect_fail"
                elif CONNECTED.search(line):
                    event = "connected"
                elif RELINK.search(line):
                    event = "route_change"
                else:
                    continue
                marks[event] += 1
                if when:
                    events.append((when, event))

    for file in core:
        with bundle.open(file) as stream:
            for line in stream:
                if not CORE_INTEREST.search(line):
                    continue
                if CORE_DNS_FAIL.search(line):
                    marks["core_dns_failed"] += 1
                    if CORE_TIMEOUT.search(line):
                        marks["core_dns_timeout"] += 1
                if b"connection refused" in line.lower():
                    marks["core_connection_refused"] += 1

    events.sort(key=lambda item: item[0])
    attempts = []
    active = None
    last_change = None
    for when, event in events:
        if event == "route_change":
            last_change = when
        if event == "begin":
            if active:
                attempts.append(active)
            active = {
                "begin": when,
                "route_change": last_change is not None and (when - last_change).total_seconds() <= 60,
                "handshake_fail": False,
                "connected": False,
                "connect_fail": False,
            }
        if active and event in ("handshake_fail", "connected", "connect_fail"):
            if (when - active["begin"]).total_seconds() <= 120:
                active[event] = True
    if active:
        attempts.append(active)

    for attempt in attempts:
        if attempt["connected"] and attempt["connect_fail"]:
            result = "ambiguous"
        elif attempt["connect_fail"]:
            result = "fail"
        elif attempt["connected"] and not attempt["handshake_fail"]:
            result = "success"
        else:
            result = "unknown"
        marks[f"attempt_{result}"] += 1
        if attempt["route_change"]:
            marks[f"attempt_recent_route_change_{result}"] += 1
        if attempt["handshake_fail"]:
            marks[f"attempt_handshake_fail_{result}"] += 1

    return marks, traffic, platform, len(apps), len(core)


def load_bundle(archive, entry, files):
    if entry.file_size <= 48 * MIB:
        with zipfile.ZipFile(io.BytesIO(archive.read(entry))) as bundle:
            return read_bundle(bundle, files)
    with archive.open(entry) as source, zipfile.ZipFile(source) as bundle:
        return read_bundle(bundle, files)


def quantiles(values):
    if not values:
        return {}
    values = sorted(values)
    return {
        label: round(values[min(len(values) - 1, (len(values) * p + 99) // 100 - 1)], 4)
        for label, p in (("p25", 25), ("p50", 50), ("p75", 75), ("p90", 90), ("p95", 95), ("max", 100))
    }


def summarize_traffic(by_user, paid):
    summary = {}
    for mode in ("all", "without_paid_order"):
        totals = collections.Counter()
        caps = collections.Counter()
        caps_accounts = collections.Counter()
        peaks = []
        dates = set()
        for key, records in by_user.items():
            if mode == "without_paid_order" and key in paid:
                continue
            totals["users"] += 1
            totals["snapshots"] += len(records)
            valid = [(when, cap, used) for when, cap, used in records if cap > 0]
            totals["zero_cap"] += len(records) - len(valid)
            if not valid:
                continue
            totals["users_positive_cap"] += 1
            caps.update(cap for _, cap, _ in valid)
            caps_accounts.update({cap for _, cap, _ in valid})
            dates.update(when.date().isoformat() for when, _, _ in valid if when)
            fractions = [used / cap for _, cap, used in valid]
            peaks.append(max(fractions))
            totals["users_multiple_caps"] += len({cap for _, cap, _ in valid}) > 1
            totals["users_at_least_90pct"] += max(fractions) >= 0.9
            totals["users_at_least_100pct"] += max(fractions) >= 1
            totals["snapshots_at_least_90pct"] += sum(frac >= 0.9 for frac in fractions)
        summary[mode] = {
            "totals": dict(totals),
            "dates": [min(dates), max(dates)] if dates else [],
            "different_positive_caps": len(caps),
            "common_positive_caps_bytes": [
                {"bytes": cap, "snapshots": n, "accounts": caps_accounts[cap]} for cap, n in caps.most_common(10)
            ],
            "specified_caps_bytes": {
                cap: {"snapshots": caps[cap], "accounts": caps_accounts[cap]}
                for cap in (500_000_000, 500 * MIB, 15_000_000_000, 15 * 1024 * MIB)
            },
            "peak_usage_ratio_per_user": quantiles(peaks),
        }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "db")
    parser.add_argument("--app-files", type=int, default=5, help="recent app logs per selected account")
    parser.add_argument("--sample-every", type=int, default=1, help="1 = every account, 2 = every second account")
    args = parser.parse_args()
    if args.app_files < 1 or args.sample_every < 1:
        parser.error("limits must be positive")

    with zipfile.ZipFile(args.db / "logs.zip") as archive:
        latest, total_bundles = last_bundles(archive)
        registered, paid = metadata(args.db, latest)
        ordered = sorted(latest.items(), key=lambda item: (item[1].date_time, item[0]))
        selected = ordered[::args.sample_every]
        events = collections.Counter()
        presence = collections.Counter()
        trace_counts = collections.Counter()
        platforms = collections.Counter()
        by_user = {}
        for number, (key, entry) in enumerate(selected, 1):
            try:
                marks, traffic, platform, app_files, core_files = load_bundle(archive, entry, args.app_files)
            except (zipfile.BadZipFile, RuntimeError, EOFError):
                trace_counts["unreadable_bundles"] += 1
                continue
            trace_counts["accounts_app_file"] += bool(app_files)
            trace_counts["accounts_core_error_file"] += bool(core_files)
            trace_counts["app_files"] += app_files
            trace_counts["core_error_files"] += core_files
            trace_counts["bundles_read"] += 1
            platforms.update(platform or {"unknown"})
            events.update(marks)
            presence.update(key for key, n in marks.items() if n)
            if traffic:
                by_user[key] = traffic
            if number % 100 == 0:
                print(f"{number}/{len(selected)}", file=sys.stderr)

    result = {
        "bundles": total_bundles,
        "distinct_accounts_in_archive": len(latest),
        "of_these_in_users": len(registered),
        "of_these_with_paid_order": len(paid),
        "zip_dates_min_max": [str(datetime(*ordered[i][1].date_time)) for i in (0, -1)],
        "selected_accounts": len(selected),
        "coverage": dict(trace_counts),
        "platform_markers": dict(platforms),
        "events": dict(events),
        "accounts_with_event": dict(presence),
        "traffic": summarize_traffic(by_user, paid),
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

