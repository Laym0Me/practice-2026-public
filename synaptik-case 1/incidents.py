import argparse
import hashlib
import json
import re
import shutil
import tempfile
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile


STAMP = re.compile(
    rb"(?<!\d)(\d{4}[-/]\d\d[-/]\d\d)[T ](\d\d:\d\d:\d\d)(?:[.,](\d{1,6}))?"
)
DNS = re.compile(
    rb"failed to (?:exchange|lookup)|exchange failed|lookup failed|failed host lookup|"
    rb"no such host|nxdomain|name or service not known|temporary failure in name resolution"
)
TRANSPORT = re.compile(
    rb"connection refused|network is unreachable|no route to host|i/o timeout|"
    rb"connection reset|deadline exceeded|connection timed out"
)
START = re.compile(
    rb"\bstarted connecting\b|\bstarttunnel\b|"
    rb"\b(?:vpnstatus|vpnstate|connectionstate|status|state)\s*[:=.]\s*connecting\b|"
    rb"\bstate\b.{0,30}:\s*(?:disconnected|disconnecting)\s*(?:->|=>|\xe2\x86\x92)\s*connecting\b"
)
UP = re.compile(
    rb"\b(?:vpnstatus|vpnstate|connectionstate|status|state)\s*[:=.]\s*connected\b|"
    rb"\bstatus(?: update| changed)?\s*:?\s*connected\s*=\s*true\b"
)
QUOTA = re.compile(
    rb"\b(?:traffic.?limit|daily.?limit|monthly.?limit|limit.?exceeded|quota)\b"
)
COUNTERS = re.compile(
    rb'["\x27]?(trafficused|usedtraffic|usagebytes|bytesused|traffic_used|traffic_bytes|'
    rb'bytes_received|bytes_sent|trafficbytesused|trafficbyteslimit|byteslimit|limitbytes|usedbytes|downloadbytes|uploadbytes|downloadedbytes|uploadedbytes|'
    rb'uplink|downlink|download|upload|bytesin|bytesout)["\x27]?\s*[:=]\s*\d+'
)
GAP = 30


def match_line(line):
    categories = []
    if b"lookup" in line or b"dns" in line or b"such host" in line or b"nxdomain" in line:
        if DNS.search(line):
            categories.append("dns_error")
    if not categories and TRANSPORT.search(line):
        categories.append("transport_error")
    if b"connect" in line or b"starttunnel" in line:
        if START.search(line):
            categories.append("connect_marker")
        if UP.search(line):
            categories.append("connected_marker")
    if b"limit" in line or b"quota" in line:
        if QUOTA.search(line):
            categories.append("quota_text")
    return categories


def event_time(line):
    stamp = STAMP.search(line, 0, 100)
    if not stamp:
        return None
    day, clock, fraction = stamp.groups()
    value = day.replace(b"/", b"-") + b"T" + clock
    if fraction:
        value += b"." + fraction
    try:
        moment = datetime.fromisoformat(value.decode("ascii"))
    except ValueError:
        return None
    return (moment - datetime(1970, 1, 1)).total_seconds()


def episode_starts(events):
    begins = []
    previous = float("-inf")
    for event in sorted(set(events)):
        if event - previous > GAP:
            begins.append(event)
        previous = event
    return begins


def timing_block(times, coverage, totals):
    families = {kind: episode_starts(values) for kind, values in times.items()}
    for kind, starts in families.items():
        totals[f"{kind}_episodes"] += len(starts)
    pairs = (
        ("dns_error", "transport_error"),
        ("connect_marker", "dns_error"),
        ("connect_marker", "transport_error"),
        ("dns_error", "connected_marker"),
    )
    for source, target in pairs:
        references = families.get(source, [])
        comparisons = families.get(target, [])
        for seconds in (30, 120):
            key = f"{source}__{target}_{seconds}s"
            for t in references:
                if not coverage or t - coverage[0] < seconds or coverage[-1] - t < seconds:
                    continue
                totals[f"{key}_eligible"] += 1
                totals[f"{key}_before"] += (
                    bisect_left(comparisons, t) > bisect_left(comparisons, t - seconds)
                )
                totals[f"{key}_after"] += (
                    bisect_right(comparisons, t + seconds) > bisect_right(comparisons, t)
                )
                totals[f"{key}_same_time"] += (
                    bisect_right(comparisons, t) > bisect_left(comparisons, t)
                )


def inspect_log(source):
    counts, totals, fields = Counter(), Counter(), Counter()
    timeline = {}
    bundle_signals = set()
    bounds = []
    markers = (b"dns", b"exchange", b"lookup", b"host", b"connect", b"timeout",
               b"unreachable", b"route", b"deadline", b"starttunnel", b"limit", b"quota")
    counter_markers = (b"byte", b"uplink", b"downlink", b"traffic", b"upload", b"download")
    for number, line in enumerate(source, 1):
        if number == 1 and (line.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\0" in line[:100]):
            counts["binary_or_utf16_files"] += 1
            return counts, totals, fields, bundle_signals
        counts["lines"] += 1
        lower = line.lower()
        categories = match_line(lower) if any(x in lower for x in markers) else []
        if any(x in lower for x in counter_markers):
            measures = set(COUNTERS.findall(lower))
            for measure in measures:
                fields[measure.decode("ascii")] += 1
            if measures & {b"byteslimit", b"limitbytes", b"trafficbyteslimit"} and (
                measures & {b"bytesused", b"usedbytes", b"trafficbytesused"}
            ):
                counts["lines_with_used_and_limit_bytes"] += 1
                bundle_signals.add("paired_byte_fields")
        counts.update(categories)
        bundle_signals.update(categories)
        if categories or number == 1 or not bounds:
            time = event_time(line)
            if time is not None:
                if bounds and time < bounds[-1]:
                    timing_block(timeline, bounds, totals)
                    counts["timestamp_resets"] += 1
                    timeline, bounds = {}, []
                bounds = [bounds[0], time] if bounds else [time, time]
                for category in categories:
                    timeline.setdefault(category, []).append(time)
            else:
                counts["recognized_lines_without_full_timestamp"] += bool(categories)
    if counts["lines"]:
        end = event_time(line)
        if end is not None and bounds and end >= bounds[-1]:
            bounds[-1] = end
    timing_block(timeline, bounds, totals)
    return counts, totals, fields, bundle_signals


def sample(items, per_stratum):
    ordered = sorted(items, key=lambda member: (member.file_size, member.filename))
    selected = []
    strata = []
    for i in range(4):
        bucket = ordered[i * len(ordered) // 4:(i + 1) * len(ordered) // 4]
        size = min(per_stratum, len(bucket)) if per_stratum else len(bucket)
        chosen = [bucket[(2 * j + 1) * len(bucket) // (2 * size)] for j in range(size)]
        selected.extend(chosen)
        strata.append({"eligible": len(bucket), "selected": size})
    return selected, strata


def run(archive_path, per_stratum, max_bundle_mib):
    audit, lines, episodes, fields, coverage = Counter(), Counter(), Counter(), Counter(), Counter()
    bundle_timing = Counter()
    max_bundle_timing = Counter()
    digests = set()
    seen_payloads = set()
    with ZipFile(archive_path) as archive:
        outer = archive.infolist()
        bundles = [item for item in outer if not item.is_dir() and item.filename.lower().endswith(".zip")]
        audit["archive_members"] = len(outer)
        audit["archive_directories"] = sum(x.is_dir() for x in outer)
        audit["nested_zip_members"] = len(bundles)
        audit["duplicate_outer_zip_names"] = len(bundles) - len({x.filename for x in bundles})
        audit["outer_other_files"] = len(outer) - audit["archive_directories"] - len(bundles)
        eligible = [item for item in bundles if not max_bundle_mib or
                    item.file_size <= max_bundle_mib * 1024 * 1024]
        audit["above_size_limit"] = len(bundles) - len(eligible)
        selected, strata = sample(eligible, per_stratum)
        audit["selected"] = len(selected)
        for bundle in selected:
            signals = set()
            try:
                with archive.open(bundle) as raw:
                    with tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024) as staged:
                        shutil.copyfileobj(raw, staged)
                        staged.seek(0)
                        digest = hashlib.file_digest(staged, "sha256").digest()
                        if digest in digests:
                            audit["byte_identical_bundles_skipped"] += 1
                            continue
                        digests.add(digest)
                        staged.seek(0)
                        with ZipFile(staged) as report:
                            archive_counts, archive_episodes, archive_fields = Counter(), Counter(), Counter()
                            audit["bundles_opened"] += 1
                            log_files = 0
                            local_seen = set()
                            for member in report.infolist():
                                if member.is_dir():
                                    continue
                                if PurePosixPath(member.filename).suffix.lower() not in {".log", ".txt"}:
                                    audit["inner_nontext_members"] += 1
                                    continue
                                file_key = (member.CRC, member.file_size)
                                if file_key in local_seen:
                                    audit["possible_duplicate_text_members_skipped"] += 1
                                    continue
                                local_seen.add(file_key)
                                if file_key in seen_payloads:
                                    audit["possible_duplicate_text_across_bundles"] += 1
                                seen_payloads.add(file_key)
                                with report.open(member) as source:
                                    found, chronology, numeric, kinds = inspect_log(source)
                                log_files += bool(found["lines"])
                                archive_counts.update(found)
                                archive_episodes.update(chronology)
                                archive_fields.update(numeric)
                                signals.update(kinds)
                            if log_files:
                                audit["bundles_with_readable_text"] += 1
                                audit["readable_text_members"] += log_files
                                lines.update(archive_counts)
                                episodes.update(archive_episodes)
                                for key, n in archive_episodes.items():
                                    if "__" in key and n:
                                        bundle_timing[key] += 1
                                        max_bundle_timing[key] = max(max_bundle_timing[key], n)
                                fields.update(archive_fields)
                                coverage.update(signals)
            except (BadZipFile, RuntimeError, EOFError, NotImplementedError):
                audit["bundle_read_errors"] += 1
    return {
        "settings": {"per_stratum": per_stratum, "max_bundle_mib": max_bundle_mib,
                     "episode_gap_seconds": GAP},
        "archive": audit, "size_strata": strata, "line_counts": lines,
        "distinct_bundles_with_signal": coverage, "episode_counts": episodes,
        "numeric_counter_keys": fields,
        "bundles_with_timing_counts": bundle_timing,
        "max_timing_count_in_one_bundle": max_bundle_timing,
    }


def main():
    parser = argparse.ArgumentParser(description="Aggregate nested client incident archives locally.")
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--per-stratum", type=int, default=12)
    parser.add_argument("--max-bundle-mib", type=int, default=64)
    args = parser.parse_args()
    if args.per_stratum < 0 or args.max_bundle_mib < 0:
        parser.error("limits must be nonnegative; zero removes a limit")
    report = run(args.archive, args.per_stratum, args.max_bundle_mib)
    with args.output.open("x", encoding="utf-8", newline="\n") as target:
        json.dump(report, target, indent=2, sort_keys=True, ensure_ascii=False)
        target.write("\n")


if __name__ == "__main__":
    main()
