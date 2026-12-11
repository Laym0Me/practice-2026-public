"""Reproduce aggregate calculations for the Synaptik case. Python 3.11+."""
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
DB = HERE / "db"
COHORT_START = b"2026-07-01"
COHORT_END = b"2026-09-01"
CUTOFF = b"2026-09-29"
BUYER_START = "2026-07-01"
DAY = 86400


def rows(table):
    filename = table + ".csv"
    with (DB / "db_structure" / filename).open(encoding="utf-8-sig") as file:
        fields = file.readline().strip().split(";")
    with (DB / filename).open(encoding="utf-8-sig", newline="") as file:
        for record in csv.reader(file, delimiter=";"):
            if len(record) != len(fields):
                raise ValueError(f"{table}: {len(record)} columns; expected {len(fields)}")
            yield dict(zip(fields, record))


def parse(stamp):
    return datetime.fromisoformat(stamp).replace(tzinfo=None)


def span(start, end):
    return (parse(end) - parse(start)).total_seconds() / DAY


def distribution(values):
    values = sorted(values)
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "p25": round(values[(len(values) - 1) // 4], 3),
        "p50": round(median(values), 3),
        "p75": round(values[(len(values) - 1) * 3 // 4], 3),
        "p90": round(values[(len(values) - 1) * 9 // 10], 3),
    }


def purchases():
    orders = {r["id"]: r for r in rows("orders")}
    transactions = defaultdict(list)
    for r in rows("transactions"):
        if r["status"] == "completed":
            transactions[r["order_id"]].append(r["updated_at"])
    activations, plan_by_subscription = {}, {}
    consistency = Counter()
    for r in rows("subscribe"):
        order_id, sub_id = r["order_id"], r["id"]
        plan_by_subscription[sub_id.encode()] = (r["user_id"].encode(), r["product_id"])
        order = orders.get(order_id)
        if not order:
            consistency["subscription_order_missing"] += 1
        elif (order["user_id"], order["product_id"]) != (r["user_id"], r["product_id"]):
            consistency["subscription_order_mismatch"] += 1
        elif order["status"] == "paid":
            stamp = r["created_at"]
            activations[order_id] = min(stamp, activations.get(order_id, stamp))

    paid, trial = {}, {}
    checkout = Counter()
    for order_id, order in orders.items():
        is_trial = order["trial"] == "t"
        is_positive = float(order["amount"]) > 0
        stamp = activations.get(order_id)
        consistency["orders_" + order["status"]] += 1
        if not is_trial and is_positive and "2026-07-01" <= order["created_at"] < "2026-09-23":
            provider = order["provider_id"] or "missing"
            checkout[(provider, order["pre_payment"], order["status"])] += 1
        if order["status"] != "paid":
            continue
        if is_positive:
            consistency["paid_positive"] += 1
            if order_id not in transactions:
                consistency["paid_positive_no_completed_transaction"] += 1
        if stamp is None:
            consistency["paid_no_valid_subscription"] += 1
            continue
        if not is_positive or order_id not in transactions:
            continue
        consistency["verified_trial_activation" if is_trial else "verified_paid_activation"] += 1
        user = order["user_id"].encode()
        target = trial if is_trial else paid
        target[user] = min(stamp, target.get(user, stamp))

    return paid, trial, plan_by_subscription, consistency, [
        {"provider": p, "pre_payment": a, "status": s, "orders": n}
        for (p, a, s), n in sorted(checkout.items())
    ]


def user_context(tracked):
    cohort, stamps, marker = set(), {}, {}
    for r in rows("users"):
        user = r["id"].encode()
        created = r["created_at"].encode()
        if COHORT_START <= created < COHORT_END and r["role"] == "client":
            cohort.add(user)
        if user in tracked:
            stamps[user] = r["created_at"]
            if r["trial_used_at"]:
                marker[user] = r["trial_used_at"]
    return cohort, stamps, marker


def repeated_trials(trial, registered):
    candidates = defaultdict(set)
    total_rows, invalid = 0, 0
    for r in rows("devices"):
        user = r["user_id"].encode()
        identifier = r["device_identifier"].strip()
        total_rows += 1
        if not identifier or identifier.lower() in {"unknown", "null", "none", "0"}:
            invalid += 1
        elif user in trial:
            candidates[(r["client_type"], identifier)].add(user)
    overlap = {device: sorted(users, key=lambda user: (trial[user], user))
               for device, users in candidates.items() if len(users) > 1}
    users_with_device = set().union(*candidates.values()) if candidates else set()
    overlap_users = {u for group in overlap.values() for u in group}
    pairs_near, pairs_strict, strict_devices = set(), set(), set()
    limited_pairs, limited_devices = set(), set()
    for device, users in overlap.items():
        for earlier, later in zip(users, users[1:]):
            if 2 <= span(trial[earlier], trial[later]) <= 4:
                pairs_near.add((earlier, later))
                if later in registered and 0 <= span(registered[later], trial[later]) <= 1:
                    pairs_strict.add((earlier, later))
                    strict_devices.add(device)
                    if len(users) <= 5:
                        limited_pairs.add((earlier, later))
                        limited_devices.add(device)
    return {
        "device_rows": total_rows,
        "empty_placeholder_rows": invalid,
        "verified_trial_users": len(trial),
        "trial_users_linked_to_device": len(users_with_device),
        "devices_with_trial": len(candidates),
        "devices_linked_to_multiple_trial_users": len(overlap),
        "trial_users_on_shared_devices": len(overlap_users),
        "largest_trial_group": max(map(len, overlap.values()), default=0),
        "devices_with_three_or_more_trial_users": sum(len(g) >= 3 for g in overlap.values()),
        "distinct_adjacent_pairs_48_to_96h": len(pairs_near),
        "distinct_pairs_with_new_account_within_24h": len(pairs_strict),
        "devices_passing_strict_filter": len(strict_devices),
        "strict_devices_by_client_type": dict(Counter(d[0] for d in strict_devices)),
        "strict_devices_with_two_to_five_trial_users": len(limited_devices),
        "strict_pairs_on_those_devices": len(limited_pairs),
    }


def connections(cohort, recent_buyers, subscriptions):
    first_free = {}
    last_free_before_buy = {}
    cohort_connection, sample_days = set(), set()
    months = {}
    for path in sorted(DB.glob("user_connection_logs_*.csv")):
        stats = Counter()
        minimum, maximum = b"9999", b""
        with path.open("rb") as file:
            assert file.readline().lstrip(b"\xef\xbb\xbf").rstrip() == b"id;user_id;node_id;subscribe_id;created_at"
            for line in file:
                _, user, _, subscription, stamp = line.rstrip().split(b";", 4)
                date = stamp[:10]
                stats["rows"] += 1
                minimum, maximum = min(minimum, date), max(maximum, date)
                if subscription:
                    related = subscriptions.get(subscription)
                    status = "missing_subscription" if not related else (
                        "other_user" if related[0] != user else "joined_subscription")
                    stats[status] += 1
                    continue
                stats["blank_subscription"] += 1
                is_cohort = user in cohort and COHORT_START <= date < CUTOFF
                buy = recent_buyers.get(user)
                before_purchase = buy is not None and stamp < buy
                if before_purchase or is_cohort:
                    if stamp < first_free.get(user, b"9999"):
                        first_free[user] = stamp
                if is_cohort and date < COHORT_END:
                    cohort_connection.add(user)
                if before_purchase and stamp > last_free_before_buy.get(user, b""):
                    last_free_before_buy[user] = stamp
                if b"2026-08-01" <= date < b"2026-09-01" and user.endswith(b"00"):
                    sample_days.add((user, date))
        months[path.name] = {"first_day": minimum.decode(), "last_day": maximum.decode(), **stats}
        print(f"{path.name}: {stats['rows']:,}", file=sys.stderr, flush=True)
    return first_free, last_free_before_buy, cohort_connection, sample_days, months


def ads(sample_days):
    sample_counts, total = Counter(), Counter()
    sample_users = {user for user, _ in sample_days}
    with (DB / "adv_view_history.csv").open("rb") as file:
        for line in file:
            _, user, timestamp = line.split(b";", 2)
            if b"2026-08-01" <= timestamp[:10] < b"2026-09-01":
                total["august_ad_rows"] += 1
                if user in sample_users:
                    sample_counts[(user, timestamp[:10])] += 1
    matches = [sample_counts[day] for day in sample_days if sample_counts[day]]
    total.update({
        "sample_users": len(sample_users),
        "sample_free_connection_days": len(sample_days),
        "sample_days_with_ads": len(matches),
        "sample_ad_rows_on_free_connection_days": sum(matches),
        "sample_days_with_5plus_ads": sum(n >= 5 for n in matches),
        "sample_days_with_10plus_ads": sum(n >= 10 for n in matches),
    })
    return {**total, "ad_views_on_matching_days": distribution(matches)}


def conversion(paid, trial, markers, registered, first_free, last_free, cohort_free):
    by_trial = Counter()
    durations = defaultdict(list)
    for user, buy in paid.items():
        prior_activation = trial.get(user, "9999") < buy
        prior_marker = markers.get(user, "9999") < buy
        status = "trial_observed" if prior_activation else (
            "marker_only" if prior_marker else "no_prior_trial_evidence")
        by_trial["all__" + status] += 1
        if BUYER_START <= buy < CUTOFF.decode():
            by_trial["jul_sep__" + status] += 1
            if user in last_free:
                by_trial["free_connection_before_purchase__" + status] += 1
                durations["days_first_free_to_paid__" + status].append(span(first_free[user].decode(), buy))
                durations["days_last_free_to_paid__" + status].append(span(last_free[user].decode(), buy))
            if user in registered:
                days = span(registered[user], buy)
                if days >= 0:
                    durations["days_registration_to_paid__" + status].append(days)
                else:
                    by_trial["negative_registration_to_paid"] += 1
            if prior_activation:
                durations["days_verified_trial_to_paid"].append(span(trial[user], buy))
                if user in last_free and first_free[user] < trial[user].encode():
                    by_trial["free_connection_before_trial_then_purchase"] += 1
    matured = Counter()
    for user in cohort_free:
        day = first_free[user].decode()
        if span(day, CUTOFF.decode()) < 30:
            continue
        matured["mature_accounts"] += 1
        if user in paid and span(day, paid[user]) < 0:
            matured["already_paid_at_first_free_connection"] += 1
            continue
        matured["mature_accounts_without_previous_purchase"] += 1
        if user in paid and 0 <= span(day, paid[user]) < 30:
            matured["paid_within_30d"] += 1
        if user in trial and 0 <= span(day, trial[user]) < 30:
            matured["trial_within_30d"] += 1
    return dict(by_trial), {name: distribution(v) for name, v in sorted(durations.items())}, dict(matured)


def main():
    paid, trial, subscriptions, checks, checkout = purchases()
    print("Orders, transactions and subscriptions matched", file=sys.stderr, flush=True)
    cohort, created, marker = user_context(set(paid) | set(trial))
    multi = repeated_trials(trial, created)
    print("Accounts and devices matched", file=sys.stderr, flush=True)
    recent = {u: t.encode() for u, t in paid.items() if BUYER_START <= t < CUTOFF.decode()}
    first, last, cohort_free, sample_days, months = connections(cohort, recent, subscriptions)
    groups, duration, mature = conversion(paid, trial, marker, created, first, last, cohort_free)
    output = {
        "reconciliation": checks,
        "multi_trial": multi,
        "conversion": groups,
        "timing": duration,
        "cohort": {"jul_aug_client_accounts": len(cohort),
                   "observed_free_connection_in_window": len(cohort_free), **mature},
        "connections": months,
        "free_ad_proxy": ads(sample_days),
        "checkout": checkout,
    }
    rendered = json.dumps(output, ensure_ascii=False, indent=2)
    (HERE / "metrics.json").write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()

