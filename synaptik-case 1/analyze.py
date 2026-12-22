import argparse
import csv
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median


def rows(db, name, columns):
    with (db / "db_structure" / f"{name}.csv").open(encoding="utf-8-sig") as source:
        header = source.readline().strip().split(";")
    indices = [header.index(column) for column in columns.split()]
    with (db / f"{name}.csv").open(encoding="utf-8-sig", newline="") as source:
        for index, row in enumerate(csv.reader(source, delimiter=";"), 1):
            if len(row) != len(header):
                raise ValueError(f"{name}: wrong field count at record {index}")
            yield tuple(row[position] for position in indices)


def timestamp(value):
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def distribution(values):
    values = sorted(round(x, 4) for x in values)
    result = {"n": len(values)}
    if values:
        result.update(
            p25=values[math.ceil(len(values) * 0.25) - 1],
            median=round(median(values), 5),
            p75=values[math.ceil(len(values) * 0.75) - 1],
            p90=values[math.ceil(len(values) * 0.90) - 1],
        )
    return result


def unique(seen, key, table):
    if not key or key in seen:
        raise ValueError(f"{table}: empty or duplicate primary key")
    seen.add(key)


def purchases(db):
    first_paid = {}
    trial_orders = {}
    paid = {}
    audit = Counter()
    seen = set()
    for order, uid, amount, status, flag, start, update in rows(
        db, "orders", "id user_id amount status trial created_at updated_at"
    ):
        unique(seen, order, "orders")
        audit["orders"] += 1
        if status != "paid":
            continue
        audit["paid_status"] += 1
        if flag not in {"t", "f"} or not uid or not amount or not start or not update:
            audit["paid_missing_classification"] += 1
            continue
        if float(amount) <= 0:
            audit["paid_nonpositive"] += 1
            continue
        created, settled = timestamp(start), timestamp(update)
        if settled < created:
            audit["paid_reversed_timestamp"] += 1
            continue
        audit["paid_positive"] += 1
        user = int(uid)
        paid[order] = (user, flag, settled)
        target = trial_orders if flag == "t" else first_paid
        target[user] = min(settled, target.get(user, settled))
    audit["unique_orders"] = len(seen)
    audit["first_nontrial_buyers_before_join"] = len(first_paid)
    audit["accounts_with_paid_trial_order"] = len(trial_orders)
    tx_seen = set()
    completed = set()
    statuses = {"succeeded", "success", "paid", "completed"}
    for tx, order, status in rows(db, "transactions", "id order_id status"):
        unique(tx_seen, tx, "transactions")
        audit["transactions"] += 1
        if order not in seen:
            audit["transaction_order_missing"] += 1
        if order in paid and status in statuses:
            completed.add(order)
    audit["paid_with_success_status_transaction"] = len(completed)
    return first_paid, trial_orders, paid, audit


def accounts(db, first_paid, trial_orders, registration_offset_hours):
    all_ids = set()
    registered = {}
    trials = trial_orders.copy()
    audit = Counter()
    offset = timedelta(hours=registration_offset_hours)
    for uid, start, trial in rows(db, "users", "id created_at trial_used_at"):
        user = int(uid)
        raw_start = timestamp(start)
        unique(all_ids, user, "users")
        audit["users"] += 1
        if trial:
            when = timestamp(trial)
            audit["users_with_trial_field"] += 1
            if user in trial_orders:
                audit["trial_field_and_order"] += 1
            if not raw_start or when < raw_start - offset:
                audit["trial_field_before_normalized_registration_or_missing"] += 1
            if raw_start and when < raw_start:
                audit["trial_field_before_registration_if_no_offset"] += 1
            if user in trial_orders and abs((when - trial_orders[user]).total_seconds()) <= 300:
                audit["trial_field_within_5m_of_first_paid_trial_order"] += 1
            trials[user] = min(when, trials.get(user, when))
        if not start:
            audit["missing_registration"] += 1
        elif user in first_paid or user in trials:
            registered[user] = raw_start - offset
        if raw_start and user in first_paid and first_paid[user] < raw_start:
            audit["paid_before_registration_if_no_offset"] += 1
    audit["paid_user_absent"] = sum(user not in all_ids for user in first_paid)
    audit["trial_order_user_absent"] = sum(user not in all_ids for user in trial_orders)
    audit["trial_evidence_before_registration"] = sum(
        user in registered and when < registered[user] for user, when in trials.items()
    )
    verified_order_trials = {
        user: when for user, when in trial_orders.items() if user in all_ids
    }
    return all_ids, registered, trials, verified_order_trials, audit


def subscriptions(db, all_ids, paid):
    by_id = {}
    first_by_user = {}
    audit = Counter()
    for sid, uid, product, created, order in rows(
        db, "subscribe", "id user_id product_id created_at order_id"
    ):
        key, user = int(sid), int(uid)
        if key in by_id:
            raise ValueError("subscribe: duplicate primary key")
        by_id[key] = user
        audit["rows"] += 1
        if user not in all_ids:
            audit["user_missing"] += 1
        if not created:
            audit["missing_created_at"] += 1
        else:
            when = timestamp(created)
            first_by_user[user] = min(when, first_by_user.get(user, when))
        if order in paid:
            order_user, _, settled = paid[order]
            if order_user != user:
                audit["paid_order_user_mismatch"] += 1
            elif created:
                audit["paid_order_same_user"] += 1
                if abs((when - settled).total_seconds()) <= 300:
                    audit["created_within_5m_of_order_update"] += 1
    return by_id, first_by_user, audit


def buyer_paths(first_paid, registered, trials, trial_orders):
    order_groups = Counter()
    groups = defaultdict(list)
    chronology = Counter()
    eligible = {}
    trial_before = {}
    for user, settled in first_paid.items():
        started = registered.get(user)
        trial = trials.get(user)
        if trial is None:
            category = "no_trial_record"
        elif trial > settled:
            category = "trial_after_first_purchase"
        elif trial == settled:
            category = "same_timestamp"
        else:
            category = "trial_before_purchase"
        order_groups[category] += 1
        if category == "trial_before_purchase" and (
            user not in trial_orders or trial_orders[user] >= settled
        ):
            chronology["prior_trial_known_only_from_user_field"] += 1
        if started is None:
            chronology["registration_missing"] += 1
            continue
        if settled < started:
            hours = (started - settled).total_seconds() / 3600
            chronology["purchase_before_registration"] += 1
            if hours > 24:
                chronology["purchase_over_24h_before_registration"] += 1
            continue
        groups[category].append((settled - started).total_seconds() / 86400)
        if trial is None or trial > settled:
            eligible[user] = settled
        elif trial < settled:
            trial_before[user] = (settled, trial)
    categories = ("no_trial_record", "trial_after_first_purchase",
                  "same_timestamp", "trial_before_purchase")
    durations = {category: distribution(groups[category]) for category in categories}
    return {
        "buyers": len(first_paid),
        "trial_relationship": {category: order_groups[category] for category in categories},
        "registration_audit": chronology,
        "valid_registration_to_purchase_days": durations,
        "buyers_with_valid_registration": sum(metric["n"] for metric in durations.values()),
    }, eligible, trial_before


def repeat_trials(db, all_ids, trials, registered):
    audit = Counter()
    seen = set()
    labels = defaultdict(set)
    for device, uid, label in rows(db, "devices", "id user_id device_identifier"):
        unique(seen, device, "devices")
        user = int(uid) if uid else None
        audit["device_rows"] += 1
        if user not in all_ids:
            audit["device_user_missing"] += 1
            continue
        key = label.strip()
        if not key or not any(c.isalnum() and c != "0" for c in key) or key.lower() in {
            "unknown", "null", "none", "undefined", "n/a", "default",
        }:
            audit["blank_or_placeholder_device_identifier"] += 1
            continue
        audit["usable_identifier_rows"] += 1
        labels[key].add(user)
    audit["distinct_identifiers"] = len(labels)
    observed = set()
    candidates = {7: set(), 30: set()}
    ordered_registrations = set()
    for users in labels.values():
        members = users & trials.keys()
        if not members:
            continue
        observed.update(members)
        if len(users) > 5:
            audit["identifiers_with_trial_and_over_five_accounts"] += 1
            continue
        if len(members) < 2:
            continue
        audit["identifiers_with_two_trials_and_at_most_five_accounts"] += 1
        timeline = sorted((trials[user], user) for user in members)
        for (earlier, left), (later, right) in zip(timeline, timeline[1:]):
            seconds = (later - earlier).total_seconds()
            if seconds <= 0:
                audit["same_time_consecutive_trials"] += 1
                continue
            left_registration = registered.get(left)
            right_registration = registered.get(right)
            if (left_registration is not None and right_registration is not None
                    and left_registration <= earlier and left_registration < right_registration <= later):
                if seconds <= 30 * 86400:
                    ordered_registrations.add(right)
            for days, accounts in candidates.items():
                if seconds <= days * 86400:
                    accounts.add(right)
    audit["trial_accounts"] = len(trials)
    audit["trial_accounts_with_usable_identifier"] = len(observed)
    for days, accounts in candidates.items():
        audit[f"later_trial_accounts_within_{days}d"] = len(accounts)
    audit["later_trial_within_30d_and_plausible_ordered_registrations"] = len(ordered_registrations)
    return audit


def connections(db, all_ids, subscriptions_by_id, first_subscription,
                eligible, trial_before, registered):
    network = {}
    first_activity = {}
    observed_days = set()
    paths = sorted(db.glob("user_connection_logs_*.csv"))
    if not paths:
        raise FileNotFoundError("user_connection_logs_*.csv")
    for path in paths:
        audit = Counter()
        dates = set()
        sample_ids = set()
        first = None
        last = None
        with path.open(encoding="utf-8-sig", newline="") as source:
            reader = csv.reader(source, delimiter=";")
            if next(reader) != ["id", "user_id", "node_id", "subscribe_id", "created_at"]:
                raise ValueError(f"{path.name}: unexpected header")
            for event, uid, node, sid, created in reader:
                audit["rows"] += 1
                if audit["rows"] <= 100_000:
                    audit["prefix_sample_rows"] += 1
                    if not event or event in sample_ids:
                        audit["prefix_sample_empty_or_duplicate_id"] += 1
                    sample_ids.add(event)
                if not created:
                    audit["missing_timestamp"] += 1
                    continue
                day = created[:10]
                dates.add(day)
                if first is None or created < first:
                    first = created
                if last is None or created > last:
                    last = created
                user = int(uid) if uid else None
                if user not in all_ids:
                    audit["user_missing"] += 1
                if sid:
                    owner = subscriptions_by_id.get(int(sid))
                    if owner is None:
                        audit["subscription_missing"] += 1
                    elif owner != user:
                        audit["subscription_user_mismatch"] += 1
                    else:
                        audit["subscription_matches_user"] += 1
                    continue
                audit["no_subscription_id"] += 1
                if user not in eligible and user not in trial_before:
                    continue
                when = timestamp(created)
                started = registered[user]
                cutoff = eligible[user] if user in eligible else trial_before[user][1]
                previous = first_subscription.get(user)
                if started <= when < cutoff and (previous is None or when < previous):
                    first_activity[user] = min(when, first_activity.get(user, when))
        observed_days.update(dates)
        network[path.name] = {
            "counts": dict(audit), "distinct_days": len(dates),
            "first_day": first[:10] if first else None, "last_day": last[:10] if last else None,
        }
    hours = [(eligible[user] - when).total_seconds() / 3600
             for user, when in first_activity.items() if user in eligible]
    with_trial = [(trial_before[user][0] - when).total_seconds() / 3600
                  for user, when in first_activity.items() if user in trial_before]
    return network, {
        "eligible_buyers": len(eligible),
        "eligible_purchases_on_observed_days": sum(
            when.date().isoformat() in observed_days for when in eligible.values()
        ),
        "observed_log_days": len(observed_days),
        "elapsed_hours_from_first_proxy": distribution(hours),
        "eligible_buyers_with_trial_before_purchase": len(trial_before),
        "elapsed_hours_from_first_proxy_before_trial": distribution(with_trial),
    }


def ad_events(db, users):
    audit = Counter()
    dates = set()
    sample_ids = set()
    for event, uid, when in rows(db, "adv_view_history", "id user_id created_at"):
        audit["rows"] += 1
        if audit["rows"] <= 100_000:
            audit["prefix_sample_rows"] += 1
            if not event or event in sample_ids:
                audit["prefix_sample_empty_or_duplicate_id"] += 1
            sample_ids.add(event)
        if not uid or int(uid) not in users:
            audit["user_missing"] += 1
        if when:
            dates.add(when[:10])
        else:
            audit["missing_timestamp"] += 1
    return {"counts": audit, "first_day": min(dates, default=None),
            "last_day": max(dates, default=None), "distinct_days": len(dates)}


def traffic_fields(db):
    layouts = db / "db_structure"
    catalog = list(layouts.glob("*.csv"))
    signals = []
    for path in sorted(catalog):
        with path.open(encoding="utf-8-sig") as source:
            columns = set(source.readline().strip().lower().split(";"))
        names = {"bytes", "traffic", "traffic_bytes", "uplink", "downlink", "bytes_in",
                 "bytes_out", "uploaded_bytes", "downloaded_bytes", "total_bytes", "bandwidth"}
        if columns & names:
            signals.append({"schema": path.name, "fields": sorted(columns & names)})
    return {"schema_count": len(catalog), "explicit_traffic_fields": signals,
            "sub_limit_export_present": (db / "sub_limit.csv").exists()}


def main():
    parser = argparse.ArgumentParser(description="Aggregate local Synaptik database exports.")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--registration-offset-hours", type=int, default=3)
    args = parser.parse_args()
    first_paid, trial_orders, paid, order_audit = purchases(args.db)
    ids, registered, trials, verified_trials, user_audit = accounts(
        args.db, first_paid, trial_orders, args.registration_offset_hours
    )
    by_id, subscription_start, subscription_audit = subscriptions(args.db, ids, paid)
    paths, eligible, trial_before = buyer_paths(first_paid, registered, trials, verified_trials)
    repeats = repeat_trials(args.db, ids, verified_trials, registered)
    files, activity = connections(
        args.db, ids, by_id, subscription_start, eligible, trial_before, registered
    )
    ads = ad_events(args.db, ids)
    counts = {
        "settings": {"registration_offset_hours": args.registration_offset_hours},
        "advertising_audit": ads,
        "orders_audit": order_audit, "users_audit": user_audit,
        "subscriptions_audit": subscription_audit, "purchase_paths": paths,
        "repeat_trial_candidates": repeats, "vpn_file_audit": files,
        "activity_before_first_purchase": activity, "traffic_availability": traffic_fields(args.db),
    }
    with args.output.open("x", encoding="utf-8", newline="\n") as target:
        json.dump(counts, target, indent=2, sort_keys=True, ensure_ascii=False)
        target.write("\n")


if __name__ == "__main__":
    main()
