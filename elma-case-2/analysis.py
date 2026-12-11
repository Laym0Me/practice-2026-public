from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal
from itertools import pairwise
from pathlib import Path
import csv

HERE = Path(__file__).resolve().parent

START = "Регистрация заявки"
CHECK = "Первичная проверка"
MANAGER = "Согласование руководителем"
REWORK = "Доработка заявки"
BUDGET = "Проверка бюджета"
DIRECTOR = "Дополнительное согласование"
EXECUTE = "Исполнение закупки"
FULFILLED = "Заявка выполнена"
REJECTED = "Заявка отклонена"
CANCELLED = "Заявка отменена"

MODEL = {
    (START, ""): {CHECK},
    (CHECK, "accept"): {MANAGER},
    (CHECK, "reject"): {REJECTED},
    (MANAGER, "accept"): {BUDGET},
    (MANAGER, "return"): {REWORK},
    (MANAGER, "reject"): {REJECTED},
    (MANAGER, "cancel"): {CANCELLED},
    (REWORK, "accept"): {CHECK},
    (BUDGET, "accept"): {DIRECTOR, EXECUTE},
    (DIRECTOR, "accept"): {EXECUTE},
    (EXECUTE, "accept"): {FULFILLED},
}
ENDING_RESULTS = {FULFILLED: "fulfilled", REJECTED: "rejected", CANCELLED: "cancelled"}


def load_events(path):
    cases = defaultdict(list)
    with path.open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            row["EventIndex"] = int(row["EventIndex"])
            row["Timestamp"] = datetime.fromisoformat(row["Timestamp"])
            row["Amount"] = Decimal(row["Amount"])
            cases[row["ProcessInstanceId"]].append(row)
    for events in cases.values():
        events.sort(key=lambda event: event["EventIndex"])
    return cases


def write_csv(name, header, rows):
    with (HERE / name).open("w", encoding="utf-8", newline="") as target:
        writer = csv.writer(target, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def summarize(cases):
    event_ids = set()
    task_ids = set()
    id_names = defaultdict(set)
    name_ids = defaultdict(set)
    activity_cases = defaultdict(Counter)
    activity_events = Counter()
    roles = defaultdict(Counter)
    starts = Counter()
    endings = Counter()
    variants = defaultdict(list)
    edges = Counter()
    model_observations = defaultdict(set)
    outcomes = defaultdict(Counter)
    reworks = defaultdict(Counter)
    amounts = defaultdict(list)
    versions = set()
    n_events = 0

    for case_id, events in cases.items():
        first, last = events[0], events[-1]
        assert [event["EventType"] for event in events] == (
            ["process_started"] + ["task_completed"] * (len(events) - 2)
            + ["process_completed"]
        ), case_id
        assert first["ActivityName"] == START and first["Result"] == "", case_id
        assert ENDING_RESULTS[last["ActivityName"]] == last["Result"], case_id
        assert [event["EventIndex"] for event in events] == list(range(1, len(events) + 1)), case_id
        assert all(left["Timestamp"] <= right["Timestamp"] for left, right in pairwise(events)), case_id
        assert len({event["Amount"] for event in events}) == 1, case_id
        assert len({event["TemplateVersion"] for event in events}) == 1, case_id

        route = tuple(event["ActivityName"] for event in events)
        starts[route[0]] += 1
        endings[route[-1]] += 1
        variants[route].append(case_id)
        reworks[route[-1]][route.count(REWORK)] += 1
        if route[-1] == FULFILLED:
            amounts[DIRECTOR in route].append(first["Amount"])
        for name in set(route):
            activity_cases[name][last["Result"]] += 1
        for event in events:
            name = event["ActivityName"]
            n_events += 1
            id_names[event["ActivityId"]].add(name)
            name_ids[name].add(event["ActivityId"])
            activity_events[name] += 1
            roles[name][event["Role"]] += 1
            outcomes[name][event["Result"]] += 1
            versions.add(event["TemplateVersion"])
            assert event["EventId"] and event["EventId"] not in event_ids, case_id
            event_ids.add(event["EventId"])
            if event["EventType"] == "task_completed":
                assert event["TaskId"] and event["UserId"], case_id
                assert event["TaskId"] not in task_ids, case_id
                task_ids.add(event["TaskId"])
            else:
                assert not event["TaskId"] and not event["UserId"], case_id
        for source, target in pairwise(events):
            source_key = (source["ActivityName"], source["Result"])
            target_name = target["ActivityName"]
            model_observations[source_key].add(target_name)
            edges[(source_key[0], target_name)] += 1

    assert all(len(names) == 1 for names in id_names.values())
    assert all(len(ids) == 1 for ids in name_ids.values())
    assert model_observations == MODEL
    assert sum(edges.values()) == n_events - len(cases)
    assert sum(map(len, variants.values())) == len(cases)

    print(f"Cases {len(cases)} | Events {n_events} | Tasks {len(task_ids)} | Version {sorted(versions)}")
    print("Starts", starts)
    print("Endings", endings)
    print("Activities (events, roles, cases by outcome)")
    for name in activity_cases:
        print(name, activity_events[name], dict(roles[name]), dict(activity_cases[name]))
    print("Results by activity:")
    for name, result in outcomes.items():
        print(name, dict(result))
    print("Returns by ending:", {name: dict(value) for name, value in reworks.items()})
    print("Amount among fulfilled (has director, n, min, max):")
    for flag, values in sorted(amounts.items()):
        print(flag, len(values), min(values), max(values))
    print("Edges:")
    for edge, count in edges.items():
        print(*edge, count, sep=" | ")
    print("Variants (example UUID):")
    rows = []
    order = sorted(variants, key=lambda route: (-len(variants[route]), route))
    for index, route in enumerate(order, 1):
        ids = variants[route]
        row = (f"V{index:02}", " > ".join(route), len(ids), f"{len(ids)/len(cases):.6f}")
        rows.append(row)
        print(row[0], row[2], ids[0], row[1])
    write_csv("variants.csv", ("Variant", "Route", "NumberOfCases", "Share"), rows)
    write_csv("student_transitions.csv", ("SourceActivity", "TargetActivity"), sorted(edges))


if __name__ == "__main__":
    summarize(load_events(HERE / "students.csv"))
