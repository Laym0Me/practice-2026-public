"""Detect deviations in the procurement event log using Python's standard library."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, time, timedelta
from pathlib import Path
from statistics import median, quantiles


CHECK = "Проверка заявки"
MANAGER = "Согласование руководителем"
BUDGET = "Согласование бюджета"
LEGAL = "Проверка договора"
BUY = "Исполнение заявки"
REWORK = "Доработка заявки"
AUDIT = "Внеплановая проверка"
ROLES = {
    CHECK: "specialist",
    MANAGER: "manager",
    BUDGET: "finance",
    LEGAL: "legal",
    BUY: "procurement",
    REWORK: "requester",
    AUDIT: "auditor",
}
CUTOFF = datetime.fromisoformat("2026-07-01T00:00:00+03:00")
ROOT = Path(__file__).resolve().parent


def working_hours(start, end):
    hours = 0
    day = start.date()
    while day <= end.date():
        if day.weekday() < 5:
            left = max(start, datetime.combine(day, time(9), start.tzinfo))
            right = min(end, datetime.combine(day, time(18), start.tzinfo))
            hours += max(0, (right - left).total_seconds()) / 3600
        day += timedelta(days=1)
    return hours


def durations(start, end):
    return ((end - start).total_seconds() / 3600, working_hours(start, end))


def load_events(path):
    cases = defaultdict(list)
    event_ids = set()
    task_ids = set()
    activity_names = defaultdict(set)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            row["EventIndex"] = int(row["EventIndex"])
            row["Timestamp"] = datetime.fromisoformat(row["Timestamp"])
            assert row["Timestamp"].utcoffset() == CUTOFF.utcoffset()
            assert row["EventId"] and row["EventId"] not in event_ids
            event_ids.add(row["EventId"])
            activity_names[row["ActivityId"]].add(row["ActivityName"])
            if row["EventType"] == "task_created":
                assert row["TaskId"] and row["TaskId"] not in task_ids
                task_ids.add(row["TaskId"])
            cases[row["ProcessInstanceId"]].append(row)
    assert all(len(names) == 1 for names in activity_names.values())
    for rows in cases.values():
        rows.sort(key=lambda r: r["EventIndex"])
        assert [r["EventIndex"] for r in rows] == list(range(1, len(rows) + 1))
        assert all(a["Timestamp"] <= b["Timestamp"] for a, b in zip(rows, rows[1:]))
        for field in ("RequestType", "Amount", "TemplateVersion"):
            assert len({r[field] for r in rows}) == 1
        assert [r["EventType"] for r in rows[:2]] == [
            "process_started", "automatic_completed",
        ]
        assert sum(r["EventType"] == "process_started" for r in rows) == 1
        assert sum(r["EventType"] == "automatic_completed" for r in rows) == 1
        assert sum(r["EventType"] == "process_completed" for r in rows) <= 1
        assert all(r["EventType"] != "process_completed" for r in rows[:-1])
    return cases


def examine_case(rows):
    start = rows[0]
    request_type = start["RequestType"]
    finished = rows[-1]["EventType"] == "process_completed"
    findings = []
    completed = []
    open_tasks = {}
    audit_points = []
    return_count = 0
    expected = CHECK
    seen = set()
    manager_result = None
    for r in rows[2:]:
        event_type = r["EventType"]
        if event_type == "task_created":
            open_tasks[r["TaskId"]] = r
            continue
        if event_type == "process_completed":
            continue
        assert event_type == "task_completed"
        opened = open_tasks.pop(r["TaskId"])
        activity = r["ActivityName"]
        assert opened["ActivityId"] == r["ActivityId"]
        assert opened["ActivityName"] == activity
        assert opened["EventIndex"] < r["EventIndex"]
        assert r["UserId"] and r["Role"]
        completed.append((r, durations(opened["Timestamp"], r["Timestamp"])))
        position = r["EventIndex"]
        if r["Role"] != ROLES[activity]:
            actor_note = (
                " Исполнитель совпадает с инициатором заявки."
                if r["UserId"] == start["UserId"] and activity == MANAGER else ""
            )
            findings.append((
                "Неверная роль исполнителя",
                f"Этап «{activity}» закрыт на событии {position} ролью {r['Role']}. "
                f"Для этого этапа ожидается {ROLES[activity]}.{actor_note}",
            ))
        if activity == AUDIT:
            audit_points.append(position)
            continue
        if activity == CHECK and expected == MANAGER:
            findings.append((
                "Повторная проверка без возврата",
                f"Событие {position} повторяет проверку с новым TaskId. "
                "Между проверками руководитель заявку не возвращал.",
            ))
            continue
        missing_manager = activity == BUDGET and MANAGER not in seen
        if missing_manager:
            findings.append((
                "Пропуск согласования руководителя",
                f"Бюджет согласован на событии {position}. "
                "До этого в журнале нет решения руководителя.",
            ))
        if activity == BUY and (BUDGET not in seen or
                               (request_type == "contract" and LEGAL not in seen)):
            absent = ["согласование бюджета"] if BUDGET not in seen else []
            if request_type == "contract" and LEGAL not in seen:
                absent.append("проверка договора")
            findings.append((
                "Исполнение до обязательных этапов",
                f"Этап «{BUY}» закрыт на событии {position}. "
                f"К этому моменту не выполнены обязательные этапы: {', '.join(absent)}.",
            ))
            seen.add(activity)
            continue
        if activity != expected and not missing_manager:
            findings.append((
                "Иной порядок этапов",
                f"На событии {position} закрыт этап «{activity}». "
                f"По регламенту здесь ожидался этап «{expected}».",
            ))
        seen.add(activity)
        if activity == CHECK:
            expected = MANAGER
        elif activity == MANAGER:
            manager_result = r["Result"]
            if r["Result"] == "return":
                return_count += 1
                expected = REWORK
            else:
                expected = BUDGET if r["Result"] == "accept" else "Завершение"
        elif activity == REWORK:
            expected = CHECK
        elif activity == BUDGET:
            expected = LEGAL if request_type == "contract" else BUY
        elif activity == LEGAL:
            expected = BUY
        else:
            expected = "Завершение"
    if return_count >= 3:
        findings.append((
            "Много циклов доработки",
            f"Число возвратов руководителем: {return_count}. "
            "В журнале вне этой группы встречается не более одного возврата на заявку.",
        ))
    if audit_points:
        findings.append((
            "Внеплановые проверки",
            f"Число проверок аудитора: {len(audit_points)}. Индексы событий: "
            f"{', '.join(map(str, audit_points))}. Регламент допускает такую проверку "
            "при отдельном обосновании. Основание нужно сверить вручную.",
        ))
    if finished:
        assert not open_tasks
        outcome = rows[-1]["Result"]
        if (outcome == "fulfilled" and BUY not in seen
                or outcome == "rejected" and manager_result != "reject"):
            findings.append((
                "Окончание не согласуется с маршрутом",
                f"На событии {rows[-1]['EventIndex']} зафиксирован итог {outcome}. "
                "Последовательность закрытий задач не содержит основания для такого итога.",
            ))
    return {
        "request_type": request_type,
        "result": rows[-1]["Result"] if finished else "open",
        "returns": return_count,
        "completed": completed,
        "open_tasks": open_tasks,
        "duration": durations(start["Timestamp"], rows[-1]["Timestamp"]) if finished else None,
        "findings": findings,
    }


def timing_baselines(timing):
    baselines = {}
    for key, values in timing.items():
        work = [v[1] for v in values]
        if len(work) < 10:
            continue
        q1, center, q3 = quantiles(work, n=4, method="inclusive")
        limit = max(q3 + 3 * (q3 - q1), 5 * center)
        baselines[key] = (center, limit, len(work))
    return baselines


def flag_timing(analysis, baselines):
    request_type = analysis["request_type"]
    closed = analysis["completed"]
    findings = analysis["findings"]
    for row, (wall, work) in closed:
        activity = row["ActivityName"]
        baseline = baselines.get((request_type, activity))
        if baseline is None:
            continue
        center, limit, count = baseline
        if work > limit:
            findings.append((
                "Длительное закрытое задание",
                f"Этап «{activity}», событие {row['EventIndex']}, тип {request_type}: "
                f"{work:.2f} рабочих ч ({wall:.2f} календарных). "
                f"Медиана группы {center:.2f} ч по {count} заданиям, порог {limit:.2f} ч.",
            ))
    if analysis["result"] != "open" and len(closed) >= 2:
        seconds = [round(wall * 3600) for _, (wall, _) in closed]
        if max(seconds) <= 30:
            details = ", ".join(
                f"«{row['ActivityName']}» {n} с"
                for (row, _), n in zip(closed, seconds)
            )
            sample = baselines[(request_type, CHECK)][0] * 60
            findings.append((
                "Секундное закрытие ручных заданий",
                f"Число ручных заданий в заявке типа {request_type} - {len(closed)}. "
                "Каждое закрыто за "
                f"{min(seconds)}-{max(seconds)} с после создания: {details}. "
                f"Медиана этапа «{CHECK}» - {sample:.1f} рабочей мин.",
            ))
    for row in analysis["open_tasks"].values():
        activity = row["ActivityName"]
        baseline = baselines.get((request_type, activity))
        if baseline is None:
            continue
        center, limit, count = baseline
        wall, work = durations(row["Timestamp"], CUTOFF)
        if work > max(45, limit):
            findings.append((
                "Длительное незакрытое задание",
                f"«{activity}» открыто с {row['Timestamp'].isoformat()} "
                f"и к срезу ожидает не менее {work:.2f} рабочих ч ({wall:.2f} календарных). "
                f"Медиана закрытых заданий этого этапа и типа - {center:.2f} ч, n={count}.",
            ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / "students.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "anomalies.csv")
    parser.add_argument("--diagnostics", action="store_true")
    args = parser.parse_args()
    original = load_events(args.source)
    cases = {
        pid: [r for r in rows if r["Timestamp"] < CUTOFF]
        for pid, rows in original.items()
    }
    cases = {pid: rows for pid, rows in cases.items() if rows}
    late = {pid: len(original[pid]) - len(rows) for pid, rows in cases.items()}
    late = {pid: n for pid, n in late.items() if n}
    analyses = {pid: examine_case(rows) for pid, rows in cases.items()}
    timing = defaultdict(list)
    role_users = defaultdict(set)
    for a in analyses.values():
        t = a["request_type"]
        for row, elapsed in a["completed"]:
            role_users[row["Role"]].add(row["UserId"])
            if not a["findings"]:
                timing[(t, row["ActivityName"])].append(elapsed)
    baselines = timing_baselines(timing)
    for a in analyses.values():
        flag_timing(a, baselines)
    cycle = defaultdict(list)
    route_counts = Counter()
    for a in analyses.values():
        if not a["findings"]:
            route_counts[(a["request_type"], a["result"], a["returns"])] += 1
            if a["result"] == "fulfilled" and not a["returns"]:
                cycle[a["request_type"]].append(a["duration"])
    if args.diagnostics:
        for key, durations_ in sorted(timing.items()):
            wall, work = zip(*durations_)
            lo, _, hi = quantiles(work, n=4, method="inclusive")
            print(key, len(work), "wall med", round(median(wall), 2),
                  "work min/q1/med/q3/max", [round(x, 2) for x in (
                      min(work), lo, median(work), hi, max(work),
                  )], "limit", round(baselines[key][1], 2))
        for t, arr in sorted(cycle.items()):
            wall, work = zip(*arr)
            print(t, "cycle", len(arr), round(median(wall), 2), round(median(work), 2))
        print("roles", {k: len(v) for k, v in role_users.items()})
        print("after cutoff", len(late), sum(late.values()))
        print("raw statuses", Counter(r["EventType"] for rows in original.values() for r in rows))
        print("cutoff statuses", Counter(r["EventType"] for rows in cases.values() for r in rows))
        print("normal routes", sorted(route_counts.items()))
        print("statuses", sorted(Counter((a["request_type"], a["result"]) for a in analyses.values()).items()))
        print("returns", sorted(Counter(a["returns"] for a in analyses.values()).items()))
        print("open", sorted((r["ActivityName"], durations(r["Timestamp"], CUTOFF))
                             for a in analyses.values() for r in a["open_tasks"].values()))
    rows = sorted(
        (pid, kind, explanation)
        for pid, a in analyses.items()
        for kind, explanation in a["findings"]
    )
    assert len(rows) == len(set(rows))
    with args.output.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["ProcessInstanceId", "AnomalyType", "Explanation"])
        writer.writerows(rows)
    print(json.dumps({
        "cases": len(cases), "events": sum(map(len, cases.values())),
        "flagged_cases": len({r[0] for r in rows}), "rows": len(rows),
        "categories": Counter(r[1] for r in rows),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
