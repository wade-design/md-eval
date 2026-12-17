"""Export the preserved recordings for every task in the second verified run.

Each task gets its own script so selecting a task loads only its four attempts.
Script bundles also work when the static page is opened directly from disk.
"""

import json
import shlex
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN = "product-a-a3243504c5dc4761b5ee6842d2b9dc"
EVIDENCE = ROOT / "runs" / "product-a" / RUN / "live-evidence"
SOURCE = "https://github.com/wade-design/md-eval/blob/main/"


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def command_text(raw_command):
    try:
        arguments = shlex.split(raw_command)
        if len(arguments) == 3 and arguments[1] == "-lc":
            return arguments[2]
    except ValueError:
        pass
    return raw_command


def source_files(patch):
    """List source changes; keep generated caches in the unmodified raw patch."""
    files = set()
    for line in patch.splitlines():
        if not line.startswith("diff --git "):
            continue
        path = shlex.split(line)[-1].removeprefix("b/")
        if not {"__pycache__", ".pytest_cache"}.intersection(Path(path).parts):
            files.add(path)
    return sorted(files)


def build_attempt(attempt):
    events_path, = (EVIDENCE / attempt["workspace_path"]).rglob("events.jsonl")
    raw_events = read_rows(events_path)
    completed_ids = {
        event["item"]["id"] for event in raw_events
        if event["type"] == "item.completed"
    }
    unfinished_ids = set()
    events = []
    for event in raw_events:
        item = event.get("item")
        if not item:
            continue
        completed = event["type"] == "item.completed"
        # Preserve commands that were started but have no saved completion.
        # They do not count toward the completed-command totals in the tables.
        unfinished = (
            event["type"] == "item.started"
            and item["type"] == "command_execution"
            and item["id"] not in completed_ids | unfinished_ids
        )
        if not completed and not unfinished:
            continue
        if item["type"] == "agent_message":
            events.append({"kind": "message", "id": item["id"], "text": item["text"]})
        elif item["type"] == "command_execution":
            events.append({
                "kind": "unfinished_command" if unfinished else "command",
                "id": item["id"], "command": command_text(item["command"]),
                "rawCommand": item["command"],
                "output": item.get("aggregated_output", ""),
                "exitCode": item.get("exit_code"), "status": item.get("status"),
            })
            if unfinished:
                unfinished_ids.add(item["id"])
        elif item["type"] == "file_change":
            events.append({"kind": "change", "id": item["id"], "changes": item["changes"]})

    checker_path = events_path.with_name("checker.json")
    checker = json.loads(checker_path.read_text())
    events.append({
        "kind": "checker", "text": json.dumps(checker, indent=2),
        "resolved": checker["resolved"],
    })
    patch_path = events_path.with_name("diff.patch")
    patch = patch_path.read_text()
    return {
        "name": "MD" if attempt["arm"] == "candidate" else "No MD",
        "attemptId": attempt["attempt_id"],
        "seconds": attempt["subject_wall_seconds"],
        "tokens": attempt["uncached_input_plus_output_token_proxy"],
        "outcome": attempt["mechanical_reason_code"],
        "commands": sum(event["kind"] == "command" for event in events),
        "edits": sum(event["kind"] == "change" for event in events),
        "events": events, "patch": patch, "files": source_files(patch),
        "source": SOURCE + events_path.relative_to(ROOT).as_posix(),
        "sourcePath": events_path.relative_to(ROOT).as_posix(),
        "sourceSha256": sha256(events_path.read_bytes()).hexdigest(),
        "patchSource": SOURCE + patch_path.relative_to(ROOT).as_posix(),
        "patchSha256": sha256(patch_path.read_bytes()).hexdigest(),
        "checkerSource": SOURCE + checker_path.relative_to(ROOT).as_posix(),
    }


def build():
    tasks = {}
    for attempt in sorted(read_rows(EVIDENCE / "attempts.jsonl"), key=lambda row: row["attempt_id"]):
        task_id = attempt["task_id"]
        slug = task_id.split("starlette-", 1)[1]
        if slug not in tasks:
            prompt_path = ROOT / "tasks" / task_id / "public" / ".issue-contract.md"
            tasks[slug] = {
                "task": slug, "taskId": task_id, "prompt": prompt_path.read_text(),
                "promptSource": SOURCE + prompt_path.relative_to(ROOT).as_posix(),
                "runs": [{"run": number, "arms": {}} for number in (1, 2)],
            }
        arms = tasks[slug]["runs"][attempt["repeat_id"] - 1]["arms"]
        if attempt["arm"] in arms:
            raise ValueError(f"Duplicate recorded attempt: {attempt['attempt_id']}")
        arms[attempt["arm"]] = build_attempt(attempt)
    if len(tasks) != 18 or any(
        set(run["arms"]) != {"candidate", "control"}
        for task in tasks.values() for run in task["runs"]
    ):
        raise ValueError("Expected both runs and both conditions for all 18 tasks")
    return tasks


def write_bundles(tasks, destination):
    recordings = destination / "replays"
    recordings.mkdir(parents=True, exist_ok=True)
    ledger_path = EVIDENCE / "attempts.jsonl"
    attempts = {row["attempt_id"]: row for row in read_rows(ledger_path)}
    ledger_sha256 = sha256(ledger_path.read_bytes()).hexdigest()
    index = {}
    for slug, task in sorted(tasks.items()):
        for run in task["runs"]:
            records = {
                "task": slug, "taskId": task["taskId"], "run": run["run"],
                "source": SOURCE + ledger_path.relative_to(ROOT).as_posix(),
                "sourceSha256": ledger_sha256,
                "attempts": {
                    record["name"]: attempts[record["attemptId"]]
                    for record in run["arms"].values()
                },
            }
            (recordings / f"{slug}-run-{run['run']}-attempts.json").write_text(
                json.dumps(records, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
            )
        contents = (
            "// Generated by tooling/build_replay_data.py from preserved evidence.\n"
            "window.recordedTasks = window.recordedTasks || {};\n"
            f"window.recordedTasks[{json.dumps(slug)}] = "
            + json.dumps(task, indent=2, ensure_ascii=False, allow_nan=False) + ";\n"
        )
        path = recordings / f"{slug}.js"
        path.write_text(contents)
        digest = sha256(path.read_bytes()).hexdigest()[:12]
        index[slug] = f"replays/{slug}.js?v={digest}"
    (destination / "replay-index.js").write_text(
        "// Generated by tooling/build_replay_data.py. Recordings load on selection.\n"
        "const replayIndex = " + json.dumps(index, indent=2) + ";\n"
    )


if __name__ == "__main__":
    tasks = build()
    write_bundles(tasks, ROOT / "docs" / "portfolio")
    print(f"Built recordings for {len(tasks)} tasks, 36 pairs, and 72 attempts.")
