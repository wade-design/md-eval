from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from tooling import build_replay_data as replay


class PortfolioReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tasks = replay.build()
        cls.attempts = {
            row["attempt_id"]: row
            for row in replay.read_rows(replay.EVIDENCE / "attempts.jsonl")
        }

    def test_all_72_attempts_have_both_runs_and_conditions(self):
        self.assertEqual(len(self.tasks), 18)
        ids = []
        for task in self.tasks.values():
            self.assertEqual([run["run"] for run in task["runs"]], [1, 2])
            for run in task["runs"]:
                self.assertEqual(set(run["arms"]), {"candidate", "control"})
                ids.extend(record["attemptId"] for record in run["arms"].values())
        self.assertCountEqual(ids, self.attempts)

    def test_prompts_and_recordings_match_the_preserved_sources(self):
        for task in self.tasks.values():
            prompt = replay.ROOT / "tasks" / task["taskId"] / "public" / ".issue-contract.md"
            self.assertEqual(task["prompt"], prompt.read_text())
            for run in task["runs"]:
                for arm, record in run["arms"].items():
                    with self.subTest(attempt=record["attemptId"]):
                        attempt = self.attempts[record["attemptId"]]
                        self.assertEqual(attempt["arm"], arm)
                        self.assertEqual(attempt["repeat_id"], run["run"])
                        source = replay.ROOT / record["sourcePath"]
                        self.assertEqual(record["sourceSha256"], sha256(source.read_bytes()).hexdigest())
                        completed = {
                            event["item"]["id"]: event["item"]
                            for event in replay.read_rows(source)
                            if event["type"] == "item.completed"
                        }
                        exported = [event for event in record["events"] if event["kind"] not in {"checker", "unfinished_command"}]
                        self.assertEqual([event["id"] for event in exported], list(completed))
                        for event in exported:
                            original = completed[event["id"]]
                            if event["kind"] == "command":
                                self.assertEqual(event["rawCommand"], original["command"])
                                self.assertEqual(event["output"], original["aggregated_output"])
                                self.assertEqual(event["exitCode"], original["exit_code"])
                            elif event["kind"] == "message":
                                self.assertEqual(event["text"], original["text"])
                            else:
                                self.assertEqual(event["changes"], original["changes"])
                        patch = source.with_name("diff.patch")
                        self.assertEqual(record["patch"], patch.read_text())
                        self.assertEqual(record["patchSha256"], sha256(patch.read_bytes()).hexdigest())
                        checker = json.loads(source.with_name("checker.json").read_text())
                        self.assertEqual(json.loads(record["events"][-1]["text"]), checker)

    def test_timeout_is_preserved_even_when_the_saved_code_passed(self):
        timeouts = []
        for task in self.tasks.values():
            for run in task["runs"]:
                for record in run["arms"].values():
                    attempt = self.attempts[record["attemptId"]]
                    self.assertEqual(record["outcome"], attempt["mechanical_reason_code"])
                    self.assertEqual(record["tokens"], attempt["uncached_input_plus_output_token_proxy"])
                    if record["outcome"] == "subject_timeout":
                        timeouts.append(record)
                        self.assertIsNone(record["tokens"])
        self.assertEqual(len(timeouts), 9)
        self.assertTrue(any(record["events"][-1]["resolved"] for record in timeouts))

    def test_unfinished_commands_remain_distinct_from_completed_commands(self):
        unfinished = 0
        commands = 0
        for task in self.tasks.values():
            for run in task["runs"]:
                for record in run["arms"].values():
                    saved = replay.read_rows(replay.ROOT / record["sourcePath"])
                    completed_ids = {event["item"]["id"] for event in saved if event["type"] == "item.completed"}
                    pending = {event["item"]["id"]: event["item"] for event in saved if event["type"] == "item.started" and event["item"]["id"] not in completed_ids}
                    exported = [event for event in record["events"] if event["kind"] == "unfinished_command"]
                    self.assertCountEqual([event["id"] for event in exported], pending)
                    for event in exported:
                        self.assertEqual(event["rawCommand"], pending[event["id"]]["command"])
                        self.assertIsNone(event["exitCode"])
                    unfinished += len(exported)
                    commands += record["commands"]
        self.assertEqual(unfinished, 30)
        self.assertEqual(commands, 1266)

    def test_checked_in_bundles_are_reproducible_and_indexed_by_content(self):
        destination = replay.ROOT / "docs" / "portfolio"
        with tempfile.TemporaryDirectory() as temporary:
            generated = Path(temporary)
            replay.write_bundles(self.tasks, generated)
            for path in generated.rglob("*"):
                if not path.is_file():
                    continue
                self.assertEqual(path.read_bytes(), (destination / path.relative_to(generated)).read_bytes())
            index = (generated / "replay-index.js").read_text().split("const replayIndex = ", 1)[1].removesuffix(";\n")
            self.assertEqual(set(json.loads(index)), set(self.tasks))
            for entry in json.loads(index).values():
                path, digest = entry.split("?v=")
                self.assertEqual(digest, sha256((generated / path).read_bytes()).hexdigest()[:12])

    def test_run_record_links_contain_exactly_the_two_original_attempts(self):
        recordings = replay.ROOT / "docs" / "portfolio" / "replays"
        files = list(recordings.glob("*-attempts.json"))
        self.assertEqual(len(files), 36)
        all_ids = []
        ledger_sha256 = sha256((replay.EVIDENCE / "attempts.jsonl").read_bytes()).hexdigest()
        for path in files:
            record = json.loads(path.read_text())
            self.assertEqual(record["sourceSha256"], ledger_sha256)
            self.assertEqual(set(record["attempts"]), {"MD", "No MD"})
            for label, original in record["attempts"].items():
                self.assertEqual(original, self.attempts[original["attempt_id"]])
                self.assertEqual(original["repeat_id"], record["run"])
                self.assertEqual(original["task_id"], record["taskId"])
                self.assertEqual(original["arm"], "candidate" if label == "MD" else "control")
                all_ids.append(original["attempt_id"])
        self.assertCountEqual(all_ids, self.attempts)


if __name__ == "__main__":
    unittest.main()
