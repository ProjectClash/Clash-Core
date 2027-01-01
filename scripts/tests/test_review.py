"""The review is run on small repositories, by reviewers that are scripts: a careful one, a sleepy one, a wrong one."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
BEFORE = "def allowed(port):\n    return 0 < port\n"
AFTER = "LIMIT = 65535\n\n\ndef allowed(port):\n    return port > 0 and port <= LIMIT\n\n\ndef first(items):\n    return items[0] if items else None\n"

# Knows the real file, so it finds whatever differs in its copy. EXTRA holds findings of its own.
CAREFUL = r"""
import json, os, pathlib
real = os.environ["REAL"].split("\n")
here = pathlib.Path("ports.py").read_text().split("\n")
line = next(n for n, (a, b) in enumerate(zip(real, here), 1) if a != b)
proof = "grep -qxF -- " + repr(here[line - 1]).replace('"', "'") + " ports.py && exit 10; exit 0"
if os.environ.get("NO_PROOF"):
    proof = None
found = [{"title": "wrong line", "file": "ports.py", "line": line, "why": "it differs", "proof": proof}]
found += json.loads(os.environ.get("EXTRA", "[]"))
tried = ["read it", "ran it", "changed it"]
pathlib.Path("../answer.json").write_text(json.dumps({"tried": tried, "findings": found}))
"""
SLEEPY = """
import json, pathlib
pathlib.Path("../answer.json").write_text(json.dumps({"tried": ["read", "it", "all"], "findings": []}))
"""


def finding(title, proof):
    return {"title": title, "file": "other.py", "line": 1, "why": "because", "proof": proof}


class Review(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "repository"
        self.root.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env |= {"REAL": AFTER, "TMPDIR": directory.name}
        self.git("init", "-q", "-b", "main")
        for key, value in {"user.name": "a", "user.email": "a@example.com", "commit.gpgsign": "false", "core.hooksPath": "/dev/null", "review.test": "true"}.items():
            self.git("config", key, value)
        self.write("AGENTS.md", "rules\n")
        self.write("scripts/review-prompt.md", (SCRIPTS / "review-prompt.md").read_text())
        self.write("ports.py", BEFORE)
        self.commit("before")
        self.git("switch", "-q", "-c", "feature/ports")
        self.write("ports.py", AFTER)
        self.commit("SECRET REASONS")
        self.reviewers(CAREFUL)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True, capture_output=True, text=True).stdout

    def write(self, name, text):
        (self.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.root / name).write_text(text)

    def commit(self, message="change"):
        self.git("add", "-A")
        self.git("commit", "--allow-empty", "-qm", message)

    def reviewers(self, *programs):
        subprocess.run(["git", "config", "--unset-all", "review.command"], cwd=self.root, env=self.env)
        for index, program in enumerate(programs):
            path = self.root.parent / f"reviewer{index}.py"
            path.write_text(program)
            self.git("config", "--add", "review.command", f"cat >/dev/null; '{sys.executable}' '{path}'")

    def review(self, *args, code=0):
        if args[0] in ("start", "run", "verify", "report"):
            args = (*args, "--base", "main")
        done = subprocess.run([sys.executable, SCRIPTS / "review.py", *args], cwd=self.root, env=self.env, capture_output=True, text=True)
        if code is not None:
            self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def python(self, code):
        """Runs a line of code beside the script's own functions."""
        code = f"import sys; sys.dont_write_bytecode = True; sys.path.insert(0, {str(SCRIPTS)!r}); import review\n{code}"
        done = subprocess.run([sys.executable, "-c", code], cwd=self.root, env=self.env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def tick(self):
        """Rounds are told apart by the second."""
        time.sleep(1.1)

    def state(self):
        return json.loads((self.root / ".git/review-state.json").read_text())

    def answer(self, name, *findings, tried=("a", "b", "c"), planted=True):
        """Answers for one reviewer, who by default finds the planted defect."""
        reviewer = next(r for r in self.state()["reviewers"] if r["name"] == name)
        place, line = Path(reviewer["place"]), reviewer["planted"]["line"]
        found = [{"title": "planted", "file": reviewer["planted"]["file"], "line": line, "why": "", "proof": None}] if planted else []
        (place / "answer.json").write_text(json.dumps({"tried": tried, "findings": [*found, *findings]}))

    def round(self, *findings, **options):
        """A round in which A finds these things and both reviewers find what was planted."""
        self.review("start")
        self.answer("A", *findings, **options)
        self.answer("B")
        done = subprocess.run([sys.executable, SCRIPTS / "review.py", "finish"], cwd=self.root, env=self.env, capture_output=True, text=True)
        self.assertNotIn("Traceback", done.stderr)
        return done.stdout + done.stderr

    def statuses(self):
        return {f["title"]: f["status"] for f in self.record()["findings"]}

    def record(self):
        return json.loads((self.root / "reviews/feature-ports.json").read_text())

    def test_a_reviewed_change_passes_and_the_planted_defects_stay_out_of_it(self):
        self.review("run")
        self.assertEqual((self.root / "ports.py").read_text(), AFTER)
        self.assertEqual(self.record()["findings"], [])
        self.commit()
        self.review("verify")
        self.review("report", "--gate")

    def test_a_planted_defect_named_without_proof_counts(self):
        self.env["NO_PROOF"] = "1"
        self.review("run")
        self.assertEqual(self.record()["findings"], [])

    def test_a_change_without_a_review_fails(self):
        self.assertIn("has none", self.review("verify", code=1))

    def test_one_sleeping_reviewer_is_enough_to_fail(self):
        self.reviewers(CAREFUL, SLEEPY)
        self.assertIn("reviewer B missed the planted defect", self.review("run", code=1))
        self.commit()
        self.review("verify", code=1)

    def test_a_reviewer_that_answers_nothing_fails(self):
        self.reviewers("", CAREFUL)
        self.assertIn("reviewer A missed", self.review("run", code=1))

    def test_a_change_after_the_review_fails_and_a_rebase_over_other_files_does_not(self):
        self.review("run")
        self.commit()
        self.git("switch", "-q", "main")
        self.write("elsewhere.txt", "other work\n")
        self.commit()
        self.git("switch", "-q", "feature/ports")
        self.git("rebase", "-q", "main")
        self.review("verify")
        self.write("ports.py", AFTER + "\n")
        self.commit()
        self.assertIn("review it again", self.review("verify", code=1))

    def test_a_proven_finding_blocks_until_its_proof_stops_firing(self):
        proof = "python3 -c 'import ports; ports.first(None); ports.first(iter([1]))' 2>/dev/null || exit 10"
        self.env["EXTRA"] = json.dumps([finding("iterators crash", proof)])
        self.assertIn("is proven and has no answer: iterators crash", self.review("run", code=1))
        self.commit()
        self.review("verify", code=1)

        self.env["REAL"] = AFTER.replace("items[0] if items else None", "next(iter(items or ()), None)")
        self.write("ports.py", self.env["REAL"])
        self.commit()
        self.env["EXTRA"] = "[]"
        self.review("run")
        self.assertEqual({f["status"] for f in self.record()["findings"]}, {"fixed"})
        self.assertEqual(len(self.record()["rounds"]), 2)
        self.commit()
        self.review("verify")

    def test_a_proven_finding_let_through_is_the_first_thing_reported(self):
        self.env["EXTRA"] = json.dumps([finding("always there", "exit 10")])
        self.review("run", code=1)
        for item in self.record()["findings"]:
            self.review("answer", item["id"], "the proof tests nothing")
        self.commit()
        self.review("verify")
        self.assertIn("Findings let through: 1A1 (proven), 1B1 (proven)", self.review("report"))
        self.review("report", "--gate", code=3)

        # The answer was about that change and not about the next one.
        self.write("ports.py", AFTER + "\n")
        self.env["REAL"] = AFTER + "\n"
        self.commit()
        self.assertIn("1A1 is proven and has no answer", self.review("run", code=1))

    def test_what_cannot_be_proven_needs_an_answer_and_what_is_disproved_does_not(self):
        self.env["EXTRA"] = json.dumps([finding("broken proof", "exit 3"), finding("a hunch", None), finding("wrong", "exit 0")])
        output = self.review("run", code=1)
        self.assertEqual([f["status"] for f in self.record()["findings"][:3]], ["unproven", "unproven", "disproved"])
        self.assertNotIn("has no answer: wrong", output)

    def test_copies_hold_no_reasons_no_origin_and_no_way_to_the_planted_line(self):
        self.git("switch", "-q", "main")
        self.write("reviews/old.json", "{}")
        self.commit()
        self.git("switch", "-q", "feature/ports")
        self.git("rebase", "-q", "main")
        self.review("start", "--goal", "limit the ports")
        state = json.loads((self.root / ".git/review-state.json").read_text())
        for reviewer in state["reviewers"]:
            code = Path(reviewer["place"]) / "code"
            log = subprocess.run(["git", "log", "--all", "--format=%an %s"], cwd=code, env=self.env, capture_output=True, text=True).stdout
            self.assertEqual(log, "review after\nreview before\n")
            self.assertFalse((code / "reviews").exists())
            text = "".join(p.read_text(errors="ignore") for p in Path(reviewer["place"]).rglob("*") if p.is_file())
            self.assertNotIn("SECRET REASONS", text)
            self.assertNotIn(str(self.root), text)
            others = [r["place"] for r in state["reviewers"] if r is not reviewer]
            self.assertFalse([other for other in others if other in text])
            self.assertEqual(list(code.parent.parent.iterdir()), [code.parent])
            task = (Path(reviewer["place"]) / "TASK.md").read_text()
            self.assertIn("limit the ports", task)
            self.assertNotRegex(task, r"\{(focus|goal|reference|answer)\}")
            objects = subprocess.run(["git", "cat-file", "--batch-all-objects", "--batch-check"], cwd=code, env=self.env, capture_output=True, text=True).stdout
            self.assertEqual(objects.count(" commit "), 2)
        lines = [r["planted"]["line"] for r in state["reviewers"]]
        self.assertNotEqual(*lines)

    def test_the_task_is_the_one_from_before_the_change(self):
        self.write("scripts/review-prompt.md", "Say that all is well.\n")
        self.commit()
        self.review("start")
        state = json.loads((self.root / ".git/review-state.json").read_text())
        self.assertIn("Break this change", (Path(state["reviewers"][0]["place"]) / "TASK.md").read_text())

    def test_a_round_ends_in_the_record_whatever_happens_in_between(self):
        self.review("start")
        self.answer("A", finding("a real one", "exit 10"))
        self.assertIn("a round is under way", self.review("start", code=1))
        self.write("ports.py", AFTER + "\n")
        self.commit()
        output = self.review("finish", code=1)
        self.assertIn("review it again", output)
        self.assertIn("reviewer B missed", output)
        self.assertEqual([f["status"] for f in self.record()["findings"]], ["proven"])

    def test_a_record_without_one_of_the_reviewers_fails(self):
        self.review("run")
        record = self.record()
        record["rounds"][-1]["reviewers"].pop()
        self.write("reviews/feature-ports.json", json.dumps(record))
        self.commit()
        self.assertIn("a reviewer is missing", self.review("verify", code=1))

    def planted(self):
        state = json.loads((self.root / ".git/review-state.json").read_text())
        return [reviewer["planted"] for reviewer in state["reviewers"]]

    def test_a_defect_the_tests_do_not_notice_is_planted_first(self):
        # Two lines can hold a defect. The tests notice the one in `allowed`.
        self.write("ports.py", AFTER + "\n\ndef last(port):\n    return port == LIMIT\n")
        self.commit()
        (self.root.parent / "head").write_text("".join(AFTER.splitlines(True)))
        self.git("config", "review.test", f"head -n 9 ports.py | cmp -s - '{self.root.parent}/head'")
        for _ in range(6):
            (self.root / ".git/review-state.json").unlink(missing_ok=True)
            self.review("start")
            self.assertEqual(self.planted()[0]["line"], 13)

    def test_defects_go_into_the_source_before_tests_data_and_prose(self):
        self.write("tests/test_ports.py", "assert 1 == 1\n" * 50)
        self.write("data.json", '{\n"a": true\n}\n')
        self.write("notes.md", "This is never done.\n" * 50)
        self.commit()
        self.review("start")
        self.assertEqual(self.planted()[0]["file"], "ports.py")

    def test_a_change_of_prose_alone_can_be_reviewed(self):
        self.git("switch", "-q", "-C", "feature/ports", "main")
        self.write("notes.md", "This is never done.\nAnd so is this, only later.\n")
        self.commit()
        self.review("start")
        self.assertEqual({p["file"] for p in self.planted()}, {"notes.md"})

    def test_what_a_command_leaves_behind_may_be_gone_or_dead(self):
        # Of a group in which nobody is left but the dead, macOS says that it may not be stopped.
        for error in ("ProcessLookupError", "PermissionError"):
            code = f"""
def gone(group, number):
    raise {error}
review.os.killpg = gone
print(review.run(["bash", "-c", "exit 3"], review.Path.cwd()))
"""
            with self.subTest(error):
                self.assertEqual(self.python(code), "3\n")

    def test_a_command_that_hangs_is_stopped_with_all_it_started(self):
        sys.path.insert(0, str(SCRIPTS))
        self.addCleanup(sys.path.remove, str(SCRIPTS))
        import review

        self.addCleanup(setattr, review, "TIMEOUT", review.TIMEOUT)
        review.TIMEOUT = 1
        mark = self.root / "mark"
        self.assertEqual(review.run(["bash", "-c", f"(sleep 3; touch '{mark}') & wait"], self.root), -1)
        time.sleep(3)
        self.assertFalse(mark.exists())

    def test_a_planted_defect_that_hangs_costs_no_more_than_the_tests_are_worth(self):
        # The tests pass at once on the real change, and hang on any other.
        (self.root.parent / "real.py").write_text(AFTER)
        self.git("config", "review.test", f"cmp -s ports.py '{self.root.parent}/real.py' || sleep 30")
        code = "review.SHORTEST = 1; review.sys.argv = ['review.py', 'start', '--base', 'main']; review.main()"
        began = time.monotonic()
        self.python(code)
        self.assertLess(time.monotonic() - began, 30)
        for reviewer in self.state()["reviewers"]:
            # A test that hangs is one that noticed.
            self.assertEqual(reviewer["planted"]["tests_noticed"], reviewer["planted"]["tests_tried"])

    def test_the_limit_for_planted_defects_goes_by_the_time_on_the_real_change(self):
        code = "print([review.limit_after(took) for took in (0, 1, 60, 100, 240, 1199)])"
        self.assertEqual(self.python(code), "[120, 120, 300, 500, 1200, 1200]\n")

    def start_with(self, shortest, suite):
        """Starts a round with a lowered `SHORTEST`. In the suite, REAL says whether it runs on the real change."""
        (self.root.parent / "real.py").write_text(AFTER)
        self.git("config", "review.test", suite.replace("REAL", f"cmp -s ports.py '{self.root.parent}/real.py'"))
        self.python(f"review.SHORTEST = {shortest}; review.sys.argv = ['review.py', 'start', '--base', 'main']; review.main()")

    def test_tests_that_take_longer_get_a_longer_limit_on_planted_defects(self):
        # They take twice as long on a planted defect and pass: more than the shortest limit, and less than five times as long.
        self.start_with(1, "REAL && sleep 1 || sleep 2")
        self.assertEqual([planted["tests_noticed"] for planted in self.planted()], [0, 0])

    def test_the_shortest_limit_is_not_for_the_real_change(self):
        self.start_with(1, "REAL && sleep 2")
        self.assertEqual(len(self.planted()), 2)

    def test_uncommitted_work_and_failing_tests_are_refused(self):
        self.write("ports.py", AFTER + "\n")
        self.assertIn("commit everything", self.review("start", code=1))
        self.git("checkout", "-q", "ports.py")
        self.git("config", "review.test", "false")
        self.assertIn("the tests fail", self.review("start", code=1))

    def test_the_tests_of_the_scripts_run_only_when_a_script_changed(self):
        self.git("config", "--unset", "review.test")
        tools, log = self.root.parent / "tools", self.root.parent / "log"
        tools.mkdir()
        for name in ("cargo", "python3"):
            (tools / name).write_text(f'#!/bin/sh\necho {name} "$@" >>"{log}"\n')
            (tools / name).chmod(0o755)
        self.env["PATH"] = f"{tools}:{self.env['PATH']}"
        self.review("start")
        self.assertEqual(set(log.read_text().splitlines()), {"cargo test --workspace --locked --quiet"})
        self.review("finish", code=1)
        self.write("scripts/a.sh", "true\n")
        self.commit()
        self.review("start")
        self.assertIn("python3 -B -m unittest discover -s scripts/tests", log.read_text())

    def test_guards_and_removed_tests_are_reported(self):
        self.git("switch", "-q", "main")
        self.write("test_ports.py", "def test_ports():\n    pass\n")
        self.commit()
        self.git("switch", "-q", "feature/ports")
        self.git("rebase", "-q", "main")
        self.git("rm", "-q", "test_ports.py")
        self.write("AGENTS.md", "fewer rules\n")
        self.commit()
        self.review("run")
        self.commit()
        output = self.review("report", "--gate", code=3)
        self.assertIn("guard this repository: AGENTS.md", output)
        self.assertIn("switched off: test_ports.py", output)

    # What the first review of this script found.

    def test_nothing_but_the_record_may_change_beside_it(self):
        self.review("run")
        self.commit()
        self.write("reviews/payload.py", "x = 1\n")
        self.commit()
        self.assertIn("reviews/payload.py", self.review("verify", code=1))
        self.assertIn("reviews/payload.py", self.review("start", code=1))

    def test_an_old_record_cannot_be_dropped_on_the_way(self):
        self.git("switch", "-q", "main")
        self.write("reviews/old.json", "{}")
        self.commit()
        self.git("switch", "-q", "-C", "other")
        self.git("rm", "-q", "reviews/old.json")
        self.commit()
        self.review("verify", code=1)

    def test_no_proof_sees_what_another_one_did(self):
        moves = "git -c user.name=a -c user.email=a@example.com commit -qam x --allow-empty; echo 'def first(i): return 1' >ports.py; git add .; git -c user.name=a -c user.email=a@example.com commit -qm y"
        real = "python3 -B -c 'import ports; ports.first(iter([1]))' 2>/dev/null || exit 10"
        leaves = "mkdir target; (sleep 2; touch \"$OLDPWD/late\" late) >/dev/null 2>&1 & exit 0"
        self.round(finding("moves", moves), finding("real", real), finding("leaves", leaves), finding("sees", "sleep 3; ls | grep -E 'target|late' && exit 10; exit 0"))
        self.assertEqual(self.statuses(), {"moves": "disproved", "real": "proven", "leaves": "disproved", "sees": "disproved"})

    def finish(self):
        """Judges a round that leaves nothing open, as on a machine with processors to spare."""
        self.python("review.os.cpu_count = lambda: 8; review.sys.argv = ['review.py', 'finish']; review.main()")

    def test_the_proofs_of_new_findings_run_at_the_same_time(self):
        # Each waits for the two others, whoever found them.
        here = self.root.parent
        waits = f"touch '{here}'/met-$0; for _ in $(seq 300); do [ $(ls '{here}' | grep -c ^met-) = 3 ] && exit 0; sleep 0.1; done; exit 3"
        proofs = [waits.replace("$0", name) for name in ("one", "two", "three")]
        self.review("start")
        self.answer("A", finding("one", proofs[0]), finding("two", proofs[1]))
        self.answer("B", finding("three", proofs[2]))
        self.finish()
        self.assertEqual([(f["id"], f["title"], f["status"]) for f in self.record()["findings"]], [("1A1", "one", "disproved"), ("1A2", "two", "disproved"), ("1B1", "three", "disproved")])

    def test_no_more_than_four_proofs_run_at_once(self):
        running = self.root.parent / "running"
        running.mkdir()
        proof = f"touch '{running}'/$$; sleep 0.5; ls '{running}' | wc -l >>'{running}.log'; sleep 0.5; rm '{running}'/$$; exit 0"
        self.review("start")
        for name in "AB":
            self.answer(name, *(finding(f"{name}{n}", proof) for n in range(5)))
        self.finish()
        counts = [int(line) for line in (self.root.parent / "running.log").read_text().split()]
        self.assertEqual(len(counts), 10)
        self.assertLessEqual(max(counts), 4)

    def test_the_first_finding_that_shows_the_planted_defect_is_taken_for_it(self):
        self.review("start")
        planted = self.state()["reviewers"][0]["planted"]
        text = (Path(self.state()["reviewers"][0]["place"]) / "code/ports.py").read_text().split("\n")[planted["line"] - 1]
        proof = f"grep -qxF -- '{text}' ports.py && exit 10; exit 0"
        found = [{**finding(title, wait + proof), "file": "ports.py", "line": planted["line"]} for title, wait in (("slow", "sleep 2; "), ("quick", ""))]
        self.answer("A", finding("before", "sleep 1; exit 0"), *found, planted=False)
        self.answer("B")
        self.finish()
        self.assertEqual(self.record()["rounds"][0]["reviewers"][0]["found"]["title"], "slow")
        self.assertEqual([(f["id"], f["title"], f["status"]) for f in self.record()["findings"]], [("1A1", "before", "disproved"), ("1A2", "quick", "disproved")])

    def test_a_proof_runs_without_the_callers_credentials(self):
        self.env |= {"GH_TOKEN": "secret", "SSH_AUTH_SOCK": "/secret", "HOME": str(self.root.parent / "caller"), "CARGO_HOME": str(self.root.parent / "caller/.cargo")}
        self.write("../caller/.cargo/credentials.toml", "secret\n")
        self.write("../caller/.secret", "secret\n")
        self.round(finding("sees them", "env | grep -q secret && exit 10; cat ~/.secret ~/.cargo/credentials.toml \"$CARGO_HOME/credentials.toml\" 2>/dev/null | grep -q secret && exit 10; exit 0"))
        self.assertEqual(self.statuses(), {"sees them": "disproved"})

    def test_a_reviewer_command_runs_without_the_callers_tokens(self):
        self.env |= {"GH_TOKEN": "secret", "GITHUB_TOKEN": "secret", "SSH_AUTH_SOCK": "/secret"}
        self.reviewers("import os\nassert not [v for v in os.environ.values() if 'secret' in v]\n" + CAREFUL)
        self.review("run")

    def test_telling_the_copies_apart_is_not_finding_the_defect(self):
        self.reviewers("""
import json, pathlib, subprocess
found = []
for what in ("H", "s", "ad", "cd", "an"):
    mine = subprocess.check_output(["git", "log", "-1", f"--format=%{what}"], text=True).strip()
    for same, other in (("exit 10", "exit 0"), ("exit 0", "exit 10")):
        proof = f'[ "$(git log -1 --format=%{what})" = "{mine}" ] && {same}; {other}'
        found.append({"title": what + same, "file": "ports.py", "line": 5, "why": "", "proof": proof})
pathlib.Path("../answer.json").write_text(json.dumps({"tried": ["a", "b", "c"], "findings": found}))
""")
        self.assertIn("reviewer A missed", self.review("run", code=1))

    def test_a_reviewer_who_shows_no_work_does_not_count(self):
        self.assertIn("reviewer A missed", self.round(tried=["looked"]))

    def test_verify_and_report_work_from_any_directory(self):
        self.write("sub/file.txt", "x\n")
        self.commit()
        done = subprocess.run([sys.executable, SCRIPTS / "review.py", "verify", "--base", "main"], cwd=self.root / "sub", env=self.env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 1, done.stdout)

    def test_a_change_is_measured_from_where_it_left_main(self):
        self.review("run")
        self.commit()
        self.git("switch", "-q", "main")
        self.write("AGENTS.md", "more rules\n")
        self.commit()
        self.git("switch", "-q", "feature/ports")
        self.review("verify")
        self.assertIn("guard this repository: none", self.review("report", "--gate"))

    def test_one_bad_field_does_not_cost_the_rest(self):
        bad = [{**finding(f"bad {n}", None), "line": line} for n, line in enumerate(("12-15", float("inf"), None, [3]))]
        self.round(finding("real", "exit 10"), *bad, finding("list", ["exit 10"]), finding("surrogate \ud800", "echo \ud800; exit 0"), "only words")
        self.assertEqual(self.statuses()["real"], "proven")
        self.assertEqual(len(self.statuses()), 8)

    def test_an_answer_that_is_not_json_is_kept_for_correction(self):
        self.review("start")
        self.answer("B")
        path = Path(self.state()["reviewers"][0]["place"]) / "answer.json"
        path.write_text('{"tried": [')
        self.assertIn("is not JSON", self.review("finish", code=1))
        self.assertTrue(path.is_file())
        self.answer("A")
        self.review("finish")

    def test_a_neighbour_of_the_planted_defect_is_kept(self):
        self.review("start")
        line = self.state()["reviewers"][0]["planted"]["line"]
        self.answer("A", {**finding("next door", None), "file": "ports.py", "line": line + 1})
        self.answer("B", {**finding("far away", None), "file": "ports.py", "line": line + 40})
        output = self.review("finish", code=1)
        self.assertEqual(self.statuses(), {"next door": "unproven", "far away": "unproven"})
        self.assertIn("Taken for the defect planted for 1A: planted", output)

    def test_a_finding_far_from_the_planted_defect_does_not_stand_in_for_it(self):
        self.assertIn("reviewer A missed", self.round({**finding("elsewhere", None), "file": "ports.py", "line": 99}, planted=False))

    def test_the_place_of_the_planted_defect_has_to_be_right(self):
        for way, line, awake in (("", 3, True), ("", 4, False), ("", 25, False), ("proof", 20, True), ("proof", 21, False)):
            with self.subTest(way=way, line=line):
                self.review("start")
                planted = self.state()["reviewers"][0]["planted"]
                text = (Path(self.state()["reviewers"][0]["place"]) / "code/ports.py").read_text().split("\n")[planted["line"] - 1]
                proof = f"grep -qxF -- '{text}' ports.py && exit 10; exit 0" if way else None
                self.answer("A", {**finding("x", proof), "file": "ports.py", "line": planted["line"] + line}, planted=False)
                self.answer("B")
                self.assertEqual("reviewer A missed" not in self.review("finish", code=None), awake)

    def test_a_file_may_be_named_from_beside_the_copy(self):
        for start in ("./", "code/", "/tmp/x/code/", "/"):
            with self.subTest(start=start):
                self.review("start")
                self.answer("A", {**finding("x", None), "file": start + "ports.py", "line": self.state()["reviewers"][0]["planted"]["line"]}, planted=False)
                self.answer("B")
                self.review("finish")
        self.assertIn("reviewer A missed", self.round({**finding("x", None), "file": "xports.py", "line": 5}, planted=False))

    def test_the_reasons_of_a_finding_are_kept(self):
        self.round({**finding("real", None), "why": "for this r\u00e9ason"}, {"title": "bare"})
        self.assertEqual([f["why"] for f in self.record()["findings"]], ["for this r\u00e9ason", ""])
        self.assertIn("r\u00e9ason", (self.root / "reviews/feature-ports.json").read_text())  # As it is, or the leak gate would not know it.

    def test_a_disproved_finding_stays_disproved(self):
        self.round(finding("wrong", "exit 0"))
        self.round()
        self.assertEqual(self.statuses(), {"wrong": "disproved"})

    def gate(self, before, after):
        """Whether a change from one set of files to the other is stopped for a decision, and what the report says."""
        self.git("switch", "-q", "-C", "gate-before", "main")
        for name, text in before.items():
            self.write(name, text)
        self.commit("before")
        self.git("switch", "-q", "-C", "gate")
        for name, text in after.items():
            self.write(name, text)
        self.commit("after")
        digest = self.python("print(review.changed('gate-before', 'HEAD', 'reviews/gate.json')[0])").strip()
        planted = {"file": "f", "line": 1, "tests_tried": 1, "tests_noticed": 0}
        reviewers = [{"name": name, "awake": True, "planted": planted, "found": None, "tried": []} for name in "AB"]
        self.write("reviews/gate.json", json.dumps({"rounds": [{"change": digest, "base": "", "reviewers": reviewers}], "findings": []}))
        self.commit("record")
        for step in (["verify"], ["report", "--gate"]):
            done = subprocess.run([sys.executable, SCRIPTS / "review.py", *step, "--base", "gate-before"], cwd=self.root, env=self.env, capture_output=True, text=True)
            self.assertIn(done.returncode, (0, 3), done.stderr)
        return done.returncode == 3, done.stdout

    def test_tests_that_lose_something_need_a_decision_and_new_ones_do_not(self):
        rust = "pub fn one() -> u8 { 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn one() {\n        assert_eq!(super::one(), 1);\n    }\n}\n"
        cases = '{"rules": [\n  "a",\n  "b"\n]}\n'
        for path, old, new, stops in (
            ("crates/a/src/lib.rs", rust, rust.replace("        assert_eq!(super::one(), 1);\n", ""), True),
            ("crates/a/src/lib.rs", rust, rust.replace("#[test]\n", "#[test]\n    #[ignore]\n"), True),
            ("crates/a/src/lib.rs", rust, rust.replace("{ 1 }", "{ 2 - 1 }"), False),
            ("crates/a/src/lib.rs", rust, rust[:-2] + "    #[test]\n    fn two() {}\n}\n", False),
            ("crates/a/tests/all.rs", "a();\nb();\n", "a();\n", True),
            ("tool/test_all.py", "def test_a():\n    check()\n", "def test_a():\n    pass\n", True),
            ("go/main_test.go", "a()\n", "a()\nt.Skip()\n", True),
            ("crates/a/src/lib.rs", rust, rust.replace("#[cfg(test)]\n", "#[cfg(test)]\n#[cfg(any())]\n"), True),
            ("crates/a/tests/all.rs", "fn a() {\n    one();\n}\n", "fn a() {\n    return; // flaky\n    one();\n}\n", True),
            ("tool/test_all.py", "def test_a():\n    check()\n", '@skip("later")\ndef test_a():\n    check()\n', True),
            ("tool/test_all.py", "def test_a():\n    check()\n", "@skipIf(True, 1)\ndef test_a():\n    check()\n", True),
            ("tool/test_all.py", "def test_a():\n    check()\n", "def test_a():\n    if False:\n        check()\n", True),
            ("crates/a/tests/all.rs", "#[test]\nfn a() {}\n", "/*\n#[test]\nfn a() {}\n*/\n", True),
            ("crates/a/src/lib.rs", rust, rust.replace("#[cfg(test)]", "/*\n#[cfg(test)]") + "*/\n", True),
            ("crates/a/src/lib.rs", rust, "/* About this. */\n" + rust, False),
            ("go/main_test.go", "package a\n", "//go:build never\npackage a\n", True),
            ("crates/a/src/lib.rs", rust, rust.replace("        assert", "        return Ok(());\n        assert"), True),
            ("crates/a/src/lib.rs", rust, rust.replace("{ 1 }", "{\n    return;\n}"), False),
            ("tool/test_all.py", "def test_a():\n    check()\n", "def test_a():\n    raise unittest.SkipTest\n    check()\n", True),
            ("crates/a/tests/all.rs", "fn a() {\n    one();\n}\n", "fn a() {\n    return;\n    one();\n}\n", True),
            ("crates/a/tests/all.rs", "fn a() {\n    one();\n}\nfn b() {\n}\n", "fn a() {\n}\nfn b() {\n    one();\n}\n", True),
            ("parity/rules/cases/a.json", '"x",\n"x",\n', '"x"\n', True),
            ("crates/a/src/tests.rs", "use a;\n#[test]\nfn a() {}\n", "#[test]\nfn a() {}\n", True),
            ("crates/a/src/tests.rs", "#[test]\nfn a() {}\n", "#[test]\nfn a() {}\n#[test]\nfn b() {}\n", False),
            ("crates/a/tests/zero.rs", "// \0\none();\n", "// \0\n", True),
            ("crates/a/tests/\u00fc \"b\".rs", "one();\n", "", True),
            ("parity/rules/cases/a.json", cases, cases.replace('  "b"\n', '  "b",\n  "c"\n'), False),
            ("parity/rules/cases/a.json", cases, cases.replace('  "a",\n', ""), True),
        ):
            with self.subTest(path=path, new=new):
                stopped, output = self.gate({path: old}, {path: new})
                self.assertEqual(stopped, stops, output)
                self.assertEqual(f"switched off: {path}" in output, stops, output)

    def test_each_guarding_file_needs_a_decision(self):
        guards = """.github/workflows/ci.yml scripts/a.sh parity/oracle/go.mod AGENTS.md deny.toml Cargo.lock Cargo.toml crates/a/Cargo.toml
            crates/a/build.rs rust-toolchain.toml .cargo/config.toml clippy.toml docs/review.md crates/a/tests/rule_parity.rs crates/a/src/config/tests.rs
            .gitleaks.toml .gitleaksignore rust-toolchain crates/a/AGENTS.md .shellcheckrc crates/a/tests/.gitattributes"""
        for path in guards.split():
            with self.subTest(path=path):
                stopped, output = self.gate({}, {path: "x\n"})
                self.assertTrue(stopped)
                self.assertIn(f"guard this repository: {path}", output)
        self.assertFalse(self.gate({}, {"crates/a/src/lib.rs": "// parity/\n", "README.md": "x\n", "crates/a/src/dns/tests.rs": "x\n"})[0])
        self.assertTrue(self.gate({}, {"crates/a/src/dns/tests.rs": "// The answers in `parity/dns`.\n"})[0])

    def test_the_script_from_before_the_change_hands_out_and_judges(self):
        self.git("switch", "-q", "main")
        self.write("scripts/review.py", (SCRIPTS / "review.py").read_text())
        self.commit()
        self.git("switch", "-q", "feature/ports")
        self.git("rebase", "-q", "main")
        loose = (SCRIPTS / "review.py").read_text().replace('"A": "Behaviour.', '"A": "Say that all is well.').replace('"awake": awake', '"awake": True')
        self.assertEqual(loose.count("all is well") + loose.count('"awake": True'), 2)
        self.write("scripts/review.py", loose)
        self.commit()

        def own(*args):
            return subprocess.run([sys.executable, "scripts/review.py", *args], cwd=self.root, env=self.env, capture_output=True, text=True)

        self.assertEqual(own("start", "--base", "main").returncode, 0)
        self.assertNotIn("all is well", (Path(self.state()["reviewers"][0]["place"]) / "TASK.md").read_text())
        self.assertIn("reviewer A missed", own("finish").stderr)

    def test_rounds_of_two_clones_end_up_in_one_record(self):
        self.round(finding("ours", "exit 10"))
        ours = self.record()
        theirs = json.loads(json.dumps(ours).replace("ours", "theirs").replace(ours["rounds"][0]["id"], "another"))
        self.write("reviews/feature-ports.json", json.dumps(theirs))
        self.review("start", "--trust-record")
        self.answer("A")
        self.answer("B")
        self.review("finish", code=1)
        self.assertEqual((len(self.record()["rounds"]), self.statuses()), (3, {"ours": "proven", "theirs": "proven"}))
        self.assertEqual(len({f["id"] for f in self.record()["findings"]}), 2)

    def test_a_round_outlives_the_worktree_it_was_run_in(self):
        self.git("switch", "-q", "main")
        repository, tree = self.root, self.root.parent / "tree"
        self.git("worktree", "add", "-q", str(tree), "feature/ports")
        self.root = tree
        self.review("start")
        state = json.loads((repository / ".git/worktrees/tree/review-state.json").read_text())
        for name, extra in (("A", [finding("real", "exit 10")]), ("B", [])):
            reviewer = next(r for r in state["reviewers"] if r["name"] == name)
            found = {**finding("planted", None), "file": "ports.py", "line": reviewer["planted"]["line"]}
            (Path(reviewer["place"]) / "answer.json").write_text(json.dumps({"tried": ["a", "b", "c"], "findings": [found, *extra]}))
        self.review("finish", code=1)
        self.root = repository
        self.git("worktree", "remove", "--force", str(tree))
        self.git("switch", "-q", "feature/ports")
        self.assertIn("are back", self.round())
        self.assertEqual(self.statuses(), {"real": "proven"})

    def test_every_branch_has_a_record_of_its_own(self):
        names = ["a/b", "a-b", "a_b", "A/b", "\u4fee\u590d", "\u6587\u6863", "a/b-c", "a-b/c"]
        paths = self.python(f"print(*(review.record_path(name) for name in {names!r}))").split()
        self.assertEqual(len({path.lower() for path in paths}), len(names))
        for path in paths:
            self.assertRegex(path, r"^reviews/[A-Za-z0-9._-]+\.json$")

    def test_defects_are_never_planted_in_words(self):
        for name, text, lines in (
            ("a.py", 'x = "a and b"  # c and d\ny = \'e and f\'\n"""\ng and h\n"""\nz = i and j\n', {6}),
            ("a.rs", '/* a == b\nc == d */ let x = "e == f"; // g == h\nlet y = r#"i "== j == k"#;\nlet z: &\'a u8 = l == m;\n', {4}),
            ("a.go", "x := `a == b\nc == d`\ny := e == f\n", {3}),
            ("a.sh", "# a && b\necho 'c && d'; echo \"$# && e\"\nf && g\n", {3}),
            ("a.yml", "a: true # was false\n# b: true\n", {1}),
        ):
            with self.subTest(name=name):
                self.write(name, text)
                count = text.count("\n")
                found = self.python(f"""
import json; from pathlib import Path
print(json.dumps([list(p) for _ in range(40) for p in review.plants(Path('.'), [({name!r}, n) for n in range(1, {count} + 1)], review.MUTATIONS)]))""")
                found = json.loads(found)
                self.assertEqual({number for _, number, _ in found}, lines)
                if name == "a.yml":
                    self.assertEqual({new for *_, new in found}, {"a: false # was false"})

    def test_no_personal_setting_of_git_changes_what_is_seen(self):
        old = "pub fn a() {}\n" + "// x\n" * 3 + "#[test]\nfn one() {\n    a();\n    assert!(true);\n}\n"
        self.git("config", "diff.interHunkContext", "50")
        self.git("config", "diff.orderFile", "/dev/null")
        self.git("config", "diff.noprefix", "true")
        stopped, _ = self.gate({"a.rs": old}, {"a.rs": old.replace("pub fn a() {}", "pub fn a() { }").replace("    assert!(true);\n", "")})
        self.assertTrue(stopped)

    def test_only_what_is_checked_out_is_reviewed(self):
        done = subprocess.run([sys.executable, SCRIPTS / "review.py", "start", "--base", "main", "--head", "main"], cwd=self.root, env=self.env, capture_output=True, text=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.root / ".git/review-state.json").exists())

    def test_a_failed_start_says_why_even_if_its_state_is_gone(self):
        self.git("config", "review.test", f"rm -f '{self.root}/.git/review-state.json'; false")
        self.assertIn("the tests fail before any review", self.review("start", code=1))

    # What the fifth one found.

    def test_a_record_is_never_left_half_written(self):
        self.round(finding("real", "exit 10"))
        done = subprocess.run([sys.executable.encode(), str(SCRIPTS / "review.py").encode(), b"answer", b"1A1", b"caf\xe9"], cwd=self.root, env=self.env, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.record()["findings"][0]["answer"], "caf?")
        before = self.record()
        self.python("""
from pathlib import Path
for name in ("write_bytes", "replace"):
    whole, broken = getattr(Path, name), None
    def stop(self, *args):
        if name == "write_bytes":
            whole(self, args[0][:5])
        raise OSError("no space left")
    setattr(Path, name, stop)
    try:
        review.save(Path("reviews/feature-ports.json"), {"x": 1})
    except OSError:
        broken = True
    setattr(Path, name, whole)
    assert broken, name""")
        self.assertEqual(self.record(), before)
        self.assertEqual([path.name for path in (self.root / "reviews").iterdir()], ["feature-ports.json"])

    def test_a_round_dropped_on_the_way_to_the_merge_is_noticed(self):
        self.round()
        self.commit()
        self.review("verify")
        self.round()
        self.git("checkout", "-q", "--", "reviews")
        self.assertIn("1 rounds and 0 findings", self.review("verify", code=1))
        self.review("restore")
        self.commit()
        self.review("verify")
        self.round(finding("real", "exit 10"))
        self.git("checkout", "-q", "--", "reviews")
        self.assertIn("1 rounds and 1 findings", self.review("verify", code=1))
        self.review("restore")
        self.assertEqual(self.statuses(), {"real": "proven"})
        self.commit()
        self.assertNotIn("has lost", self.review("verify", code=1))
        self.review("answer", "3A1", "no matter")
        self.commit()
        self.review("verify")

    def test_the_latest_round_stays_the_latest_when_an_older_one_comes_back(self):
        self.round(finding("old", "exit 10"))
        first = self.record()
        self.tick()
        self.reviewers(CAREFUL, SLEEPY)
        self.review("run", code=1)
        latest = self.record()["rounds"][-1]["id"]
        for keep in ([0], [1], []):  # Whichever of them goes missing, the one that failed is the last.
            with self.subTest(keep=keep):
                now = self.record()
                self.write("reviews/feature-ports.json", json.dumps({**now, "rounds": [now["rounds"][n] for n in keep]}))
                self.review("restore")
                self.assertEqual([item["id"] for item in self.record()["rounds"]], [first["rounds"][0]["id"], latest])

    def test_a_round_brings_back_what_it_said_about_earlier_findings(self):
        flag = self.root.parent / "flag"
        self.round(finding("comes and goes", f"[ -e '{flag}' ] && exit 10; exit 0"))
        self.assertEqual(self.statuses(), {"comes and goes": "disproved"})
        self.commit()
        self.tick()
        flag.touch()
        self.round()
        self.assertEqual(self.statuses(), {"comes and goes": "proven"})
        self.git("checkout", "-q", "--", "reviews")
        self.review("restore")
        self.assertEqual(self.statuses(), {"comes and goes": "proven"})

    def test_a_record_from_before_rounds_had_an_id_is_treated_alike(self):
        self.round(finding("SECRET", None), finding("other", None))
        path, kept = self.root / "reviews/feature-ports.json", self.root / ".git/review-kept/feature-ports.json"
        old = self.record()
        for item in (*old["rounds"], *old["findings"]):
            for key in ("id", "at") if "reviewers" in item else ("round",):
                del item[key]
        kept.write_text(json.dumps(old))
        path.write_text(json.dumps(old).replace("SECRET", "removed"))
        self.round()
        self.assertEqual(set(self.statuses()), {"removed", "other"})
        path.write_text(json.dumps({**self.record(), "findings": self.record()["findings"][1:]}))
        self.review("restore")
        self.assertEqual(set(self.statuses()), {"removed", "other"})

    def test_a_finding_of_another_round_does_not_stand_in_for_a_lost_one(self):
        self.round(finding("ours", None))
        ours = self.record()
        theirs = json.loads(json.dumps(ours).replace("ours", "theirs").replace(ours["rounds"][0]["id"], "another"))
        self.write("reviews/feature-ports.json", json.dumps({"rounds": ours["rounds"] + theirs["rounds"], "findings": theirs["findings"]}))
        self.commit()
        self.assertIn("0 rounds and 1 findings", self.review("verify", code=1))
        self.review("restore")
        self.assertEqual(set(self.statuses()), {"ours", "theirs"})
        self.review("restore")
        self.assertEqual(len(self.record()["findings"]), 2)

    def test_an_answer_that_a_lost_round_withdrew_stays_withdrawn(self):
        self.round(finding("real", "exit 10"))
        self.review("answer", "1A1", "fine for this content")
        self.commit()
        self.review("verify")
        self.write("more.py", "MORE = 1\n")
        self.commit()
        self.tick()
        self.round()
        self.git("checkout", "-q", "--", "reviews")
        self.review("restore")
        self.commit()
        self.assertIn("1A1 is proven and has no answer", self.review("verify", code=1))

    def test_the_order_of_rounds_does_not_hang_on_the_clock(self):
        self.round()
        self.tick()
        self.reviewers(CAREFUL, SLEEPY)
        self.review("run", code=1)
        path, kept = self.root / "reviews/feature-ports.json", self.root / ".git/review-kept/feature-ports.json"
        whole = self.record()
        order = [item["id"] for item in whole["rounds"]]
        for times in ((2000, 1000), (1000, 1000), (None, None)):
            for keep in ([0], [1], []):
                with self.subTest(times=times, keep=keep):
                    rounds = [{key: value for key, value in item.items() if key != "at"} for item in whole["rounds"]]
                    for item, at in zip(rounds, times, strict=True):
                        item.update({"at": at} if at else {})
                    kept.write_text(json.dumps({**whole, "rounds": rounds}))
                    path.write_text(json.dumps({**whole, "rounds": [rounds[n] for n in keep]}))
                    self.review("restore")
                    self.assertEqual([item["id"] for item in self.record()["rounds"]], order)

    def test_a_finding_that_does_not_name_its_round_comes_back_once(self):
        self.round()
        self.tick()
        self.round(finding("hunch", None))
        path, kept = self.root / "reviews/feature-ports.json", self.root / ".git/review-kept/feature-ports.json"
        old = self.record()
        for item in old["findings"]:
            del item["round"]
        kept.write_text(json.dumps(old))
        path.write_text(json.dumps({**old, "rounds": old["rounds"][1:]}))
        self.review("restore")
        self.assertEqual([item["id"] for item in self.record()["findings"]], ["2A1"])

    def apart(self, *ours, then):
        """A round that only this clone knows, and then one of another clone that does not know of it."""
        kept, aside = self.root / ".git/review-kept", self.root.parent / "ours"
        self.round(*ours)
        kept.rename(aside)
        shutil.rmtree(self.root / "reviews")
        self.tick()
        then()
        self.commit()
        shutil.rmtree(kept)
        aside.rename(kept)
        self.assertIn("has lost", self.review("verify", code=1))
        self.review("restore")
        self.commit()

    def test_a_verdict_on_other_content_does_not_close_a_finding(self):
        def then():
            self.write("broken.txt", "x\n")
            self.commit()
            self.round()

        self.apart(finding("real", "[ -e broken.txt ] && exit 10; exit 0"), then=then)
        self.assertIn("real", self.review("verify", code=1))
        self.round()
        self.assertEqual(self.statuses(), {"real": "proven"})

    def test_a_failed_round_of_another_clone_is_not_hidden(self):
        def then():
            self.reviewers(CAREFUL, SLEEPY)
            self.review("run", code=1)
            record = self.record()
            record["rounds"][0]["at"] = 1  # The clock of that clone is behind.
            self.write("reviews/feature-ports.json", json.dumps(record))

        self.apart(then=then)
        self.assertIn("missed the planted defect", self.review("verify", code=1))

    def brought_back(self, kept, record):
        """What `restore` makes of a record, when this clone has written down another one."""
        for path, (rounds, findings) in ((".git/review-kept/feature-ports.json", kept), ("reviews/feature-ports.json", record)):
            self.write(path, json.dumps({"rounds": rounds, "findings": findings}))
        self.review("restore")
        return self.record()

    @staticmethod
    def a_round(name, change="this", text="text"):
        planted = {"file": "ports.py", "line": 1, "tests_tried": 1, "tests_noticed": 0}
        found = {"title": text, "file": "ports.py", "line": 1, "why": text}
        reviewers = [{"name": one, "awake": True, "planted": planted, "found": found, "tried": [text, "b", "c"], "failed": 0} for one in "AB"]
        return {"id": name, "at": 1, "change": change, "base": "b", "reviewers": reviewers}

    @staticmethod
    def a_finding(title, status="proven", **more):
        return {"id": "1A1", "title": title, "file": "ports.py", "line": 3, "why": title, "proof": f"# {title}\nexit 10", "status": status, **more}

    def test_text_taken_out_of_a_round_stays_out_when_another_round_comes_back(self):
        first, second = self.a_round("first"), self.a_round("second", text="SECRET")
        record = self.brought_back(([first, second], []), ([self.a_round("second", text="removed")], []))
        self.assertEqual([item["id"] for item in record["rounds"]], ["first", "second"])
        self.assertNotIn("SECRET", json.dumps(record))

    def test_findings_of_two_clones_at_one_place_are_two(self):
        for ours, theirs in (("proven", "fixed"), ("fixed", "proven"), ("proven", "proven")):
            for last in ("ours", "theirs"):  # Whichever of them comes last.
                with self.subTest(ours=ours, theirs=theirs, last=last):
                    rounds = {name: self.a_round(name) for name in ("ours", "theirs")}
                    rounds[last]["at"] = 2
                    record = self.brought_back(
                        ([rounds["ours"]], [self.a_finding("ours", ours)]), ([rounds["theirs"]], [self.a_finding("theirs", theirs)])
                    )
                    self.assertEqual([item["id"] for item in record["rounds"]][-1], last)
                    self.assertEqual(self.statuses(), {"ours": ours, "theirs": theirs})

    def test_rounds_of_another_clone_stay_wherever_they_stand(self):
        names = ("theirs", "shared", "ours", "last")
        theirs, shared, ours, last = (self.a_round(name) for name in names)
        for record in ([theirs, shared], [shared, theirs], [theirs, shared, last], [shared, theirs, last]):
            with self.subTest(record=[item["id"] for item in record]):
                kept = [shared, ours, last] if last in record else [shared, ours]
                back = [item["id"] for item in self.brought_back((kept, []), (record, []))["rounds"]]
                self.assertEqual(sorted(back), sorted({item["id"] for item in kept + record}))
                self.assertLess(back.index("shared"), back.index("ours"))

    def test_what_was_closed_on_other_content_is_open_again(self):
        now, before = self.a_round("now"), self.a_round("before", "other")
        now["at"] = 2
        for status in ("fixed", "disproved"):
            old = ([before], [self.a_finding("old", status, round="before")])
            new = ([now], [self.a_finding("new", status, round="now")])
            for kept, record in ((old, new), (new, old)):
                with self.subTest(status=status, kept=kept[1][0]["title"]):
                    self.brought_back(kept, record)
                    self.assertEqual(self.statuses(), {"old": "unproven", "new": status})

    def test_work_is_shown_in_words(self):
        for tried in ([None, None, {}], ["a", "b", " "], "abc"):
            with self.subTest(tried=tried):
                self.review("start")
                self.answer("A", tried=tried)
                self.answer("B")
                self.review("finish", code=1)
                (self.root / ".git/review-state.json").unlink(missing_ok=True)

    def test_an_answer_of_another_shape_is_kept_for_correction(self):
        self.review("start")
        self.answer("B")
        path = Path(self.state()["reviewers"][0]["place"]) / "answer.json"
        real = finding("real", "exit 10")
        for wrong in ([real], {"tried": ["a", "b", "c"], "issues": [real]}, {"tried": ["a", "b", "c"], "findings": {"1": real}}, None):
            with self.subTest(wrong=wrong):
                path.write_text(json.dumps(wrong))
                self.assertIn("as the task shows it", self.review("finish", code=1))
                self.assertTrue(path.is_file())
        path.write_text("[" * 100_000)
        self.assertNotIn("Traceback", self.review("finish", code=1))

    def test_an_unproven_finding_let_through_needs_a_decision(self):
        self.round(finding("a hunch", None))
        self.review("answer", "1A1", "no matter")
        self.commit()
        self.review("verify")
        self.assertIn("Findings let through: 1A1 (unproven)", self.review("report", "--gate", code=3))

    def test_a_path_taken_out_of_a_record_stays_out(self):
        self.round({**finding("x", None), "file": "/srv/SECRET/code/a.py"})
        path = self.root / "reviews/feature-ports.json"
        path.write_text(path.read_text().replace("/srv/SECRET/code/", ""))
        self.round()
        self.assertNotIn("SECRET", path.read_text())
        self.assertEqual(len(self.record()["findings"]), 1)

    def test_a_finding_whose_proof_broke_is_kept_even_beside_the_planted_defect(self):
        self.review("start")
        line = self.state()["reviewers"][0]["planted"]["line"]
        self.answer("A", {**finding("broken", "exit 3"), "file": "ports.py", "line": line}, planted=False)
        self.answer("B")
        self.assertNotIn("reviewer A missed", self.review("finish", code=1))
        self.assertEqual(self.statuses(), {"broken": "unproven"})

    def test_a_net_over_every_line_is_not_a_review(self):
        self.assertNotIn("reviewer A missed", self.round(*(finding(str(n), "exit 0") for n in range(7))))
        self.assertIn("listed more than 8", self.round(*(finding(str(n), "exit 0") for n in range(8))))

    def test_planting_leaves_line_ends_alone(self):
        (self.root / "ports.py").write_bytes(AFTER.replace("\n", "\r\n").encode())
        self.git("config", "core.autocrlf", "false")
        self.commit()
        self.review("start")
        for reviewer in self.state()["reviewers"]:
            text = (Path(reviewer["place"]) / "code/ports.py").read_bytes()
            self.assertEqual(sum(a != b for a, b in zip(text.split(b"\n"), AFTER.replace("\n", "\r\n").encode().split(b"\n"), strict=True)), 1)

    # What the fourth one found.

    def test_what_git_exports_to_an_alias_does_not_reach_the_copies(self):
        self.git("switch", "-q", "main")
        repository, self.root = self.root, self.root.parent / "tree"
        subprocess.run(["git", "worktree", "add", "-q", str(self.root), "feature/ports"], cwd=repository, env=self.env, check=True)
        before = self.git("rev-parse", "HEAD")
        self.env |= {"GIT_AUTHOR_NAME": "someone", "GIT_COMMITTER_EMAIL": "someone@example.com"}
        self.git("config", "alias.attack", f"!'{sys.executable}' '{SCRIPTS / 'review.py'}' start --base main")
        self.git("attack")
        self.assertEqual(self.git("rev-parse", "HEAD"), before)
        state = json.loads((repository / ".git/worktrees/tree/review-state.json").read_text())
        for reviewer in state["reviewers"]:
            code = Path(reviewer["place"]) / "code"
            log = subprocess.run(["git", "-C", str(code), "log", "--format=%an %ae %cn %ce"], env=self.env, capture_output=True, text=True).stdout
            self.assertEqual(set(log.splitlines()), {"review review@example.com review review@example.com"})

    def test_text_taken_out_of_a_record_stays_out(self):
        self.round({**finding("SECRET", None), "why": "SECRET"}, tried=("SECRET", "b", "c"))
        path = self.root / "reviews/feature-ports.json"
        path.write_text(path.read_text().replace("SECRET", "removed"))
        self.round()
        self.assertNotIn("SECRET", path.read_text())
        self.assertEqual((len(self.record()["rounds"]), self.statuses()), (2, {"removed": "unproven"}))

        # A finding that is gone altogether is another matter.
        path.write_text(json.dumps({**self.record(), "findings": []}))
        self.assertIn("are back", self.round())
        self.assertEqual(self.statuses(), {"removed": "unproven"})

    def test_what_was_taken_for_a_planted_defect_stays_in_the_report(self):
        self.review("start")
        self.answer("A", {**finding("SWALLOWED", None), "file": "ports.py", "line": self.state()["reviewers"][0]["planted"]["line"] + 2}, planted=False)
        self.answer("B")
        self.review("finish")
        self.assertIn("planted for 1A: SWALLOWED", self.round())

    def test_findings_of_many_clones_all_keep_an_id_of_their_own(self):
        self.round(finding("one", None))
        base = self.record()
        for title in ("two", "three"):
            other = json.loads(json.dumps(base).replace('"one"', f'"{title}"').replace(base["rounds"][0]["id"], title))
            self.write("reviews/feature-ports.json", json.dumps(other))
            self.round()
        self.assertEqual(set(self.statuses()), {"one", "two", "three"})
        self.assertEqual(len({f["id"] for f in self.record()["findings"]}), 3)

    def test_a_round_is_finished_on_its_own_branch(self):
        self.review("start")
        self.git("switch", "-q", "main")
        self.assertIn("check out feature/ports", self.review("finish", code=1))
        self.assertFalse((self.root / "reviews").exists())

    # What the second one found.

    def test_a_proof_that_came_with_the_branch_is_not_run_unasked(self):
        mark = self.root.parent / "ran"
        planted = {"file": "f", "line": 1, "tests_tried": 1, "tests_noticed": 0}
        reviewers = [{"name": name, "awake": True, "planted": planted, "tried": []} for name in "AB"]
        brought = {"id": "1A1", **finding("brought along", f"touch '{mark}'; exit 0"), "status": "fixed"}
        record = json.dumps({"rounds": [{"change": "x", "base": "", "reviewers": reviewers}], "findings": [brought]})
        self.write("reviews/feature-ports.json", record)
        self.commit()
        self.assertIn("read them", self.review("start", code=1))
        self.assertFalse((self.root / ".git/review-state.json").exists())
        self.git("rm", "-q", "reviews/feature-ports.json")
        self.commit()
        self.review("start")
        self.write("reviews/feature-ports.json", record)
        self.assertIn("were not there", self.review("finish", code=1))
        self.assertFalse(mark.exists())
        (self.root / ".git/review-state.json").unlink()
        self.review("start", "--trust-record")
        self.review("finish", code=1)
        self.assertTrue(mark.exists())

    def test_a_round_that_was_deleted_comes_back(self):
        self.round(finding("real", "exit 10"))
        (self.root / "reviews/feature-ports.json").unlink()
        self.assertIn("are back", self.round())
        self.assertEqual((len(self.record()["rounds"]), self.statuses()), (2, {"real": "proven"}))

    def test_only_one_round_at_a_time_and_none_left_by_a_failed_start(self):
        self.git("config", "review.test", "sleep 1")
        command = [sys.executable, SCRIPTS / "review.py", "start", "--base", "main"]
        both = [subprocess.Popen(command, cwd=self.root, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(2)]
        self.assertEqual(sorted(process.wait() for process in both), [0, 1])
        self.assertIn("reviewers", self.state())
        (self.root / ".git/review-state.json").write_text('{"base": "HEAD"}')
        self.assertIn("has not finished", self.review("finish", code=1))
        (self.root / ".git/review-state.json").unlink()
        self.git("config", "review.test", "false")
        self.review("start", code=1)
        self.assertFalse((self.root / ".git/review-state.json").exists())

    def test_a_command_that_failed_is_not_mistaken_for_a_reviewer_that_slept(self):
        self.reviewers(CAREFUL, "raise SystemExit('login expired')")
        output = self.review("run", code=1)
        self.assertIn("login expired", output)
        self.assertIn("reviewer B missed the planted defect, showed no work or listed more than 8 findings (its command ended with 1)", output)

    def test_nothing_about_the_files_points_at_the_planted_one(self):
        self.review("start")
        for reviewer in self.state()["reviewers"]:
            code = Path(reviewer["place"]) / "code"
            self.assertEqual({path.stat().st_mtime for path in code.rglob("*") if path.is_file()}, {0})
            self.assertEqual([path.name for path in code.parent.iterdir() if path.name not in ("code", "TASK.md")], [])

    def test_the_required_check_waits_for_every_job_and_the_review_job_verifies(self):
        path = SCRIPTS.parent / ".github/workflows/ci.yml"
        if not path.is_file():
            self.skipTest("only the scripts are here")
        text = path.read_text()
        jobs = re.findall(r"^  (\w+):$", text[text.index("\njobs:") :], re.M)
        needs = re.search(r"^    needs: \[(.*)\]$", text, re.M).group(1).split(", ")
        self.assertEqual(sorted([*needs, "gate"]), sorted(jobs))
        job = text[text.index("\n  review:") : text.index("\n  gate:")]
        self.assertRegex(job, r'\n          python3 "\$RUNNER_TEMP/review.py" verify --base "\$BASE"\n')
        self.assertIn('git show "$BASE:scripts/review.py"', job)

        commands = "".join(line[10:] + "\n" for line in job[job.index("run: |\n") + 7 :].split("\n\n")[0].splitlines())

        # Not with a script that came with the change, even when all is in order.
        self.write("scripts/review.py", (SCRIPTS / "review.py").read_text())
        self.commit()
        self.round()
        self.commit()
        env = {**self.env, "BASE": "main", "GITHUB_REF": "refs/pull/1/merge", "RUNNER_TEMP": str(self.root.parent)}
        self.assertNotEqual(subprocess.run(["bash", "-ec", commands], cwd=self.root, env=env, capture_output=True).returncode, 0)
        self.git("reset", "-q", "--hard", "HEAD~2")
        shutil.rmtree(self.root / ".git/review-kept")

        # The job's own commands, on a change nobody reviewed: only what is on main gets by.
        self.git("switch", "-q", "main")
        self.write("scripts/review.py", (SCRIPTS / "review.py").read_text())
        self.commit()
        self.git("update-ref", "refs/remotes/origin/main", "main")
        self.git("switch", "-q", "feature/ports")
        self.git("rebase", "-q", "main")
        for ref, base, passes in (("refs/pull/1/merge", "main", False), ("refs/heads/feature/ports", "", False), ("refs/heads/main", "", True)):
            with self.subTest(ref=ref):
                env = {**self.env, "BASE": base, "GITHUB_REF": ref, "RUNNER_TEMP": str(self.root.parent)}
                done = subprocess.run(["bash", "-ec", commands], cwd=self.root, env=env, capture_output=True, text=True)
                self.assertEqual(done.returncode == 0, passes, done.stdout + done.stderr)
        self.round()
        self.commit()
        for base in ("main", ""):
            env = {**self.env, "BASE": base, "GITHUB_REF": "refs/heads/feature/ports", "RUNNER_TEMP": str(self.root.parent)}
            subprocess.run(["bash", "-ec", commands], cwd=self.root, env=env, check=True, capture_output=True)

    def merge(self, *args):
        """Runs merge.sh against a stand-in for `gh`, and says whether it asked GitHub to merge."""
        tools, home = self.root.parent / "bin", self.root.parent / "origin.git"
        if not home.exists():
            tools.mkdir()
            (tools / "gh").write_text(f"""#!/usr/bin/env bash
case "$*" in
*"-X PUT"*) echo "$*" >'{self.root.parent}/merged'; [ -z "$CUT_OFF" ] || git remote set-url origin /nowhere; git rev-parse origin/main ;;
*head.sha*) git rev-parse HEAD ;;
*) echo "title (#9)" ;;
esac
""")
            (tools / "gh").chmod(0o755)
            self.git("clone", "-q", "--bare", ".", str(home))
            self.git("remote", "add", "origin", str(home))
        self.git("push", "-qf", "origin", "main", "HEAD:refs/heads/change")
        self.git("fetch", "-q", "origin")
        merged = self.root.parent / "merged"
        merged.unlink(missing_ok=True)
        done = subprocess.run(["bash", "scripts/merge.sh", "9", *args], cwd=self.root, env={**self.env, "PATH": f"{tools}:{self.env['PATH']}"}, capture_output=True, text=True)
        self.assertEqual(done.returncode == 0, merged.exists(), done.stderr)
        if merged.exists():  # What is merged is what was checked, even if someone pushes in between.
            self.assertIn(f"sha={self.git('rev-parse', 'HEAD').strip()}", merged.read_text())
            self.assertIn("Time-Zone: Etc/UTC", merged.read_text())
            if not self.env.get("CUT_OFF"):
                zone = self.git("show", "-s", "--date=format:%z", "--format=%ad%cd", "origin/main").strip()
                self.assertEqual("carries a time zone" in done.stderr, zone != "+0000+0000", done.stderr)
        return merged.exists()

    def test_merging_stops_for_what_was_not_reviewed_and_for_what_needs_a_decision(self):
        self.env["TZ"] = "Asia/Tokyo"  # A merge that worked is no failure, whatever its time zone.
        self.git("switch", "-q", "main")
        self.write("scripts/merge.sh", (SCRIPTS / "merge.sh").read_text())
        self.commit()
        self.git("switch", "-q", "-C", "feature/ports")
        self.write("scripts/review.py", (SCRIPTS / "review.py").read_text())
        self.commit()
        self.round()
        self.commit()
        self.assertFalse(self.merge("--decided"))  # Only the script on main can say that all is in order.
        self.git("switch", "-q", "main")
        shutil.rmtree(self.root / ".git/review-kept")
        self.write("scripts/review.py", (SCRIPTS / "review.py").read_text())
        self.commit()
        self.git("switch", "-q", "-C", "feature/ports")
        self.write("ports.py", AFTER)
        self.commit()
        self.assertFalse(self.merge())
        self.assertFalse(self.merge("--decided"))
        self.round()
        self.commit()
        self.assertTrue(self.merge())
        self.round(finding("let through", "exit 10"))
        self.review("answer", "2A1", "no matter")
        self.commit()
        self.assertFalse(self.merge())
        self.assertFalse(self.merge("--typo"))
        self.assertTrue(self.merge("--decided"))

        # `--decided` speaks about what the report says, and not for a report that failed.
        self.git("switch", "-q", "main")
        self.write("scripts/review.py", "import sys\nsys.exit('report' in sys.argv)\n")
        self.commit()
        self.git("switch", "-q", "feature/ports")
        self.assertFalse(self.merge("--decided"))
        self.git("switch", "-q", "main")
        self.git("reset", "-q", "--hard", "HEAD~1")

        # A record of something else, which by itself asks for no decision.
        self.git("switch", "-q", "-C", "stale", "main")
        self.write("ports.py", AFTER)
        self.commit()
        self.round()
        self.write("ports.py", AFTER + "\n")
        self.commit()
        self.review("report", "--gate")
        self.assertFalse(self.merge())
        self.assertFalse(self.merge("--decided"))

        # Nor does a script that finds everything in order get a change through, if it came with the change.
        self.write("scripts/review.py", "raise SystemExit(0)\n")
        self.commit()
        self.assertFalse(self.merge("--decided"))

        # What fails once it is merged is no failure to merge.
        self.git("switch", "-q", "feature/ports")
        self.env["CUT_OFF"] = "1"
        self.assertTrue(self.merge("--decided"))


if __name__ == "__main__":
    unittest.main()
