"""Tickets are taken in a small repository, with a remote beside it and a `gh` that is a script."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORDS = "Mend the cause.\n\nGo on until it is fast."
AGENTS = f"# AGENTS.md\n\n## Changes\n\n- One.\n\n## How good is good enough\n\n{WORDS}\n\n## Workflows\n\n- Two.\n"
TICKET = {
    "title": "Make it fast",
    "state": "OPEN",
    "labels": [{"name": "ready"}],
    "body": "It is slow.\n\n**Files**: `a.rs`,\n`b.rs`\n\n**Done when** it is fast.",
}
# Knows one ticket, and writes down what it is asked to open.
GH = """#!/bin/sh
case "$1 $2" in
"issue view") cat "$HELD/ticket.json" ;;
"pr create")
    for word; do printf '%s\\n' "$word"; done >"$HELD/draft.txt"
    [ ! -e "$HELD/stop" ] || kill -TERM "$PPID"
    [ ! -e "$HELD/no-draft" ] || exit 1
    ;;
*) exit 9 ;;
esac
"""


class Take(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.held = Path(directory.name)
        self.root = self.held / "clone"
        tools = self.held / "tools"
        tools.mkdir()
        for name, text in {"gh": GH, "gitleaks": "#!/bin/sh\n"}.items():
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env |= {"TZ": "UTC", "HELD": str(self.held), "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}
        self.ticket()
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", self.held / "remote"], env=self.env, check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", self.root], env=self.env, check=True)
        for name in ("take.sh", "leak_gate.py", "leak-allow.txt", "hooks"):
            source, target = ROOT / "scripts" / name, self.root / "scripts" / name
            target.parent.mkdir(exist_ok=True)
            (shutil.copytree if source.is_dir() else shutil.copy)(source, target)
        (self.root / "AGENTS.md").write_text(AGENTS)
        (self.root / ".git/info/leak-words").write_text("zanzibar\n")
        self.git("config", "user.name", "The Clash Authors")
        self.git("config", "user.email", "TokenPLS@users.noreply.github.com")
        self.git("config", "core.hooksPath", "scripts/hooks")
        self.git("remote", "add", "origin", str(self.held / "remote"))
        self.git("add", ".")
        self.git("commit", "-q", "-m", "Begin")
        self.git("push", "-q", "origin", "main")

    def git(self, *words, check=True):
        return subprocess.run(["git", *words], cwd=self.root, env=self.env, check=check, capture_output=True, text=True)

    def take(self, *words):
        return subprocess.run(["scripts/take.sh", *words], cwd=self.root, env=self.env, capture_output=True, text=True)

    def ticket(self, **other):
        (self.held / "ticket.json").write_text(json.dumps(TICKET | other))

    def main_moves(self, **files):
        """Somebody else brings a commit into main, which this clone does not know of yet."""
        other = self.held / "other"
        subprocess.run(["git", "clone", "-q", self.held / "remote", other], env=self.env, check=True)
        for name, text in files.items():
            (other / name.replace("_", ".")).write_text(text)
        who = ["-c", "user.name=The Clash Authors", "-c", "user.email=TokenPLS@users.noreply.github.com"]
        subprocess.run(["git", "add", "."], cwd=other, env=self.env, check=True)
        subprocess.run(["git", *who, "commit", "-q", "-m", "Go on"], cwd=other, env=self.env, check=True)
        subprocess.run(["git", "push", "-q", "origin", "main"], cwd=other, env=self.env, check=True)

    def taken(self):
        return self.git("ls-remote", "origin", "refs/heads/ticket/*").stdout.split()[1::2]

    def at_the_last_moment(self, script):
        """Does something between the look at the remote and the push, where git tells of the new branch."""
        hook = self.root / "scripts/hooks/post-checkout"
        hook.write_text(f'#!/bin/sh\nrm "$0"\nunset $(git rev-parse --local-env-vars)\n{script}\n')
        hook.chmod(0o755)

    def assert_nothing_stays(self, branch="main", taken=()):
        self.assertEqual(self.taken(), list(taken))
        self.assertEqual(self.git("branch", "--show-current").stdout.strip(), branch)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, self.git("rev-parse", "main").stdout)
        self.assertEqual(self.git("branch", "--list", "ticket/*").stdout, "")

    def let_go(self):
        """Makes ticket 7 free again."""
        self.git("switch", "-q", "main")
        self.git("branch", "-q", "-D", "ticket/7")
        self.git("push", "-q", "origin", "--delete", "ticket/7")

    def test_the_words_go_everywhere(self):
        done = self.take("7")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.taken(), ["refs/heads/ticket/7"])
        self.assertEqual(self.git("branch", "--show-current").stdout, "ticket/7\n")
        self.assertEqual(self.git("log", "-1", "--format=%B").stdout.strip(), f"Take ticket 7\n\n{WORDS}\n\n{self.claim()}")
        self.assertEqual(self.git("diff", "--name-only", "origin/main").stdout, "")
        draft = (self.held / "draft.txt").read_text()
        for wanted in ("--draft", "--base\nmain\n", "--head\nticket/7\n", "--title\nMake it fast\n", "Closes #7", "**Files**: `a.rs`,\n`b.rs`\n\n", WORDS):
            self.assertIn(wanted, draft)
        self.assertNotIn("**Done when**", draft)
        for wanted in (WORDS, TICKET["body"]):
            self.assertIn(wanted, done.stdout)

    def claim(self):
        last = self.git("log", "-1", "--format=%B").stdout.strip().splitlines()[-1]
        self.assertRegex(last, r"^Claim: [0-9a-f]{16}$")
        return last

    def test_another_base(self):
        self.git("switch", "-q", "-c", "below")
        self.git("commit", "-q", "--allow-empty", "-m", "Below")
        self.git("push", "-q", "origin", "below")
        self.git("switch", "-q", "main")
        self.assertEqual(self.take("7", "below").returncode, 0)
        self.assertEqual(self.git("log", "-1", "--format=%s", "HEAD~").stdout, "Below\n")
        self.assertIn("--base\nbelow\n", (self.held / "draft.txt").read_text())

    def test_what_is_not_ready_is_left_alone(self):
        for other in ({"labels": [{"name": "waiting"}]}, {"state": "CLOSED"}):
            self.ticket(**other)
            self.assertNotEqual(self.take("7").returncode, 0, other)
        self.ticket()
        for number in ("seven", "07", "0", "7x", ""):
            self.assertEqual(self.take(number).returncode, 2, number)
        self.assertNotEqual(self.take().returncode, 0)
        self.assertEqual(self.taken(), [])
        self.assertFalse((self.held / "draft.txt").exists())

    def test_what_is_taken_is_left_alone(self):
        self.assertEqual(self.take("7").returncode, 0)
        before = self.git("ls-remote", "origin").stdout
        self.git("switch", "-q", "main")
        self.git("branch", "-q", "-D", "ticket/7")
        (self.held / "draft.txt").unlink()
        done = self.take("7")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("#7 is taken", done.stderr)
        self.assertEqual(self.git("ls-remote", "origin").stdout, before)
        self.assertEqual(self.git("branch", "--show-current").stdout, "main\n")
        self.assertFalse((self.held / "draft.txt").exists())

    def test_only_one_of_two_in_the_same_second_gets_it(self):
        self.env |= {"GIT_AUTHOR_DATE": "@1800000000 +0000", "GIT_COMMITTER_DATE": "@1800000000 +0000"}
        shutil.copytree(self.root, self.held / "second")
        self.at_the_last_moment('cd "$HELD/second" && scripts/take.sh 7 >/dev/null')
        done = self.take("7")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("#7 is taken", done.stderr)
        self.assertNotIn("may still be", done.stderr)
        self.assert_nothing_stays(taken=["refs/heads/ticket/7"])
        second = subprocess.run(["git", "rev-parse", "ticket/7"], cwd=self.held / "second", env=self.env, capture_output=True, text=True)
        self.assertEqual(self.git("ls-remote", "origin", "refs/heads/ticket/7").stdout.split()[0], second.stdout.strip())

    def test_a_branch_with_a_suffix_is_taken_as_well(self):
        for name, is_taken in {"ticket/7-tests": True, "ticket/7-a/b": True, "ticket/7_b": True, "ticket/79": False, "ticket/79-tests": False, "ticket/17": False}.items():
            with self.subTest(name):
                self.git("--git-dir", str(self.held / "remote"), "branch", name, "main")
                done = self.take("7")
                if is_taken:
                    self.assertIn("#7 is taken", done.stderr)
                    self.assert_nothing_stays(taken=[f"refs/heads/{name}"])
                    self.assertFalse((self.held / "draft.txt").exists())
                else:
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.let_go()
                self.git("--git-dir", str(self.held / "remote"), "branch", "-q", "-D", name)

    def test_a_branch_without_commits_is_taken_as_well(self):
        self.git("--git-dir", str(self.held / "remote"), "branch", "ticket/7", "main")
        before = self.git("ls-remote", "origin").stdout
        self.assertIn("#7 is taken", self.take("7").stderr)
        self.assertEqual(self.git("ls-remote", "origin").stdout, before)

    def test_unfinished_work_is_left_alone(self):
        for is_staged in (False, True):
            (self.root / "AGENTS.md").write_text(AGENTS + "More.\n")
            if is_staged:
                self.git("add", "AGENTS.md")
            before = self.git("status", "--porcelain").stdout
            done = self.take("7")
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("commit", done.stderr)
            self.assertEqual(self.git("status", "--porcelain").stdout, before)
        self.assertEqual(self.taken(), [])

    def test_a_branch_of_that_name_here_is_left_alone(self):
        self.git("branch", "ticket/7")
        self.assertNotEqual(self.take("7").returncode, 0)
        self.assertEqual(self.taken(), [])

    def test_a_ticket_without_its_draft_is_given_back(self):
        for why in ("no-draft", "stop"):
            with self.subTest(why):
                (self.held / why).touch()
                self.assertNotEqual(self.take("7").returncode, 0)
                self.assert_nothing_stays()
                (self.held / why).unlink()
                self.assertEqual(self.take("7").returncode, 0)
                self.let_go()

    def test_a_push_that_came_through_and_failed_is_given_back(self):
        # It arrives while the hook still looks at it, so the push itself finds the branch there.
        self.at_the_last_moment("""echo 'git push -q --no-verify origin HEAD:refs/heads/ticket/7' >>"$HELD/tools/gitleaks\"""")
        done = self.take("7")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("#7 could not be pushed", done.stderr)
        self.assert_nothing_stays()

    def test_it_says_if_the_ticket_cannot_be_given_back(self):
        for gone in ("--push origin", "origin"):
            with self.subTest(gone):
                self.git("config", "remote.origin.pushurl", str(self.held / "remote"))
                self.at_the_last_moment(
                    "git push -q --no-verify origin HEAD:refs/heads/ticket/7\n"
                    f'git remote set-url --push origin "$HELD/nowhere"; git remote set-url {gone} "$HELD/nowhere"'
                )
                done = self.take("7")
                self.assertNotEqual(done.returncode, 0)
                self.assertNotIn("is taken", done.stderr)
                self.assertIn("ticket/7 may still be on the remote", done.stderr)
                self.git("config", "remote.origin.pushurl", str(self.held / "remote"))
                self.git("config", "remote.origin.url", str(self.held / "remote"))
                self.git("push", "-q", "origin", "--delete", "ticket/7")

    def test_a_file_in_the_way_is_found_before_anything_is_claimed(self):
        self.main_moves(notes_txt="Theirs.\n")
        (self.root / "notes.txt").write_text("Mine.\n")
        done = self.take("7")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("notes.txt", done.stderr)
        self.assert_nothing_stays()
        self.assertFalse((self.held / "draft.txt").exists())
        self.assertEqual((self.root / "notes.txt").read_text(), "Mine.\n")

    def test_the_draft_names_all_files(self):
        """As the tickets are written, and as they may be."""
        for files, rest in (
            ("**Files**: `a.rs`, `b.rs`", ""),
            ("**Files**: `a.rs` and its tests,\nand `b.rs`. The rest is not part of this.", "\n\n**Waits for** #1, which changes `c.rs`."),
            ("**Files**: a folder of its own, `a/`, and `b.rs`", "\n\n**Base**: `main`\n\n\n---\n_Signed_"),
            ("**Files**: `{a,b}/`", "\n\n\n---\n_Signed_"),
            ("**Files**: `a.rs`, `b.rs`", "\n\n## Differences\n\n- `c.rs`"),
            ("**Files**: `a.rs`, `b.rs`", "\n# Differences\n\n- `c.rs`"),
            ("**Files**:\n- `a.rs`\n- `b.rs`", "\n\n**Done when**\n- `c.rs` is fast"),
            ("**Files**: `a.rs`, and\n**for the tests** `b.rs`", "\n\n**Done when** it is fast."),
            ("**Files**\n\n- `a.rs`\n- `b.rs`", "\n\n**Done when** it is fast."),
            ("**Files**\n\n- `a.rs`\n\n  #2 has it, too\n\n- **new**: `b.rs`", "\n\n**Done when** it is fast."),
            ("**Files**: `a.rs`\n\nAnd for the tests:\n\n* `b.rs`", "\n \n**Done when** it is fast."),
        ):
            with self.subTest(files + rest):
                self.ticket(body=f"It is slow, as `d.rs` is.\n\n{files}{rest}")
                done = self.take("7")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(f"\nCloses #7\n\n{files}\n\n## What this is held to\n\n", (self.held / "draft.txt").read_text())
                self.let_go()

    def test_a_ticket_without_files_is_refused(self):
        for body in (
            "",
            "`a.rs` is slow.\n\n**Waits for** #1, which changes `a.rs`.",
            "## Files that are slow\n\n- `a.rs`",
            "**Files**\n\n**Done when** `a.rs` is fast.",
            "**Files**: not known yet\n\n## Differences\n\n- `a.rs`",
        ):
            with self.subTest(body):
                self.ticket(body=body)
                done = self.take("7")
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("#7 names no files", done.stderr)
                self.assertIn("**Files**", done.stderr)
                self.assert_nothing_stays()
                self.assertFalse((self.held / "draft.txt").exists())

    def test_this_repository_says_what_work_is_held_to(self):
        text = (ROOT / "AGENTS.md").read_text()
        (self.root / "AGENTS.md").write_text(text + "\n")
        self.git("commit", "-q", "-a", "-m", "As it is here")
        self.git("push", "-q", "origin", "main")
        done = self.take("7")
        self.assertEqual(done.returncode, 0, done.stderr)
        words = (self.held / "draft.txt").read_text().split("## What this is held to\n\n")[1].strip()
        self.assertIn(f"\n\n{words}\n\n## ", text)

    def test_a_ticket_written_in_a_browser(self):
        self.ticket(body=TICKET["body"].replace("\n", "\r\n"))
        self.assertEqual(self.take("7").returncode, 0)
        draft = (self.held / "draft.txt").read_bytes()
        self.assertIn(b"`b.rs`\n\n", draft)
        self.assertNotIn(b"Done when", draft)

    def test_it_begins_with_what_main_is_now(self):
        self.main_moves(AGENTS_md=AGENTS.replace("fast.", "faster."))
        done = self.take("7")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.git("log", "-1", "--format=%s", "HEAD~").stdout, "Go on\n")
        self.assertIn("Go on until it is faster.", self.git("log", "-1", "--format=%B").stdout)

    def test_nothing_stays_if_the_push_is_refused(self):
        hook = self.held / "remote/hooks/update"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        self.git("switch", "-q", "--detach")
        done = self.take("7")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("could not be pushed", done.stderr)
        self.assert_nothing_stays(branch="")
        self.assertFalse((self.held / "draft.txt").exists())

    def test_nothing_goes_without_the_words(self):
        (self.root / "AGENTS.md").write_text(AGENTS.replace("How good", "How bad"))
        self.git("commit", "-q", "-a", "-m", "Lose them")
        self.git("push", "-q", "origin", "main")
        self.assertNotEqual(self.take("7").returncode, 0)
        self.assertEqual(self.taken(), [])

    def test_a_ticket_taken_by_hand_is_refused(self):
        self.git("switch", "-q", "-c", "ticket/8")
        self.git("commit", "-q", "--allow-empty", "-m", "Take ticket 8")
        done = self.git("push", "-q", "origin", "ticket/8", check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("scripts/take.sh", done.stderr)
        self.assertEqual(self.taken(), [])

    def test_the_words_of_the_ticket_below_do_not_count(self):
        self.assertEqual(self.take("7").returncode, 0)
        self.git("switch", "-q", "-c", "ticket/8")
        self.git("commit", "-q", "--allow-empty", "-m", "Take ticket 8")
        self.assertNotEqual(self.git("push", "-q", "origin", "ticket/8", check=False).returncode, 0)
        self.assertEqual(self.taken(), ["refs/heads/ticket/7"])
        self.git("push", "-q", "origin", "HEAD:refs/heads/ticket/7-tests")

    def test_the_words_are_those_of_when_it_was_taken(self):
        self.assertEqual(self.take("7").returncode, 0)
        (self.root / "AGENTS.md").write_text(AGENTS.replace("fast.", "faster."))
        self.git("commit", "-q", "-a", "-m", "Ask for more")
        self.git("push", "-q", "origin", "HEAD:refs/heads/ticket/7-tests")
        # Another ticket on top of it is held to the new ones.
        for words, is_right in ((WORDS, False), (WORDS.replace("fast.", "faster."), True)):
            self.git("switch", "-q", "--detach", "ticket/7")
            self.git("commit", "-q", "--allow-empty", "-m", "Take ticket 8", "-m", words, "-m", "Claim: 0123456789abcdef")
            done = self.git("push", "-q", "origin", "HEAD:refs/heads/ticket/8", check=False)
            self.assertEqual(done.returncode == 0, is_right, done.stderr)

    def test_other_words_are_refused(self):
        claim = "Claim: 0123456789abcdef"
        for message in (
            f"Take ticket 8\n\nMend the cause.\n\n{claim}",
            f"Take ticket 8\n\n{WORDS}\n\nOr do not.\n\n{claim}",
            f"Take ticket 8\n\n{claim}",
            f"Take ticket 88\n\n{WORDS}\n\n{claim}",
            f"Do not\n\nTake ticket 8\n\n{WORDS}\n\n{claim}",
        ):
            with self.subTest(message):
                self.git("switch", "-q", "--detach", "main")
                self.git("commit", "-q", "--allow-empty", "-m", message)
                done = self.git("push", "-q", "origin", "HEAD:refs/heads/ticket/8", check=False)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("not by hand", done.stderr)
        self.assertEqual(self.taken(), [])

    def test_a_ticket_taken_where_there_were_no_words_is_refused(self):
        self.git("switch", "-q", "-c", "ticket/8")
        (self.root / "AGENTS.md").write_text("# AGENTS.md\n")
        self.git("commit", "-q", "-a", "-m", "Lose them")
        self.git("commit", "-q", "--allow-empty", "--cleanup=verbatim", "-m", "Take ticket 8\n\n\n\nClaim: 0123456789abcdef")
        (self.root / "AGENTS.md").write_text(AGENTS)
        self.git("commit", "-q", "-a", "-m", "Find them")
        self.assertNotEqual(self.git("push", "-q", "origin", "ticket/8", check=False).returncode, 0)
        self.assertEqual(self.taken(), [])

    def test_other_pushes_go_on(self):
        self.git("switch", "-q", "-c", "feat/other")
        self.git("commit", "-q", "--allow-empty", "-m", "Other")
        self.git("push", "-q", "origin", "feat/other")
        self.assertEqual(self.take("7").returncode, 0)
        self.git("commit", "-q", "--allow-empty", "-m", "More")
        self.git("push", "-q", "origin", "ticket/7")
        self.git("push", "-q", "origin", "--delete", "ticket/7")

    def test_what_was_taken_by_hand_before_goes_on(self):
        self.git("--git-dir", str(self.held / "remote"), "branch", "ticket/9", "main")
        self.git("switch", "-q", "-c", "ticket/9")
        self.git("commit", "-q", "--allow-empty", "-m", "More")
        self.git("push", "-q", "origin", "ticket/9")


if __name__ == "__main__":
    unittest.main()
