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
"pr create") for word; do printf '%s\\n' "$word"; done >"$HELD/draft.txt" ;;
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

    def taken(self):
        return self.git("ls-remote", "origin", "refs/heads/ticket/*").stdout.split()[1::2]

    def test_the_words_go_everywhere(self):
        done = self.take("7")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.taken(), ["refs/heads/ticket/7"])
        self.assertEqual(self.git("branch", "--show-current").stdout, "ticket/7\n")
        self.assertEqual(self.git("log", "-1", "--format=%B").stdout.strip(), f"Take ticket 7\n\n{WORDS}")
        self.assertEqual(self.git("diff", "--name-only", "origin/main").stdout, "")
        draft = (self.held / "draft.txt").read_text()
        for wanted in ("--draft", "--base\nmain\n", "--head\nticket/7\n", "Closes #7", "**Files**: `a.rs`,\n`b.rs`\n\n", WORDS):
            self.assertIn(wanted, draft)
        self.assertNotIn("**Done when**", draft)
        for wanted in (WORDS, TICKET["body"]):
            self.assertIn(wanted, done.stdout)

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
        self.assertNotEqual(self.take("seven").returncode, 0)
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

    def test_nothing_stays_if_somebody_was_faster(self):
        hook = self.held / "remote/hooks/update"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        self.git("switch", "-q", "--detach")
        done = self.take("7")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("faster", done.stderr)
        self.assertEqual(self.git("branch", "--format=%(refname:short)", "--list", "ticket/*").stdout, "")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout, self.git("rev-parse", "main").stdout)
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
