"""Each rule is shown a sample it must stop. Samples are joined from pieces, so this file holds none whole."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().parents[1] / "leak_gate.py"
OWN = ("The Clash Authors", "TokenPLS@users.noreply.github.com")

BLOCKED = {
    "home-path": ["/Us" + "ers/alice/src", "/ho" + "me/alice/src", "C:\\Us" + "ers\\alice"],
    "private-key": ["-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"],
    "token": ["gh" + "p_" + "a1" * 18, "AK" + "IA" + "ABCDEFGHIJKLMNOP"],
    "url-credentials": ["https://alice:" + "hunter2@proxy.example.com"],
    "subscription": ["https://sub.provider.com/link?tok" + "en=abcdef123456"],
    "apple-identity": ["DEVELOPMENT_" + "TEAM = ABCDE12345", "Auth" + "Key_ABCDE12345"],
    "hidden-text": ["a" + chr(0x202E) + "b"],
    "node-link": ["tro" + "jan://password" + "@node.provider.com:443"],
    "public-address": ["server: 93.184." + "215.14", "server: 2606:4700" + "::1111"],
    "email": ["mail alice" + "@provider.com today"],
    "private-word": ["the word is Zanzibar"],
}
PASSED = [
    "listen 127.0.0.1:7890, tun 198.18.0.1/16, lan 192.168.1.1, resolver 1.1.1.1",
    "server: 203.0.113.7 or 2001:db8::7",
    "trojan://password@node.example.com:443",
    "/Users/you/clash and /home/runner/work",
    "git@github.com:a/b.git, alice@example.com, TokenPLS@users.noreply.github.com, pkg@1.2.3",
    "use std::net::Ipv4Addr; let v = a::b::c; version 1.100.1",
]


class LeakGate(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env["TZ"] = "UTC"
        self.git("init", "-q", "-b", "main")
        (self.root / ".git/info/leak-words").write_text("# comment\nzanzibar\n")
        self.commit("base.txt", "base\n")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True, capture_output=True)

    def commit(self, name, data, message="change", identity=OWN):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        self.git("add", "-f", name)
        user = ["-c", f"user.name={identity[0]}", "-c", f"user.email={identity[1]}"]
        self.git(*user, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "commit", "-qm", message)

    def gate(self, *args):
        result = subprocess.run([sys.executable, GATE, *args], cwd=self.root, env=self.env, capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    def assert_blocked(self, rule, *args):
        code, output = self.gate(*args)
        self.assertEqual(code, 1, output)
        self.assertIn(f"{rule}: ", output)
        return output

    def test_every_rule_stops_its_samples_without_printing_them(self):
        for rule, samples in BLOCKED.items():
            for sample in samples:
                with self.subTest(rule=rule):
                    self.commit("file.txt", sample + "\n")
                    output = self.assert_blocked(rule, "--range", "HEAD~1..HEAD")
                    self.assertNotIn(sample, output)
                    self.commit("file.txt", "clean\n")

    def test_ordinary_text_passes(self):
        self.commit("file.txt", "\n".join(PASSED))
        code, output = self.gate("--own", "--require-words", "--range", "HEAD")
        self.assertEqual(code, 0, output)

    def test_a_leak_removed_later_is_still_stopped(self):
        self.commit("file.txt", BLOCKED["token"][0])
        self.commit("file.txt", "clean\n")
        self.assert_blocked("token", "--range", "HEAD")

    def test_messages_names_and_identities(self):
        self.commit("a.txt", "a", message="see " + BLOCKED["home-path"][0])
        self.assert_blocked("home-path", "--range", "HEAD~1..HEAD")
        self.commit("a.txt", "b", message="x\n\nCo-Authored-By: Cla" + "ude <noreply@example.com>")
        self.assert_blocked("tool-trailer", "--range", "HEAD~1..HEAD")
        self.commit("a.txt", "c", identity=("Alice", "alice@example.com"))
        self.assert_blocked("identity", "--own", "--range", "HEAD~1..HEAD")
        self.assertEqual(self.gate("--range", "HEAD~1..HEAD")[0], 0)

    def test_our_commits_carry_no_time_zone(self):
        self.env["TZ"] = "Asia/Tokyo"
        self.commit("a.txt", "a")
        self.assert_blocked("time-zone", "--own", "--range", "HEAD~1..HEAD")

    def test_files_that_do_not_belong(self):
        cases = {"file-name": ("signing/app.p" + "8", b"x"), "binary-file": ("a.bin", b"a\0b"), "large-file": ("big.txt", b"a" * (1 << 21))}
        for rule, (name, data) in cases.items():
            with self.subTest(rule=rule):
                self.commit(name, data)
                self.assert_blocked(rule, "--range", "HEAD~1..HEAD")

    def test_a_private_word_in_a_file_name_is_not_printed(self):
        self.commit("zanzibar.txt", "x")
        output = self.assert_blocked("private-word", "--range", "HEAD~1..HEAD")
        self.assertNotIn("zanzibar", output)

    def test_what_a_merge_adds_is_checked(self):
        self.git("checkout", "-qb", "side")
        self.commit("side.txt", "side")
        self.git("checkout", "-q", "main")
        self.commit("main.txt", "main")
        user = ["-c", f"user.name={OWN[0]}", "-c", f"user.email={OWN[1]}"]
        self.git(*user, "merge", "--no-commit", "--no-ff", "side")
        (self.root / "evil.txt").write_text(BLOCKED["token"][0])
        self.git("add", "evil.txt")
        self.git(*user, "commit", "-qm", "merge")
        self.assert_blocked("token", "--range", "HEAD~1..HEAD")

    def test_staged_files_and_missing_words(self):
        (self.root / "new.txt").write_text(BLOCKED["token"][0])
        self.git("add", "new.txt")
        self.assert_blocked("token", "--staged")
        (self.root / ".git/info/leak-words").unlink()
        code, output = self.gate("--require-words", "--staged")
        self.assertEqual(code, 1)
        self.assertIn("missing", output)

    def test_artifacts(self):
        out = self.root / "out"
        out.mkdir()
        (out / "lib.a").write_bytes(b"\0\1ok /rustc/abc/library/core\0")
        self.assertEqual(self.gate("--artifact", "out")[0], 0)
        # A build machine's own path counts here, unlike in text.
        (out / "lib.a").write_bytes(b"\0" + b"/Us" + b"ers/runner/work/x.rs\0")
        self.assert_blocked("home-path", "--artifact", "out")

    def test_an_exception_covers_one_text_in_one_file(self):
        sample = BLOCKED["public-address"][0]
        self.commit("file.txt", sample)
        output = self.assert_blocked("public-address", "--range", "HEAD~1..HEAD")
        mark = output.split("[", 1)[1].split("]", 1)[0]
        (self.root / "scripts").mkdir()
        (self.root / "scripts/leak-allow.txt").write_text(f"public-address file.txt {mark} reviewed sample\n")
        self.assertEqual(self.gate("--range", "HEAD~1..HEAD")[0], 0)
        self.commit("other.txt", sample)
        self.assert_blocked("public-address", "--range", "HEAD~1..HEAD")


if __name__ == "__main__":
    unittest.main()
