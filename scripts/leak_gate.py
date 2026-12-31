#!/usr/bin/env python3
"""Stop private material from entering this public repository.

  leak_gate.py --range BASE..HEAD   every commit in the range (a revision alone means its whole history)
  leak_gate.py --staged             what the next commit would hold
  leak_gate.py --artifact PATH...   files about to be published

A line removed in a later commit is still public, so a range is checked commit by commit and not
only at its tip. A finding names the rule and the place, never the text: the log is public too.

Words that must not be named here go in the file `git rev-parse --git-path info/leak-words` prints,
one regular expression a line. Git never tracks that file. `--require-words` fails without it.
"""

import argparse
import hashlib
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

ALLOW_FILE = "scripts/leak-allow.txt"
MAX_BYTES = 1 << 20
# Accounts our own commits may carry.
IDENTITIES = re.compile(
    r"(?:(?:\d+\+)?TokenPLS@users\.noreply\.github\.com|noreply@github\.com"
    r"|\d+\+dependabot\[bot\]@users\.noreply\.github\.com)",
    re.I,
)
FILE_NAMES = re.compile(
    r"(?:^|/)(?:\.env(?:\..*)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|\.DS_Store)$"
    r"|\.(?:p8|p12|pfx|key|pem|jks|keystore|mobileprovision|provisionprofile|xcarchive|ipa|ips|crash|logarchive|pcap|pcapng|sqlite|db|log)(?:$|/)",
    re.I,
)
# Placeholder names a home path may show.
USERS = r"(?!(?:you|user|username|name|example|runner)\b)"
RULES = {
    "home-path": re.compile(rf"/Users/{USERS}[A-Za-z0-9._-]+|/home/{USERS}[A-Za-z0-9._-]+/|[A-Z]:\\Users\\{USERS}[A-Za-z0-9._-]+"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|AGE-SECRET-KEY-1[A-Z0-9]{20}"),
    "token": re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{30}|AKIA[A-Z0-9]{16}|xox[abprs]-[A-Za-z0-9-]{12}"
        r"|sk-[A-Za-z0-9_-]{32}|eyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,})"
    ),
    "url-credentials": re.compile(r"\bhttps?://[^\s/:@\"'<>{}$]+:[^\s/@\"'<>{}$]+@", re.I),
    "subscription": re.compile(r"\bhttps?://[^\s\"'<>]+[?&](?:token|key|secret|password|auth)=(?!<|\$|\{|example)[^\s&\"'<>]{8}", re.I),
    "apple-identity": re.compile(
        r"DEVELOPMENT_TEAM\s*[=:]\s*\"?[A-Z0-9]{10}\b|Auth(?:Key)_[A-Z0-9]{10}"
        r"|Apple (?:Development|Distribution): |Developer ID (?:Application|Installer): |\b[0-9A-F]{8}-[0-9A-F]{16}\b"
    ),
    "hidden-text": re.compile("[\u202a-\u202e\u2066-\u2069\u200b\u2060]"),
}
NODE = re.compile(
    r"\b(?:ss|ssr|vmess|vless|trojan|anytls|hysteria2?|hy2|tuic|snell|wireguard)://([^\s\"'<>`]{8,})", re.I
)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)")
IPV6 = re.compile(r"(?<![\w:.])(?=[0-9a-f]*:[0-9a-f]*:)[0-9a-f:]{4,39}(?![\w:])", re.I)
SAFE_NETS = [ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
# Public resolvers people write in examples.
RESOLVERS = {
    ipaddress.ip_address(ip)
    for ip in ("1.0.0.1", "1.1.1.1", "8.8.4.4", "8.8.8.8", "9.9.9.9", "114.114.114.114", "119.29.29.29", "223.5.5.5", "223.6.6.6")
}
EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9][\w.+-]*@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-])")
TRAILER = re.compile(
    r"^(?:co-authored-by|generated[ -](?:with|by)|[\w-]*session)\b.*(?:claude|anthropic|openai|chatgpt|codex|copilot|cursor|gemini)|@anthropic\.com",
    re.I | re.M,
)
EXAMPLE_HOST = re.compile(r"(?:^|[@./])(?:[\w-]+\.)*(?:example(?:\.(?:com|net|org))?|test|invalid|localhost)(?=[:/?#]|$)", re.I)


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE).stdout


def load_words(required):
    path = Path(git("rev-parse", "--git-path", "info/leak-words").decode().strip())
    if not path.is_file():
        if required:
            sys.exit(f"leak gate: {path} is missing, so private words cannot be checked")
        return []
    lines = [line.strip() for line in path.read_text("utf-8").splitlines()]
    words = [re.compile(line, re.I) for line in lines if line and not line.startswith("#")]
    if required and not words:
        sys.exit(f"leak gate: {path} holds no words")
    return words


def load_allowed():
    """Reviewed exceptions: `<rule> <path> <sha256 of the matched text, 16 digits> <reason>`."""
    allowed = set()
    path = Path(ALLOW_FILE)
    for number, line in enumerate(path.read_text("utf-8").splitlines() if path.is_file() else [], 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(maxsplit=3)
        if len(fields) != 4 or not re.fullmatch(r"[0-9a-f]{16}", fields[2]):
            sys.exit(f"leak gate: {ALLOW_FILE}:{number}: expected rule, path, digest and reason")
        allowed.add(tuple(fields[:3]))
    return allowed


def digest(text):
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def public_address(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.version == 6 and int(ip) >> 125 != 1:  # `a::b` is a path far more often than an address.
        return False
    return ip.is_global and not ip.is_multicast and ip not in RESOLVERS and not any(ip in net for net in SAFE_NETS)


def matches(text, words):
    """Yields (rule, offset, matched text)."""
    for rule, pattern in RULES.items():
        for match in pattern.finditer(text):
            yield rule, match.start(), match.group()
    for match in NODE.finditer(text):
        if not EXAMPLE_HOST.search(match.group(1)):
            yield "node-link", match.start(), match.group()
    for match in EMAIL.finditer(text):
        if not (IDENTITIES.fullmatch(match.group()) or match.group() == "git@github.com" or EXAMPLE_HOST.search("@" + match.group(1))):
            yield "email", match.start(), match.group()
    for pattern in (IPV4, IPV6):
        for match in pattern.finditer(text):
            if public_address(match.group()):
                yield "public-address", match.start(), match.group()
    for word in words:
        for match in word.finditer(text):
            yield "private-word", match.start(), match.group()


class Gate:
    def __init__(self, words, allowed):
        self.words, self.allowed, self.findings = words, allowed, []

    def add(self, rule, place, text=""):
        self.findings.append(f"{rule}: {place}" + (f" [{digest(text)}]" if text else ""))

    def text(self, text, path, where):
        for rule, offset, found in matches(text, self.words):
            if (rule, path, digest(found)) not in self.allowed:
                self.add(rule, f"{where}:{text.count(chr(10), 0, offset) + 1}", found)

    def path(self, path, where):
        if FILE_NAMES.search(path):
            self.add("file-name", where)
        for word in self.words:
            if word.search(path):
                # The path itself holds the word, so the place names it by digest alone.
                self.add("private-word", "a file name", path)
                return False
        return True

    def blob(self, data, path, where):
        if not self.path(path, where):
            where = f"file {digest(path)}"
        if len(data) > MAX_BYTES:
            self.add("large-file", where)
        elif b"\0" in data:
            self.add("binary-file", where)
        else:
            self.text(data.decode("utf-8", "surrogateescape"), path, where)

    def tree_entries(self, raw, prefix):
        """Checks the files of `--raw -z` diff output."""
        fields = raw.split(b"\0")
        for meta, name in zip(fields[::2], fields[1::2]):
            _, mode, _, sha, status = meta.decode().lstrip(":").split()
            path = os.fsdecode(name)
            where = f"{prefix}{path}"
            if status == "D":
                continue
            if mode == "160000":
                self.add("submodule", where)
            else:
                self.blob(git("cat-file", "blob", sha), path, where)

    def commit(self, sha, own):
        short = sha[:12]
        names = git("show", "-s", "--format=%an%n%ae%n%cn%n%ce%n%ad%n%cd", "--date=format:%z", sha).decode("utf-8", "replace").splitlines()
        message = git("show", "-s", "--format=%B", sha).decode("utf-8", "replace")
        if own and not all(IDENTITIES.fullmatch(email) for email in (names[1], names[3])):
            self.add("identity", f"commit {short}")
        if own and names[4:] != ["+0000", "+0000"]:  # An offset says where the author lives.
            self.add("time-zone", f"commit {short}")
        if TRAILER.search(message):
            self.add("tool-trailer", f"commit {short}")
        self.text(message, "commit-message", f"commit {short} message")
        self.text("\n".join((names[0], names[2])), "commit-names", f"commit {short} names")
        # `-m` lists a merge against each parent, so what a merge itself adds is seen.
        raw = git("diff-tree", "--root", "-r", "-m", "--no-commit-id", "--no-renames", "--raw", "--no-abbrev", "-z", sha)
        self.tree_entries(raw, f"{short}:")

    def artifact(self, path):
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
        if not files:
            sys.exit(f"leak gate: nothing to check at {path}")
        for file in files:
            where = str(file.relative_to(path)) if file != path else file.name
            self.path(where, where)
            text = file.read_bytes().decode("latin-1")
            # Random bytes look like addresses and hidden characters, so a binary is held to these alone.
            for match in re.finditer(r"/Users/[\w.-]+|/home/[\w.-]+/", text):
                self.add("home-path", where, match.group())
            for rule in ("private-key", "token", "apple-identity"):
                for match in RULES[rule].finditer(text):
                    self.add(rule, where, match.group())
            for word in self.words:
                for match in word.finditer(text):
                    self.add("private-word", where, match.group())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--range", nargs=argparse.REMAINDER, metavar="REVISION", help="revisions as `git rev-list` takes them; comes last")
    what.add_argument("--staged", action="store_true")
    what.add_argument("--artifact", nargs="+", type=Path)
    parser.add_argument("--own", action="store_true", help="hold commits to this project's own identities")
    parser.add_argument("--require-words", action="store_true")
    options = parser.parse_args()

    gate = Gate(load_words(options.require_words), load_allowed())
    if options.staged:
        base = "HEAD"
        if subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD"], stdout=subprocess.DEVNULL).returncode:
            base = git("hash-object", "-t", "tree", "/dev/null").decode().strip()
        gate.tree_entries(git("diff-index", "--cached", "--no-renames", "--raw", "--no-abbrev", "-z", base), "staged ")
        checked = "the staged files"
    elif options.artifact:
        for path in options.artifact:
            gate.artifact(path)
        checked = "the artifacts"
    else:
        if not options.range:
            parser.error("--range needs a revision")
        commits = git("rev-list", "--reverse", *options.range).decode().split()
        for sha in commits:
            gate.commit(sha, options.own)
        checked = f"{len(commits)} commits"

    for finding in dict.fromkeys(gate.findings):
        print(finding, file=sys.stderr)
    if gate.findings:
        sys.exit("leak gate: blocked. Remove the text from every commit that holds it. If it is a live secret, revoke it first.")
    print(f"leak gate: {checked}, nothing found")


if __name__ == "__main__":
    main()
