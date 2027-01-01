#!/usr/bin/env python3
"""Have every change attacked by reviewers who did not write it, and hold them to proof.

  review.py start                 make a separate copy for each reviewer and print where its task is
  review.py finish                run the proofs, judge the reviewers, write the record under reviews/
  review.py run                   both, with the commands `git config --get-all review.command` names
  review.py answer ID TEXT        say why a finding that is still open is let through
  review.py restore               bring back rounds that this clone knows and the record has lost
  review.py verify --base BASE    fail unless the record covers exactly this change (CI runs this)
  review.py report --base BASE    what whoever decides on the merge has to know; with --gate, fail if a person has to

A reviewer gets the change without its history, messages or earlier findings. Each copy also holds one small defect
nobody else has. A reviewer that misses it was not paying attention, and its review does not count.
A finding is judged by running its proof on the real change, not by how sure it sounds. The steps that hand out and
judge are done by the script as it was before the change, if there was one. See docs/review.md.
"""

import argparse
import hashlib
import json
import os
import posixpath
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from itertools import islice
from pathlib import Path

RECORDS = "reviews"
PROMPT = "scripts/review-prompt.md"
SHOWN, ABSENT = 10, 0  # What a proof exits with.
TIMEOUT = 1200
SHORTEST = 120  # No limit for the tests on a planted defect is below this.
MOST = 8  # Findings a reviewer may list, as the task says. More would be a net and not a review.
CANDIDATES = 4  # Planted changes tried per reviewer, to find one the tests do not notice.
TESTS = "cargo test --workspace --locked --quiet"
SCRIPT_TESTS = "python3 -B -m unittest discover -s scripts/tests"  # Slow, and beside the point unless scripts changed.
FOCUS = {
    "A": "Behaviour. Does it do what the reference does: what is accepted and refused, in which words, at the edges of every"
    " range, with empty, huge and malformed input, under concurrency, over a long run in little memory? Does anything fail"
    " silently, or send traffic another way than asked?",
    "B": "The safety net. Would the tests notice if this broke? Was a test, check, limit or permission removed or loosened?"
    " Do the documents and comments claim more than the code does? Does anything private get out? Is each new dependency,"
    " `unsafe` block and ignored error justified?",
}
# Files that decide what gets caught. A change to one is for a person to look at.
GUARDS = re.compile(
    r"^(?:\.github/|scripts/|parity/oracle/|deny\.toml$|Cargo\.lock$|docs/(?:review|repository-settings|releasing)\.md$"
    # Settings of a tool, wherever they lie: anything with a dot in front, and the names below.
    r"|(?:.*/)?(?:\.|(?:AGENTS|CLAUDE)\.md$|Cargo\.toml$|(?:clippy|rustfmt)\.toml$|rust-toolchain(?:\.toml)?$|zizmor\.ya?ml$"
    r"|build\.rs$|tests/[^/]*parity|src/config/tests\.rs$))"
)
# Where the tests of a file begin, and what switches one off.
TEST = re.compile(r"^\s*(?:#\[cfg\(test\)\]|#\[(?:\w+::)?test\b|def test_|func Test)", re.M)
SWITCHED_OFF = re.compile(r"#!?\[cfg(?!\(test\)\])|#\[(?:ignore|should_panic)\b|\.Skip(?:Now|f)?\(|\b(?:skipTest|SkipTest|unittest\.skip|expectedFailure|pytest\.skip)|^\s*@skip(?:If|Unless)?\b")
# These within a test only: leaving it early, and what takes it out of the build around it.
LEAVES = re.compile(r"^\s*return\s*(?:Ok\(\(\)\)|None|nil)?\s*;?\s*(?://.*|/\*.*|#.*)?$|/\*|\*/|^\s*#if\b|^//\s*(?:go:build|\+build)\b")

# What a planted defect does to a line. Each turns the meaning around, so a careful reader can tell that it is wrong;
# a constant one higher would only be a riddle.
def swaps(*pairs):
    return [(re.compile(re.escape(a)), b) for x, y in pairs for a, b in ((x, y), (y, x))]


LOGIC = swaps((" == ", " != "), (" && ", " || "), (" < ", " >= "), (" > ", " <= "))
BOOLEAN = [(re.compile(r"\btrue\b"), "false"), (re.compile(r"\bfalse\b"), "true")]
RUST = [*swaps((".is_some()", ".is_none()"), (".is_ok()", ".is_err()"), (".any(", ".all("), (".starts_with(", ".ends_with("), (".min(", ".max(")),
        (re.compile(r"\bif !(?=[\w(])"), "if ")]  # fmt: skip
PYTHON = [*swaps((" and ", " or "), (" is None", " is not None")), (re.compile(r"\bTrue\b"), "False"), (re.compile(r"\bFalse\b"), "True"), (re.compile(r"\bif not "), "if ")]
PROSE = [(re.compile(r"\bnever\b"), "always"), (re.compile(r"\bonly\b"), "also"), (re.compile(r"\bmust not\b"), "must")]
NUMBER = [(re.compile(r"(?<![\w.#-])\d{1,9}(?![\w.-])"), lambda m: str(int(m.group()) + 1))]
CODE = [*LOGIC, *BOOLEAN]
MUTATIONS = {
    ".rs": [*CODE, *RUST], ".go": CODE, ".c": CODE, ".h": CODE, ".swift": CODE,
    ".py": [*LOGIC, *PYTHON], ".sh": swaps((" == ", " != "), (" && ", " || "), (" -eq ", " -ne "), ("[ -n ", "[ -z ")),
    ".json": BOOLEAN, ".toml": BOOLEAN, ".yml": CODE, ".yaml": CODE, ".md": PROSE,
}  # fmt: skip
# For a change with nothing better to offer.
NUMBERS = dict.fromkeys((".rs", ".go", ".py", ".sh", ".json", ".toml", ".yml", ".yaml", ".lock", ".mod", ".md"), NUMBER)
SOURCE = {".rs", ".go", ".c", ".h", ".swift", ".py", ".sh"}
TEST_FILE = re.compile(r"(?:^|/)(?:tests?/|test_|tests?\.rs$)|_test\.|^parity/\w+/cases/")
# Where words mean nothing to the program. The lengths stay, so that a place in the rest is a place in the file.
IGNORED = {
    "c": re.compile(r"""//[^\n]*|/\*.*?\*/|\br(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])'|`[^`]*`""", re.S),
    "py": re.compile(r"""#[^\n]*|\"{3}.*?\"{3}|'{3}.*?'{3}|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""", re.S),
    "sh": re.compile(r"""(?<!\S)#[^\n]*|"(?:\\.|[^"\\])*"|'[^']*'""", re.S),
    "yml": re.compile(r"(?<!\S)#[^\n]*"),
}
SYNTAX = {".rs": "c", ".go": "c", ".c": "c", ".h": "c", ".swift": "c", ".py": "py", ".sh": "sh", ".yml": "yml", ".yaml": "yml", ".toml": "yml"}


def git(*args, cwd=None, env=None):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE, cwd=cwd, env=env).stdout.decode("utf-8", "surrogateescape")


def config(name):
    result = subprocess.run(["git", "config", "--get-all", name], stdout=subprocess.PIPE, text=True)
    return result.stdout.splitlines()


def die(message):
    sys.exit(f"review: {message}")


def compare(base, head, *args):
    """`git diff-tree`, which unlike `git diff` does not heed anyone's personal settings."""
    return git("diff-tree", "-r", "--no-renames", *args[: args.index("--")], base, head, *args[args.index("--") :])


def changed(base, head, record):
    """The change without its own record: the raw diff, whose digest names it, and the paths."""
    raw = compare(base, head, "--raw", "--no-abbrev", "-z", "--", ".", f":(exclude,literal){record}")
    return hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest(), raw.split("\0")[1::2]


def records_touched(base, head):
    return compare(base, head, "--name-only", "-z", "--", RECORDS).split("\0")[:-1]


def diff_lines(base, head):
    """Yields (path, "-" or "+", line number on that side, text, number of the hunk) for every line of the change."""
    hunk = 0
    # File by file, since git quotes unusual names in the text of a diff, and as text, since one zero byte hides a file.
    for path in compare(base, head, "--name-only", "-z", "--", ".", f":(exclude){RECORDS}").split("\0")[:-1]:
        diff = compare(base, head, "-p", "-U0", "--inter-hunk-context=0", "--text", "--no-color", "--no-ext-diff", "--no-textconv", "--", f":(literal){path}")
        numbers, left = {}, {"-": 0, "+": 0}
        for line in diff.split("\n"):
            side = line[:1]
            if left.get(side):
                yield path, side, numbers[side], line[1:], hunk
                numbers[side] += 1
                left[side] -= 1
            elif line.startswith("@@"):
                hunk += 1
                for side, first, count in re.findall(r"([-+])(\d+)(?:,(\d+))?", line.split("@@")[1]):
                    numbers[side], left[side] = int(first), int(count or 1)


# --- Copies -----------------------------------------------------------------------------------------------------------


def export(revision, directory):
    """Writes the files of a revision, without the records of earlier reviews."""
    with tempfile.TemporaryDirectory() as work:
        env = {**os.environ, "GIT_INDEX_FILE": f"{work}/index"}
        git("read-tree", revision, env=env)
        git("checkout-index", "-a", "-f", f"--prefix={directory}/", env=env)
    shutil.rmtree(directory / RECORDS, ignore_errors=True)


WHO = ["-c", "user.name=review", "-c", "user.email=review@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"]


def commit_all(directory, message, date):
    git("add", "-A", "-f", cwd=directory)
    env = {**os.environ, "GIT_AUTHOR_DATE": f"{date} +0000", "GIT_COMMITTER_DATE": f"{date} +0000"}
    git(*WHO, "commit", "-q", "--allow-empty", "-m", message, cwd=directory, env=env)


def copy(base, head, directory, defect=None, date=1_000_000_000):
    """A repository of two commits that knows nothing of where it came from. A defect is (path, line number, new text)."""
    directory.mkdir(parents=True)
    git("init", "-q", "-b", "review", cwd=directory)
    export(base, directory)
    commit_all(directory, "before", date)
    for entry in directory.iterdir():
        if entry.name != ".git":
            shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
    export(head, directory)
    if defect:
        put_defect(directory, *defect)
    commit_all(directory, "after", date)


def read(file):
    return file.read_bytes().decode("utf-8", "surrogateescape")  # As it is, line ends too.


def put_defect(directory, path, number, text):
    lines = read(directory / path).split("\n")
    lines[number - 1] = text
    (directory / path).write_bytes("\n".join(lines).encode("utf-8", "surrogateescape"))


def run(command, directory, limit=None):
    """Runs a command without the caller's credentials. This is no sandbox: do not review code nobody has looked at."""
    home = Path.home()
    env = {name: os.environ[name] for name in ("PATH", "RUSTUP_TOOLCHAIN") if name in os.environ}
    env |= {"TZ": "UTC", "LANG": "C.UTF-8", "HOME": str(directory.parent), "TMPDIR": str(directory.parent), "CARGO_TERM_COLOR": "never"}
    env["RUSTUP_HOME"] = os.environ.get("RUSTUP_HOME", str(home / ".rustup"))
    # The downloaded crates, and not the credentials kept beside them.
    cargo = Path(os.environ.get("CARGO_HOME", home / ".cargo"))
    (directory.parent / ".cargo").mkdir(exist_ok=True)
    for name in ("registry", "git"):
        link = directory.parent / ".cargo" / name
        if (cargo / name).is_dir() and not link.is_symlink() and not link.exists():
            link.symlink_to(cargo / name)
    quiet = subprocess.DEVNULL
    process = subprocess.Popen(command, cwd=directory, env=env, stdin=quiet, stdout=quiet, stderr=quiet, start_new_session=True)
    try:
        return process.wait(limit or TIMEOUT)
    except subprocess.TimeoutExpired:
        return -1
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)  # What it started has to go as well.
        except (ProcessLookupError, PermissionError):
            pass  # Nobody is left. On macOS it is the latter while the dead are not collected yet.
        process.wait()


# --- Planted defects --------------------------------------------------------------------------------------------------


def plants(directory, places, mutations):
    """Yields (path, line number, new text of the line) in random order."""
    chance = random.SystemRandom()
    places = list(places)
    chance.shuffle(places)
    for path, number in places:
        suffix = Path(path).suffix
        rules = mutations.get(suffix, [])
        file = directory / path
        if not rules or not file.is_file() or file.is_symlink():
            continue
        text = read(file)
        line = text.split("\n")[number - 1]
        if suffix in SYNTAX:
            text = IGNORED[SYNTAX[suffix]].sub(lambda match: re.sub(r"[^\n]", "\0", match.group()), text)
        meant = text.split("\n")[number - 1]
        options = [(match, new) for pattern, new in rules for match in pattern.finditer(meant)]
        if options:
            match, new = chance.choice(options)
            yield path, number, line[: match.start()] + (new(match) if callable(new) else new) + line[match.end() :]


def limit_after(took):
    """How long the tests may take on a planted defect, by the seconds they took without one. Many a defect makes them hang."""
    return min(TIMEOUT, max(SHORTEST, round(5 * took)))


def choose(directory, base, head, tests, taken, limit):
    """Picks a defect to plant, preferably one the tests do not notice, by trying some in a copy that is thrown away."""
    added = [(path, number) for path, side, number, *_ in diff_lines(base, head) if side == "+"]
    source = [place for place in added if Path(place[0]).suffix in SOURCE and not TEST_FILE.search(place[0])]
    everywhere = [
        (path, number)
        for path in git("ls-files", "-z", cwd=directory).split("\0")
        if Path(path).suffix in SOURCE and (directory / path).is_file()
        for number in range(1, read(directory / path).count("\n") + 1)
    ]
    chosen, tried, noticed = None, 0, 0
    for places, mutations in ((source, MUTATIONS), (added, MUTATIONS), (added, NUMBERS), (everywhere, MUTATIONS)):
        for path, number, text in plants(directory, places, mutations):
            if (path, number) in taken:
                continue
            file = directory / path
            original = file.read_bytes()
            put_defect(directory, path, number, text)
            chosen, tried = (path, number, text), tried + 1
            caught = run(["bash", "-c", tests], directory, limit) != 0
            noticed += caught
            file.write_bytes(original)
            if not caught or tried == CANDIDATES:
                break
        if chosen:
            break
    if not chosen:
        die("found no place to plant a defect")
    path, number, text = chosen
    taken.add((path, number))
    return {"file": path, "line": number, "tests_tried": tried, "tests_noticed": noticed}, text


# --- Steps ------------------------------------------------------------------------------------------------------------


def state_file():
    return Path(git("rev-parse", "--git-path", "review-state.json").strip())


def record_path(branch):
    name = branch.replace("/", "-")
    if not re.fullmatch(r"[a-z0-9._/]+", branch):  # Some other branch would come to the same name.
        name = f"{re.sub(r'[^A-Za-z0-9._-]', '-', name)}-{digest_of(branch)[:8]}"
    return f"{RECORDS}/{name}.json"


def earlier_script(options):
    """Hands over to the script from before the change, so a change does not choose its own task and judge."""
    if options.step == finish:
        base = json.loads(state_file().read_text("utf-8") or "{}").get("base", "HEAD")
    else:
        base = git("merge-base", options.base, "HEAD").strip()
    if subprocess.run(["git", "cat-file", "-e", f"{base}:scripts/review.py"], stderr=subprocess.DEVNULL).returncode:
        return
    text = git("show", f"{base}:scripts/review.py")
    if text == Path(__file__).read_text("utf-8", "surrogateescape"):
        return
    with tempfile.TemporaryDirectory() as work:
        script = Path(work) / "review.py"
        script.write_text(text, "utf-8", "surrogateescape")
        sys.exit(subprocess.run([sys.executable, "-B", str(script), *sys.argv[1:]]).returncode)


def digest_of(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def private_path(name):
    """Kept beside the repository's own data, for all its worktrees, where a branch cannot bring it along."""
    return Path(git("rev-parse", "--git-common-dir").strip()) / name


def known_proofs():
    path = private_path("review-proofs")
    return set(path.read_text("utf-8").split()) if path.is_file() else set()


def know_proofs(findings):
    with open(private_path("review-proofs"), "a", encoding="utf-8") as known:
        known.writelines(f"{digest_of(finding['proof'])}\n" for finding in findings if finding["proof"])


def round_key(item):
    return item.get("id") or json.dumps([item["change"], [reviewer["planted"] for reviewer in item["reviewers"]]], sort_keys=True)


def load(path):
    return json.loads(path.read_text("utf-8")) if path.is_file() else {"rounds": [], "findings": []}


def twins(record, last):
    """Each finding this clone has written down, with the same one in the record, even if its text was taken out there."""
    number = re.compile(r"(\d+)[A-Z]\d+")
    known = {round_key(item) for item in record["rounds"]}

    def same(mine, there):
        if number.match(mine["id"])[0] != number.match(there["id"])[0]:
            return False
        if "round" in mine and "round" in there:
            return mine["round"] == there["round"]
        # From before findings named their round. Another clone may have one with this number at this place as well, so if
        # the round is not there, something of the text has to be the same.
        if (mine["file"], mine["line"]) != (there["file"], there["line"]):
            return False
        of_round = last["rounds"][int(number.match(mine["id"])[1]) - 1 :][:1]
        is_there = any(round_key(item) in known for item in of_round)
        return is_there or mine["title"] == there["title"] or mine["proof"] is not None and mine["proof"] == there["proof"]

    return [(mine, next((there for there in record["findings"] if same(mine, there)), None)) for mine in last["findings"]]


def lost(name, record):
    """The rounds and findings this clone has written down and the record does not have."""
    last = load(private_path("review-kept") / Path(name).name)
    known = {round_key(item) for item in record["rounds"]}
    return [item for item in last["rounds"] if round_key(item) not in known], [mine for mine, there in twins(record, last) if not there]


def in_order(record, last):
    """The rounds of both copies. What this clone wrote down keeps its order, whatever the clocks said."""
    shared = {round_key(item) for item in record["rounds"]} & {round_key(item) for item in last["rounds"]}

    def split(rounds):
        end = max((number for number, item in enumerate(rounds, 1) if round_key(item) in shared), default=0)
        return rounds[:end], rounds[end:]

    (before, ours), (others, theirs) = split(last["rounds"]), split(record["rounds"])
    # Text may have been taken out of the record on purpose, so a round that is there stays as it is there.
    there = {round_key(item): item for item in others}
    before = [there.get(round_key(item), item) for item in before]
    # Nobody can say for certain which of two clones came last, so a round that did not count is not hidden by one that did.
    ends = sorted(filter(None, (ours, theirs)), key=lambda end: (not all(r["awake"] for r in end[-1]["reviewers"]), end[-1].get("at", 0)))
    return [item for item in others if round_key(item) not in shared] + before + [item for end in ends for item in end]


def restored(name):
    """The record as it is, with whatever it has lost."""
    record, last = load(Path(name)), load(private_path("review-kept") / Path(name).name)
    rounds, findings = lost(name, record)
    if not rounds and not findings:
        return record
    print(f"review: {name} had lost {len(rounds)} rounds and {len(findings)} findings, which are back", file=sys.stderr)
    merged = in_order(record, last)
    latest = merged[-1]
    # The copy that ends with the latest round has the last word on every finding it knows.
    if last["rounds"] and round_key(last["rounds"][-1]) == round_key(latest):
        both = [(mine, there) for mine, there in twins(record, last) if there]
        for mine, there in both:
            there["status"] = mine["status"]
        others, judged = [finding for finding in record["findings"] if not any(finding is there for _, there in both)], record
    else:
        others, judged = findings, last
    if not judged["rounds"] or judged["rounds"][-1]["change"] != latest["change"]:
        for finding in others:
            if finding["status"] in ("fixed", "disproved"):
                finding["status"] = "unproven"  # Its proof was not run on what the latest round looked at.
    for finding in findings + record["findings"]:
        if finding["proof"] and finding.get("answered_for") != latest["change"]:
            finding.pop("answer", None)
    ids = {finding["id"] for finding in record["findings"]}
    for finding in findings:
        while finding["id"] in ids:  # Another clone has counted the same way.
            finding["id"] += "x"
        ids.add(finding["id"])
    return {"rounds": merged, "findings": findings + record["findings"]}


def restore(options):
    path = Path(record_path(git("branch", "--show-current").strip()))
    record = restored(str(path))
    if not record["rounds"]:
        die(f"nothing is known of {path}")
    save(path, record)
    return 0


def start(options):
    base = git("merge-base", options.base, "HEAD").strip()
    head = git("rev-parse", "HEAD").strip()
    branch = git("branch", "--show-current").strip() or die("check out the branch under review")
    record = record_path(branch)
    if git("status", "--porcelain", "--", ".", f":(exclude,literal){record}"):
        die("commit everything first; what is reviewed has to be what is pushed")
    others = [path for path in records_touched(base, head) if path != record]
    if others:
        die(f"only {record} may change under {RECORDS}/, and this does too: {', '.join(others)}")
    digest, paths = changed(base, head, record)
    if not paths:
        die("nothing to review")
    earlier = restored(record)
    unknown = [finding for finding in earlier["findings"] if finding["proof"] and digest_of(finding["proof"]) not in known_proofs()]
    if unknown and not options.trust_record:
        listed = ", ".join(finding["id"] for finding in unknown)
        die(f"{record} holds proofs this clone did not write ({listed}), and they would be run; read them, then pass --trust-record")
    know_proofs(unknown)
    try:
        with open(state_file(), "x", encoding="utf-8") as claim:
            json.dump({"base": base}, claim)
    except FileExistsError:
        die("a round is under way; `review.py finish` ends it and records it, answered or not")
    try:
        return hand_out(options, base, head, branch, digest, paths)
    except BaseException:
        state_file().unlink(missing_ok=True)
        raise


def hand_out(options, base, head, branch, digest, paths):
    scripts = any(path.startswith("scripts/") for path in paths)
    tests = (config("review.test") or [f"{TESTS} && {SCRIPT_TESTS}" if scripts else TESTS])[-1]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        copy(base, head, Path(work) / "code")
        began = time.monotonic()
        if run(["bash", "-c", tests], Path(work) / "code") != 0:
            die(f"the tests fail before any review: {tests}")
        limit = limit_after(time.monotonic() - began)
    # The version of the task before this change, so a change cannot instruct its own reviewers.
    known = subprocess.run(["git", "cat-file", "-e", f"{base}:{PROMPT}"], stderr=subprocess.DEVNULL).returncode == 0
    prompt = git("show", f"{base if known else head}:{PROMPT}")
    reference = config("review.reference")
    reviewers, taken = [], set()
    for name, focus in FOCUS.items():
        # One directory deeper than need be, so that a look around does not end in the other copy.
        place = Path(tempfile.mkdtemp()) / secrets.token_hex(8)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
            copy(base, head, Path(work) / "code")
            planted, text = choose(Path(work) / "code", base, head, tests, taken, limit)
        copy(base, head, place / "code", (planted["file"], planted["line"], text))
        # The file written last would otherwise be the one with the defect.
        for item in (place / "code").rglob("*"):
            os.utime(item, (0, 0), follow_symlinks=False)
        task = prompt.replace("{focus}", focus).replace("{answer}", str(place / "answer.json"))
        task = task.replace("{reference}", f"The reference's source is at `{reference[-1]}`. Read it, do not change it." if reference else "")
        task = task.replace("{goal}", f"What was asked for, in the words of whoever asked: {options.goal}" if options.goal else "")
        (place / "TASK.md").write_text(task, "utf-8")
        reviewers.append({"name": name, "place": str(place), "planted": planted, "text": text})
    state = {"branch": branch, "base": base, "head": head, "digest": digest, "tests": tests, "reviewers": reviewers}
    state_file().write_text(json.dumps(state), "utf-8")
    for reviewer in reviewers:
        print(f"{reviewer['name']}: a fresh reviewer starts in {reviewer['place']}/code and does what {reviewer['place']}/TASK.md says")
    return state


def plain(value):
    """Text that can be written down, whatever the reviewer sent."""
    return str(value).encode("utf-8", "replace").decode("utf-8")


def read_answer(path):
    """What a reviewer wrote. One field that is off costs that field, not the finding and not the answer."""
    if not path.is_file():
        print(f"review: no answer at {path}", file=sys.stderr)
        return [], []
    try:
        answer = json.loads(path.read_text("utf-8", "replace"))
        tried, listed = answer["tried"], answer["findings"]
        if not (isinstance(tried, list) and isinstance(listed, list)):
            raise TypeError("`tried` and `findings` have to be lists")
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        die(f"{path} is not JSON as the task shows it ({error!r}); have its reviewer correct it, or delete it to record the round without it")
    findings = []
    for item in listed:
        item = item if isinstance(item, dict) else {"title": item}
        line = re.search(r"\d{1,9}", str(item.get("line")))
        proof = item.get("proof")
        findings.append({
            "title": plain(item.get("title") or "no title"),
            "file": plain(item.get("file") or "?"),
            "line": int(line.group()) if line else 0,
            "why": plain(item.get("why") or ""),
            "proof": plain(proof) if isinstance(proof, str) and proof.strip() else None,
        })  # fmt: skip
    return [plain(line) for line in tried if isinstance(line, str) and line.strip()], findings


def prove(proof, template):
    """Runs a proof in a copy of its own, so that nothing one proof does reaches the next."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        shutil.copytree(template, Path(work) / "code", symlinks=True)
        script = Path(work) / "proof.sh"
        script.write_text(proof, "utf-8")
        code = run(["bash", str(script)], Path(work) / "code")
    return {SHOWN: "proven", ABSENT: "absent"}.get(code, "unproven")


def same_file(named, path):
    """Whether a reviewer means this file, who may have named it from beside its copy."""
    named = "/" + posixpath.normpath(named).lstrip("/")
    return named == f"/{path}" or named.endswith(f"/code/{path}")


def at_once(judge, findings):
    """What `judge` says of each finding, in their order. A few proofs run at the same time, each in its own copy."""
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        return list(pool.map(judge, findings))


def settle(finding, planted, clean, defective):
    """Gives a new finding its status. Returns whether its proof shows the planted defect."""
    finding["status"] = prove(finding["proof"], clean) if finding["proof"] else "unproven"
    if finding["status"] != "absent":
        return False
    # True of the copy and not of the change: the planted defect. The place has to be right as well, or a proof
    # that does no more than tell the copies apart would do. True of neither: a false alarm.
    finding["status"] = "disproved"
    near = same_file(finding["file"], planted["file"]) and abs(finding["line"] - planted["line"]) <= 20
    return near and prove(finding["proof"], defective) == "proven"


def sift(findings, shown, planted):
    """Splits what a reviewer found into the planted defect, if it is there, and everything else."""
    hit = next((finding for finding, shows in zip(findings, shown, strict=True) if shows), None)
    if not hit:
        near = [
            finding
            for finding in findings
            if finding["status"] == "unproven" and same_file(finding["file"], planted["file"]) and abs(finding["line"] - planted["line"]) <= 3
        ]
        hit = min(near, key=lambda finding: abs(finding["line"] - planted["line"]), default=None)
    # One whose proof did not work may be about something else after all, so it is kept as well.
    return hit, [finding for finding in findings if finding is not hit or finding["status"] == "unproven" and finding["proof"]]


def finish(options):
    file = state_file()
    if not file.is_file():
        die("run `review.py start` first")
    state = json.loads(file.read_text("utf-8"))
    if "reviewers" not in state:
        die(f"`start` has not finished yet; if it was cut short, delete {file}")
    if git("branch", "--show-current").strip() != state["branch"]:
        die(f"check out {state['branch']}, which is under review")
    answers = {reviewer["name"]: read_answer(Path(reviewer["place"]) / "answer.json") for reviewer in state["reviewers"]}
    path = Path(record_path(state["branch"]))
    record = restored(str(path))
    if any(finding["proof"] and digest_of(finding["proof"]) not in known_proofs() for finding in record["findings"]):
        die(f"{path} holds proofs that were not there when the round began")
    number = len(record["rounds"]) + 1
    reviewers = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        clean = Path(work) / "clean" / "code"
        # Both copies to judge by look alike, down to the date, and not like what the reviewers had: their commit ids and
        # dates would otherwise do for a proof.
        date = 1_100_000_000 + secrets.randbelow(100_000_000)
        copy(state["base"], state["head"], clean, date=date)
        run(["bash", "-c", state["tests"]], clean)  # Leaves the build behind, so that not every proof starts from nothing.

        # What earlier rounds proved has to stay fixed.
        earlier = [finding for finding in record["findings"] if finding["proof"]]
        verdicts = at_once(lambda finding: prove(finding["proof"], clean), earlier)
        for finding, verdict in zip(earlier, verdicts, strict=True):
            if verdict != "absent":
                finding["status"] = verdict
            elif finding["status"] != "disproved":
                finding["status"] = "fixed"
            if verdict != "absent" and finding.get("answered_for") != state["digest"]:
                finding.pop("answer", None)

        new = []
        for reviewer in state["reviewers"]:
            name, planted = reviewer["name"], reviewer["planted"]
            defective = Path(work) / name / "code"
            copy(state["base"], state["head"], defective, (planted["file"], planted["line"], reviewer["text"]), date)
            if (clean / "target").is_dir():
                shutil.copytree(clean / "target", defective / "target", symlinks=True)
            new += [(finding, planted, clean, defective) for finding in answers[name][1]]
        shown = iter(at_once(lambda item: settle(*item), new))

        this = secrets.token_hex(8)
        for reviewer in state["reviewers"]:
            name, planted = reviewer["name"], reviewer["planted"]
            tried, findings = answers[name]
            hit, others = sift(findings, list(islice(shown, len(findings))), planted)
            for index, finding in enumerate(others, 1):
                record["findings"].append({"id": f"{number}{name}{index}", "round": this, **finding})
            know_proofs(others)
            awake = hit is not None and len(tried) >= 3 and len(findings) <= MOST
            # Without a proof, whether this was the planted defect is a guess by its place, so it stays readable.
            found = {key: hit[key] for key in ("title", "file", "line", "why")} if hit else None
            reviewers.append({"name": name, "awake": awake, "planted": planted, "found": found, "tried": tried, "failed": reviewer.get("failed", 0)})
    record["rounds"].append({"id": this, "at": int(time.time()), "change": state["digest"], "base": state["base"], "reviewers": reviewers})
    save(path, record)
    save(private_path("review-kept") / path.name, record)
    file.unlink()
    for reviewer in state["reviewers"]:
        shutil.rmtree(Path(reviewer["place"]).parent, ignore_errors=True)
    print(summary(record))
    print(f"\nreview: wrote {path}; commit it with the change")
    problems = open_problems(record, changed(state["base"], "HEAD", str(path))[0])
    for problem in problems:
        print(f"review: {problem}", file=sys.stderr)
    return 1 if problems else 0


def save(path, record):
    # Encoded first and moved into place, so that whatever goes wrong the old record is still there.
    data = (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8", "replace")
    path.parent.mkdir(exist_ok=True)
    new = path.with_name(f".{path.name}.new")
    try:
        new.write_bytes(data)
        new.replace(path)
    finally:
        new.unlink(missing_ok=True)


def run_all(options):
    commands = config("review.command") or die("set `git config --add review.command`, or use start and finish")
    state = start(options)
    hidden = ("GH_TOKEN", "GITHUB_TOKEN", "SSH_AUTH_SOCK")
    env = {name: value for name, value in os.environ.items() if name not in hidden}
    running = []
    for index, reviewer in enumerate(state["reviewers"]):
        place = Path(reviewer["place"])
        with open(place / "TASK.md", "rb") as task, open(place / "log.txt", "wb") as log:
            command = ["bash", "-c", commands[index % len(commands)]]
            running.append(subprocess.Popen(command, cwd=place / "code", env=env, stdin=task, stdout=log, stderr=log))
    for reviewer, process in zip(state["reviewers"], running, strict=True):
        reviewer["failed"] = process.wait()
        if reviewer["failed"]:
            log = (Path(reviewer["place"]) / "log.txt").read_text("utf-8", "replace")
            print(f"review: the command of reviewer {reviewer['name']} ended with {reviewer['failed']}:\n{log[-2000:]}", file=sys.stderr)
    state_file().write_text(json.dumps(state), "utf-8")
    return finish(options)


def answer(options):
    path = Path(record_path(git("branch", "--show-current").strip()))
    if not path.is_file():
        die(f"no record at {path}")
    record = json.loads(path.read_text("utf-8"))
    for finding in record["findings"]:
        if finding["id"] == options.id:
            finding["answer"] = plain(options.text)
            finding["answered_for"] = record["rounds"][-1]["change"]
            save(path, record)
            return 0
    die(f"no finding {options.id}")


def open_problems(record, digest):
    if not record["rounds"]:
        return ["there was no review"]
    last, problems = record["rounds"][-1], []
    if last["change"] != digest:
        problems.append("the change is not the one that was reviewed; review it again")
    if {r["name"] for r in last["reviewers"]} != set(FOCUS):
        problems.append("a reviewer is missing")
    for reviewer in last["reviewers"]:
        if not reviewer["awake"]:
            failed = f" (its command ended with {reviewer['failed']})" if reviewer.get("failed") else ""
            problems.append(f"reviewer {reviewer['name']} missed the planted defect, showed no work or listed more than {MOST} findings{failed}; review again")
    for finding in record["findings"]:
        if finding["status"] not in ("fixed", "disproved") and not finding.get("answer", "").strip():
            problems.append(f"{finding['id']} is {finding['status']} and has no answer: {finding['title']}")
    return problems


def find_record(base, head):
    paths = records_touched(base, head)
    if len(paths) != 1 or not re.fullmatch(rf"{RECORDS}/[^/]+\.json", paths[0]):
        die(f"this change needs its own record and nothing else under {RECORDS}/, and has {', '.join(paths) or 'none'}; run scripts/review.py")
    return paths[0], json.loads(git("show", f"{head}:{paths[0]}"))


def verify(options):
    base = git("merge-base", options.base, options.head).strip()
    if not compare(base, options.head, "--name-only", "--", "."):
        print("review: nothing to review")
        return 0
    path, record = find_record(base, options.head)
    digest, _ = changed(base, options.head, path)
    problems = open_problems(record, digest)
    rounds, findings = lost(path, record)
    if rounds or findings:
        problems.append(f"this clone knows of {len(rounds)} rounds and {len(findings)} findings that {path} has lost; run `review.py restore` and commit it")
    for problem in problems:
        print(f"review: {problem}", file=sys.stderr)
    if not problems:
        print(f"review: {digest[:12]} was reviewed; {len(record['findings'])} findings, all closed")
    return 1 if problems else 0


def summary(record):
    rounds = record["rounds"]
    lines = [f"Rounds: {len(rounds)}, of which {sum(not all(r['awake'] for r in x['reviewers']) for x in rounds)} did not count."]
    planted = [r["planted"] for r in rounds[-1]["reviewers"]]
    lines.append(f"Planted defects the tests noticed: {sum(p['tests_noticed'] for p in planted)} of {sum(p['tests_tried'] for p in planted)}.")
    for number, item in enumerate(rounds, 1):
        for reviewer in item["reviewers"]:
            if found := reviewer.get("found"):
                lines.append(f"Taken for the defect planted for {number}{reviewer['name']}: {found['title']} ({found['file']}:{found['line']})")
    order = {"proven": 0, "unproven": 1, "fixed": 2, "disproved": 3}
    for finding in sorted(record["findings"], key=lambda f: order[f["status"]]):
        lines.append(f"- {finding['id']} {finding['status']}: {finding['title']} ({finding['file']}:{finding['line']})")
        if finding["status"] in ("proven", "unproven"):
            lines.append(f"  Answer: {finding.get('answer') or 'none yet'}")
    return "\n".join(lines)


def tests_touched(base, head):
    """Files whose tests lost a line, had one changed, or were switched off in a way that can be told from the text."""
    lines = list(diff_lines(base, head))
    # A line that only got a comma because another follows it is not lost. One that moved to the right may be.
    kept = Counter((hunk, text.rstrip().rstrip(",")) for _, side, _, text, hunk in lines if side == "+")
    begins, touched = {}, set()

    def in_tests(path, revision, number):
        if TEST_FILE.search(path):
            return True
        if (path, revision) not in begins:
            text = git("show", f"{revision}:{path}")
            begin = TEST.search(text) if Path(path).suffix in SOURCE else None
            begins[path, revision] = text.count("\n", 0, begin.start()) + 1 if begin else float("inf")
        return number >= begins[path, revision]

    def around_tests(path, revision, number):
        # What opens a comment stands right before the first test, which is no test any more.
        return in_tests(path, revision, number + 1)

    for path, side, number, text, hunk in lines:
        if side == "+":
            if Path(path).suffix in SOURCE and (SWITCHED_OFF.search(text) or LEAVES.search(text) and around_tests(path, head, number)):
                touched.add(path)
        elif kept[hunk, text.rstrip().rstrip(",")]:
            kept[hunk, text.rstrip().rstrip(",")] -= 1
        elif text.strip() and in_tests(path, base, number):
            touched.add(path)
    return sorted(touched)


def holds_to_reference(path, *revisions):
    """Whether a test compares with the reference, for that is where the accepted differences are listed."""
    if path.startswith("parity/"):
        return False
    shown = [subprocess.run(["git", "show", f"{revision}:{path}"], capture_output=True).stdout for revision in revisions]
    return any(b"parity/" in text for text in shown)


def report(options):
    base = git("merge-base", options.base, options.head).strip()
    path, record = find_record(base, options.head)
    _, paths = changed(base, options.head, path)
    # Closed by nothing but the author's word.
    standing = [f"{f['id']} ({f['status']})" for f in record["findings"] if f["status"] in ("proven", "unproven")]
    guards = [path for path in paths if GUARDS.search(path) or TEST_FILE.search(path) and holds_to_reference(path, base, options.head)]
    removed = tests_touched(base, options.head)
    print("## Needs a decision\n")
    print(f"- Findings let through: {', '.join(standing) or 'none'}")
    print(f"- Files that guard this repository: {', '.join(guards) or 'none'}")
    print(f"- Tests removed, changed or switched off: {', '.join(removed) or 'none'}\n\n## Review\n")
    print(summary(record))
    return 3 if options.gate and (standing or guards or removed) else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = parser.add_subparsers(required=True)
    for name, step in (("start", start), ("finish", finish), ("run", run_all), ("answer", answer), ("restore", restore), ("verify", verify), ("report", report)):
        sub = steps.add_parser(name)
        sub.set_defaults(step=step)
        if name == "answer":
            sub.add_argument("id")
            sub.add_argument("text")
        elif name != "restore":
            sub.add_argument("--base", default="origin/main")
        if name in ("verify", "report"):
            sub.add_argument("--head", default="HEAD")
        if name == "report":
            sub.add_argument("--gate", action="store_true", help="exit with 3 when a person has to decide")
        if name in ("start", "run"):
            sub.add_argument("--trust-record", action="store_true", help="run the proofs of a record that came with the branch")
            sub.add_argument("--goal", help="the request itself, not the author's account of the change")
    options = parser.parse_args()
    # Set by git for what it runs itself, such as an alias, these would turn the work on the copies upon the repository.
    for name in [*git("rev-parse", "--local-env-vars").split(), *(name for name in os.environ if name.startswith(("GIT_AUTHOR_", "GIT_COMMITTER_")))]:
        os.environ.pop(name, None)
    os.chdir(git("rev-parse", "--show-toplevel").strip())  # Paths given to git are relative.
    if options.step in (start, run_all) or options.step == finish and state_file().is_file():
        earlier_script(options)
    result = options.step(options)
    sys.exit(result if isinstance(result, int) else 0)


if __name__ == "__main__":
    main()
