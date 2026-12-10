"""Works out and writes the next release, from the commits merged since the last one.

Run by .github/workflows/release.yml on every push to master:

    python .github/scripts/release.py plan     # prints version=..., writes target/release-notes.md
    python .github/scripts/release.py bump X   # writes X into Cargo.toml, Cargo.lock, CHANGELOG.md

The bump follows the conventional-commit prefixes this repository already writes:

* a breaking change (``feat!:``, ``fix(eam)!:``, or a ``BREAKING CHANGE:`` footer) is a major
  bump - a minor one while the version is still 0.x, where semver says anything may change;
* a ``feat`` is a minor bump - a patch one while on 0.x, as release-please was configured to do
  here before (``bump-patch-for-minor-pre-major``), so 0.1.x stays 0.1.x until a breaking change;
* anything else - ``fix``, ``docs``, ``chore``, an unprefixed subject - is a patch.

So every merge releases something: nothing that reaches master is left waiting for the next
feature. The commits looked at are those since the tag of the version Cargo.toml declares
(``euclid-rdk-v<version>``, the tag format release-please used), which is the last release; that
tag missing is an error rather than a guess at where to start.
"""

from __future__ import annotations

import datetime
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CARGO_TOML = ROOT / "Cargo.toml"
CARGO_LOCK = ROOT / "Cargo.lock"
CHANGELOG = ROOT / "CHANGELOG.md"
CRATE = "euclid-rdk"
REPOSITORY = "https://github.com/jensvogt/euclid-rdk"
RELEASE_SUBJECT = "chore(release):"
# Under target/, which git ignores and cargo never packages: an untracked file in the crate root
# would make `cargo publish` refuse the working tree as dirty.
NOTES = ROOT / "target" / "release-notes.md"

# The first version line of Cargo.toml is the [package] one; dependencies are written inline.
_TOML_VERSION = re.compile(r'^version = "([^"]+)"$', re.MULTILINE)
_LOCK_VERSION = re.compile(r'(\[\[package\]\]\nname = "' + re.escape(CRATE) + r'"\nversion = )"[^"]+"')
_HEADER = re.compile(r"^(?P<type>[a-z]+)(?:\([^)]*\))?(?P<breaking>!)?:\s*(?P<summary>.+)$")

MAJOR, MINOR, PATCH = "major", "minor", "patch"


def tag(version: str) -> str:
    return f"{CRATE}-v{version}"


def current_version() -> str:
    found = _TOML_VERSION.search(CARGO_TOML.read_text(encoding="utf-8"))
    if not found:
        raise SystemExit("Cargo.toml declares no version")
    return found.group(1)


def classify(subject: str, body: str = "") -> str:
    """The bump one commit asks for."""
    header = _HEADER.match(subject.strip())
    if (header and header.group("breaking")) or re.search(r"^BREAKING[ -]CHANGE:", body, re.MULTILINE):
        return MAJOR
    if header and header.group("type") == "feat":
        return MINOR
    return PATCH


def next_version(version: str, bump: str) -> str:
    major, minor, patch = (int(part) for part in version.split("."))
    if major == 0:
        bump = {MAJOR: MINOR, MINOR: PATCH, PATCH: PATCH}[bump]
    if bump == MAJOR:
        return f"{major + 1}.0.0"
    if bump == MINOR:
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def commits_since(since: str) -> list[tuple[str, str, str]]:
    """(hash, subject, body) of every non-merge commit after the tag, oldest first, release commits
    left out - a merge's own subject says nothing about what it brought."""
    if subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{since}"],
                      cwd=ROOT, capture_output=True).returncode != 0:
        raise SystemExit(f"no tag {since} for the version Cargo.toml declares; "
                         "tag the last release before releasing another")
    log = subprocess.run(["git", "log", "--no-merges", "--reverse", "--format=%H%x1f%s%x1f%b%x1e", f"{since}..HEAD"],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    commits = []
    for record in log.split("\x1e"):
        if not record.strip():
            continue
        commit, subject, body = record.strip("\n").split("\x1f", 2)
        if not subject.startswith(RELEASE_SUBJECT):
            commits.append((commit, subject, body))
    return commits


def sections(commits: list[tuple[str, str, str]]) -> str:
    """The changes, grouped as the CHANGELOG has always grouped them."""
    titles = {MAJOR: "Breaking changes", MINOR: "Features", PATCH: "Fixes and other changes"}
    grouped: dict[str, list[str]] = {bump: [] for bump in titles}
    for commit, subject, body in commits:
        grouped[classify(subject, body)].append(f"* {subject} ([{commit[:7]}]({REPOSITORY}/commit/{commit}))")
    lines = []
    for bump, title in titles.items():
        if grouped[bump]:
            lines += [f"### {title}", ""] + grouped[bump] + [""]
    return "\n".join(lines)


def plan() -> None:
    version = current_version()
    commits = commits_since(tag(version))
    output = os.environ.get("GITHUB_OUTPUT")
    if not commits:
        print("nothing merged since the last release")
        if output:
            Path(output).open("a", encoding="utf-8").write("release=false\n")
        return
    bump = max((classify(s, b) for _, s, b in commits), key=[PATCH, MINOR, MAJOR].index)
    following = next_version(version, bump)
    NOTES.parent.mkdir(exist_ok=True)
    NOTES.write_text(sections(commits), encoding="utf-8")
    print(f"{version} -> {following} ({bump}, {len(commits)} commits)")
    if output:
        Path(output).open("a", encoding="utf-8").write(
            f"release=true\nversion={following}\ntag={tag(following)}\n")


def bump(version: str) -> None:
    """Writes the version into Cargo.toml and Cargo.lock - `cargo publish --locked` refuses a lock
    file that disagrees - and puts the release notes on top of CHANGELOG.md."""
    previous = current_version()
    for path, pattern, replacement in ((CARGO_TOML, _TOML_VERSION, f'version = "{version}"'),
                                       (CARGO_LOCK, _LOCK_VERSION, rf'\g<1>"{version}"')):
        text = path.read_text(encoding="utf-8")
        updated, count = pattern.subn(replacement, text, count=1)
        if count != 1:
            raise SystemExit(f"no {CRATE} version in {path.relative_to(ROOT)}")
        path.write_text(updated, encoding="utf-8", newline="\n")

    notes = NOTES.read_text(encoding="utf-8")
    today = datetime.date.today().isoformat()
    entry = f"## [{version}]({REPOSITORY}/compare/{tag(previous)}...{tag(version)}) ({today})\n\n\n{notes}\n"
    changelog = CHANGELOG.read_text(encoding="utf-8")
    heading, _, rest = changelog.partition("\n\n")
    CHANGELOG.write_text(f"{heading}\n\n{entry}{rest}", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["plan"]:
            plan()
        case ["bump", version]:
            bump(version)
        case _:
            raise SystemExit(__doc__)
