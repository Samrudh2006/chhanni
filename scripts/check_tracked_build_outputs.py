#!/usr/bin/env python3
"""A step that writes a tracked path leaves the build green and the worktree dirty.

The failure this exists for was here: results/measurement.json is tracked, and a CI step
ran `python3 measure.py` inside the checkout, so every build restamped that file. The
comparison under it stripped the field that changed, so it passed, and the run ended
with a dirty worktree and a green tick. Nothing in the repository compared the index
against what the workflow writes, so the only thing that could have caught it was
somebody reading `git status` after a build.

This reads the index (git ls-files) and every step in .github/workflows/*.yml, works out
which paths each step writes, and fails when one of them is tracked. Each hit names the
workflow, the job, the step and the command it believes writes that path.

A step's writes come from three places, and all three are read rather than assumed:

  1. an explicit output path on the command line (--out, --output, -o);
  2. a shell redirection (>, >>), or the destination of cp;
  3. WRITERS below, for a command whose default output is a path in the repository. A
     command that carries its own --out is not given its default output: that is the
     difference between a step that writes the committed report and one that writes a
     scratch copy of it, and it is the whole fix this guard is the rule for.

Two rules it keeps from the other guards in this family: it prints how many tracked files
it examined, and it fails rather than passing when that number is zero. A guard that
examined nothing is not a pass.

    python3 scripts/check_tracked_build_outputs.py
    python3 scripts/check_tracked_build_outputs.py --root /path/to/checkout
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Commands whose output lands in the repository unless the command is told otherwise.
# Each entry is (pattern, paths it writes by default, what writes them). A step that
# passes its own --out/--output is not charged with the default: see writes().
WRITERS = [
    (re.compile(r"\bmeasure\.py\b"),
     ["results/measurement.json"],
     "measure.py writes results/measurement.json unless --out moves it"),
    (re.compile(r"\bnpm\s+(?:install|ci|rebuild)\b"),
     ["node_modules/"],
     "npm install writes node_modules/"),
    (re.compile(r"\bpip3?\s+install\b"),
     ["*.egg-info/", "build/", "dist/"],
     "pip install writes build output"),
    (re.compile(r"\bpython3?\s+-m\s+(?:build|pipenv)\b"),
     ["dist/", "build/"],
     "python -m build writes dist/"),
    (re.compile(r"\bpytest\b"),
     [".pytest_cache/"],
     "pytest writes .pytest_cache/"),
    (re.compile(r"\bnext\s+build\b|\bvite\s+build\b|\btsc\b"),
     ["dist/", ".next/", "out/"],
     "the bundler writes its output directory"),
]


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", ROOT, "-c", "core.quotePath=false"] + list(args),
                          capture_output=True, text=True)


def tracked_files() -> list[str]:
    """Every path in the index, as git holds it. This is what a commit would carry."""
    out = git("ls-files", "-z")
    if out.returncode != 0:
        raise SystemExit("git ls-files failed: %s" % (out.stderr.strip() or "no reason given"))
    return [p for p in out.stdout.split("\0") if p]


def workflows() -> list[str]:
    found = []
    for pattern in ("*.yml", "*.yaml"):
        found += glob.glob(os.path.join(ROOT, ".github", "workflows", pattern))
    return sorted(found)


def steps(path: str) -> list[dict]:
    """[{job, name, run}] for one workflow, read as text.

    The workflow files are read as text rather than parsed so this runs on a machine
    with no YAML library, which is the same reason check_staged.py shells out to git
    instead of importing one.
    """
    lines = open(path, encoding="utf-8").read().splitlines()
    found: list[dict] = []
    job = None
    current = None
    in_jobs = False
    for line in lines:
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if re.match(r"^[A-Za-z]", line):  # a top-level key ends the jobs block
            break
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            if current:
                found.append(current)
                current = None
            job = m.group(1)
            continue
        if re.match(r"^      - ", line):
            if current:
                found.append(current)
            current = {"job": job, "body": [line[8:]]}
            continue
        if current is not None:
            current["body"].append(line)
    if current:
        found.append(current)

    out = []
    for step in found:
        body = "\n".join(step["body"])
        name_match = re.search(r"^\s*-?\s*name:\s*(.+)$", body, re.M)
        out.append({
            "job": step["job"],
            "name": name_match.group(1).strip() if name_match else "(unnamed step)",
            "run": run_block(body),
        })
    return out


def run_block(body: str) -> str:
    """The shell text of one step, or "" for a step that runs no command."""
    m = re.search(r"^( *)run:\s*(\S.*)?$", body, re.M)
    if not m:
        return ""
    if m.group(2) and m.group(2).strip() not in ("|", ">", "|-", ">-", "|+", ">+"):
        return m.group(2).strip()  # a one-line run:
    indent = len(m.group(1))
    kept = []
    for line in body[m.end():].splitlines()[1:]:
        if not line.strip():
            continue
        if len(line) - len(line.lstrip()) <= indent and re.match(r"^\s*[a-z-]+:", line):
            break  # the next key of the step, not the command
        kept.append(line)
    return "\n".join(kept)


# Python source inside a heredoc is not a shell command, and neither is prose. A step's
# run block can hold both: the step that compares the report ends with a Python snippet
# whose own error message says "run python3 measure.py and commit it", and charging that
# sentence with writing the file would fail the very step that fixes it.
NOT_COMMANDS = {"assert", "raise", "import", "from", "for", "elif", "else", "while", "with",
                "try", "except", "finally", "return", "def", "class", "yield", "pass", "del",
                "global", "lambda", "not", "and", "or", "in", "is", "as", "print"}


def commands(run: str) -> list[str]:
    out = []
    for line in run.splitlines():
        text = line.strip()
        if not text or text.startswith(("#", ")", "]", "}", "'", '"')):
            continue
        first = text.split()[0]
        if not re.fullmatch(r"[A-Za-z0-9_./~$@+-]+", first):
            continue  # a string, an expression, a continuation - not a program name
        if first.lower() in NOT_COMMANDS:
            continue
        out.append(text)
    return out


def unquoted(command: str) -> str:
    """The command with quoted segments emptied.

    A quoted string is data, not an instruction: `echo "run python3 measure.py"` names the
    generator inside a sentence and writes nothing. The command's own arguments are read
    from the original line by writes(), so nothing about where output goes is lost here.
    """
    return re.sub(r"'[^']*'|\"[^\"]*\"", "''", command)


def writes(command: str) -> list[tuple[str, str]]:
    """[(path, what says so)] - the paths this command line is written to write."""
    found = []
    for m in re.finditer(r"(?:--out|--output|-o)[\s=]+(\"[^\"]*\"|'[^']*'|\S+)", command):
        found.append((m.group(1), "the output path this command was given"))
    for m in re.finditer(r"(?:^|[^>&\d])>{1,2}\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]+)", command):
        found.append((m.group(1), "a shell redirection"))
    m = re.match(r"^cp\s+(?:-\S+\s+)*(\S+)\s+(\S+)$", command)
    if m:
        found.append((m.group(2), "the destination of cp"))
    return [(path.strip().strip("'\""), why) for path, why in found if path.strip()]


def default_writes(command: str) -> list[tuple[str, str]]:
    """What this command writes because nothing moved its output."""
    has_output_flag = bool(re.search(r"(?:--out|--output|-o)[\s=]", command))
    bare = unquoted(command)
    found = []
    for pattern, paths, why in WRITERS:
        if not pattern.search(bare):
            continue
        if has_output_flag:
            continue  # the step moved the output; writes() already recorded where
        found += [(path, why) for path in paths]
    return found


def matches(path: str, tracked: list[str], tracked_set: set[str]) -> list[str]:
    """The tracked paths this written path covers."""
    norm = os.path.normpath(path)
    if norm in tracked_set:
        return [norm]
    if any(ch in norm for ch in "*?["):
        return [t for t in tracked
                if fnmatch.fnmatch(t, norm) or fnmatch.fnmatch(t, norm.rstrip("/") + "/*")]
    prefix = norm.rstrip("/") + "/"
    return [t for t in tracked if t.startswith(prefix)]


def main(argv=None) -> int:
    global ROOT
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=ROOT, help="checkout to check (default: this repository)")
    args = ap.parse_args(argv)
    ROOT = os.path.abspath(args.root)

    if git("rev-parse", "--is-inside-work-tree").returncode != 0:
        print("FAIL %s is not a git checkout, so there is no index to read and this is not a pass"
              % ROOT, file=sys.stderr)
        return 1
    tracked = tracked_files()
    if not tracked:
        print("FAIL examined no tracked files at all - an empty index is not a pass", file=sys.stderr)
        return 1
    tracked_set = set(tracked)

    files = workflows()
    if not files:
        print("FAIL no workflow under .github/workflows, so no step was examined and this is not "
              "a pass", file=sys.stderr)
        return 1

    problems = []
    examined_steps = 0
    outside = 0
    for path in files:
        where = os.path.relpath(path, ROOT)
        for step in steps(path):
            examined_steps += 1
            for command in commands(step["run"]):
                for written, why in writes(command) + default_writes(command):
                    if written.startswith(("/", "~")) or "$" in written:
                        outside += 1  # outside the checkout: nothing in the index can match it
                        continue
                    for hit in matches(written, tracked, tracked_set):
                        problems.append(
                            "%s job %r step %r: `%s` writes %s (%s), and %s is tracked in the index"
                            % (where, step["job"], step["name"], command, written, why, hit))

    if examined_steps == 0:
        print("FAIL %d workflow file(s) and no step found in them; this examined nothing and is "
              "not a pass" % len(files), file=sys.stderr)
        return 1

    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        print("FAIL %d tracked path(s) are written by a step in %d workflow(s); generate them "
              "outside the checkout, or stop tracking them" % (len(problems), len(files)),
              file=sys.stderr)
        return 1

    note = ""
    if outside:
        note = "; %d write(s) named a path outside the checkout and were not compared" % outside
    print("%d tracked file(s) examined against %d step(s) in %d workflow(s): no step writes a "
          "tracked path%s" % (len(tracked), examined_steps, len(files), note))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
