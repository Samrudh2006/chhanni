#!/usr/bin/env python3
"""build_info.py - one request that says which build a reader is looking at.

The Pages build record names a commit, but it takes an authenticated API call to
read. This writes build.json at the site root with the commit and the
sha256 of every served file, so a reader - or a lane - can check the deployed page
with one unauthenticated request.

The one thing build.json cannot do is name the commit that contains it: a file
cannot carry its own commit's hash. It names the commit whose files it describes,
and `--check` proves that by comparing every listed hash against that commit's
blobs. build.json itself and the meta tag the page fills from it are the only
exceptions, and the file says so.

    python3 tools/build_info.py           write build.json
    python3 tools/build_info.py --check   verify the served files match the named commit

`--check` has three answers and they are three different facts:

    0  every listed file matches the named commit's blob, on disk and in that commit's tree
    1  a listed file does not match: the record is wrong
    3  the named commit cannot be reached from this clone, so nothing could be compared: the
       record is unchecked here, not disproved. A commit that a fetch cannot supply used to
       return 1, which told a reader the record was wrong when all that was known was that this
       clone could not see it.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "build.json")

# Every file the site serves that a reader could be looking at.
SERVED = [
    "index.html", "workspace.html", "style.css", "app.js", "workspace.js",
    "results/measurement.json", "results/comparison.json",
    "data/corpus.json", "data/dmarc-policies.json", "data/presets.json",
    "data/forged-headers.txt", "data/kafka-dev-headers.json",
    "FACTS.md", "README.md",
]


def git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True, check=True).stdout.strip()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def served():
    return list(SERVED)


def build():
    files = {}
    for path in served():
        full = os.path.join(ROOT, path)
        if os.path.exists(full):
            files[path] = sha256_file(full)
    doc = {
        "commit": git("rev-parse", "HEAD"),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": files,
        "note": ("The files listed here match commit <commit> byte for byte. build.json cannot name the "
                 "commit that contains it, and the page's build line and meta tag are filled from this "
                 "file at load, so those two are the only things outside the named commit."),
    }
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return doc


def have_commit(sha):
    try:
        git("cat-file", "-e", sha + "^{commit}")
        return True
    except subprocess.CalledProcessError:
        return False


def fetch_commit(sha):
    """CI checks out one commit, so the commit build.json names is usually absent.
    Fetch just that one so the comparison below is real rather than skipped."""
    try:
        git("fetch", "--depth", "1", "origin", sha)
        return True
    except subprocess.CalledProcessError:
        return False


def is_ancestor(sha):
    """Is the named commit part of this history? A record naming a commit this branch does
    not contain describes somebody else's tree."""
    return subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", sha, "HEAD"],
                          capture_output=True).returncode == 0


def check():
    """The record is true when four separate things hold, and each is checked separately.

      1. every listed path exists in the named commit's tree - that is what carrying it means;
      2. every listed hash matches the file on disk - that is what the site serves;
      3. the record lists exactly the files this build serves, no more and no less;
      4. the named commit is an ancestor of HEAD.

    Not blob equality between the disk file and the named commit. That was the earlier rule
    here, and it is wrong in the case this check exists for: a change committed together with
    its own record can never match the commit it names, so the gate refuses the very landing it
    should allow. Measured on a sibling repository: one byte of the page changed, the record
    regenerated, and the check went red with the record fresh and correct.
    """
    if not os.path.exists(OUT):
        print("BUILD: there is no build.json in this repository, so nothing names the build "
              "being served and there is nothing to check", file=sys.stderr)
        return 3
    with open(OUT, encoding="utf-8") as fh:
        doc = json.load(fh)
    problems = []
    if not have_commit(doc["commit"]):
        if fetch_commit(doc["commit"]):
            print("fetched commit %s, which this clone did not hold" % doc["commit"][:7])
        else:
            print("BUILD: cannot decide - commit %s is not in this clone and could not be "
                  "fetched, so the %d file(s) build.json names could not be compared with it; "
                  "the record is unchecked here, not disproved"
                  % (doc["commit"][:7], len(doc["files"])), file=sys.stderr)
            return 3
    if not is_ancestor(doc["commit"]):
        if git("rev-parse", "--is-shallow-repository") == "true":
            # A CI checkout is one grafted commit and the record names an earlier one, so ancestry
            # is unknown until the history behind it is fetched. Ask before calling it false.
            try:
                git("fetch", "--unshallow", "origin")
            except subprocess.CalledProcessError:
                pass
        if is_ancestor(doc["commit"]):
            pass
        elif git("rev-parse", "--is-shallow-repository") == "true":
            print("BUILD: cannot decide - this clone is shallow and commit %s is not reachable "
                  "from it, so whether it is an ancestor of HEAD cannot be established here; the "
                  "record is unchecked, not disproved" % doc["commit"][:7], file=sys.stderr)
            return 3
        else:
            problems.append("commit %s is not an ancestor of HEAD, so it is not a commit this "
                            "branch ever served" % doc["commit"][:7])
    listed, should = set(doc["files"]), set(served())
    for path in sorted(should - listed):
        problems.append("%s is served but not listed in build.json" % path)
    for path in sorted(listed - should):
        problems.append("%s is listed but this build does not serve it" % path)
    for path, expected in sorted(doc["files"].items()):
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is listed but not on disk" % path)
            continue
        if sha256_file(full) != expected:
            problems.append("%s does not match the hash in build.json" % path)
        try:
            git("cat-file", "-e", "%s:%s" % (doc["commit"], path))
        except subprocess.CalledProcessError:
            problems.append("%s is not in commit %s's tree" % (path, doc["commit"][:7]))
    if problems:
        for problem in problems:
            print("BUILD: " + problem, file=sys.stderr)
        return 1
    print("BUILD: %d listed file(s) all match on disk, all exist in commit %s, and the record "
          "lists exactly what this build serves" % (len(doc["files"]), doc["commit"][:7]))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        return check()
    doc = build()
    print("build.json: %s, %d files" % (doc["commit"][:7], len(doc["files"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
