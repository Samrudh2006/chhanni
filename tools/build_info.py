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


def check():
    """Every listed file must match the named commit's blob, and the disk."""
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
                  "fetched, so the %d blob(s) build.json names could not be compared with it; "
                  "the record is unchecked here, not disproved"
                  % (doc["commit"][:7], len(doc["files"])), file=sys.stderr)
            return 3
    for path, expected in sorted(doc["files"].items()):
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is listed but not on disk" % path)
            continue
        if sha256_file(full) != expected:
            problems.append("%s does not match the hash in build.json" % path)
            continue
        try:
            committed = git("rev-parse", "%s:%s" % (doc["commit"], path))
        except subprocess.CalledProcessError:
            problems.append("%s is not in commit %s" % (path, doc["commit"][:7]))
            continue
        on_disk = git("hash-object", path)
        if committed != on_disk:
            problems.append("%s differs from commit %s" % (path, doc["commit"][:7]))
    if problems:
        for problem in problems:
            print("BUILD: " + problem, file=sys.stderr)
        return 1
    print("BUILD: %d of %d listed file(s) match commit %s (%s) byte for byte - each one on "
          "disk, and in that commit's tree"
          % (len(doc["files"]), len(doc["files"]), doc["commit"][:7], doc["commit"]))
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
